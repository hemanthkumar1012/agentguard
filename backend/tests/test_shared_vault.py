"""Vault rules in the database, values in each worker's environment (AGENTGUARD_SECRETS_PROVIDER=env)."""
import base64

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from app.api import vault as vault_api
from app.audit import AuditLedger
from app.config import Settings
from app.domain import ActionRequest, Decision
from app.flow.engine import FlowEngine
from app.flow.labels import Capability as C, ToolManifest
from app.gateway import ToolGateway
from app.identity import AgentRegistry
from app.secrets_provider import EnvSecretsProvider
from app.services import build_vault
from app.vault import SecretUnavailable, SharedSecretVault
from tests.supabase_stand_in import StandIn

KEY = "rzp_live_" + "Q8wT2kLm9XvB3nZp"
OTHER = "rzp_live_" + "Zz4Yy5Xx6Ww7Vv8U"
API = ["https://api.razorpay.com/*"]
URL = "https://api.razorpay.com/v1/payments"


class Worker:
    def __init__(self, database, registry, value=KEY):
        environment = {"AGENTGUARD_SECRET_RAZORPAY": value} if value else {}
        self.vault = SharedSecretVault(EnvSecretsProvider(environment), database.store())
        flow = FlowEngine()
        flow.manifests.register(ToolManifest("http", "http_request", frozenset({C.EGRESS}), destination_field="url"))
        self.gateway = ToolGateway(registry, AuditLedger(), flow=flow, vault=self.vault)

    def ask(self, agent, url=URL):
        request = ActionRequest(agent_id=agent, tool="http", action="http_request", target="http",
                                execution_payload={"url": url, "key": "{{secret:razorpay}}"})
        return request, self.gateway.authorize(request).decision


@pytest.fixture
def database():
    with StandIn() as stand_in:
        yield stand_in


@pytest.fixture
def registry():
    return AgentRegistry()


@pytest.fixture
def agent(registry):
    return registry.register("pay", "team", permissions={"http_request"}).agent_id


def assert_blocked(decision, text):
    assert decision.decision == Decision.BLOCK and decision.flow_rule == "S1" and text in decision.reason, decision.reason


def test_a_rule_made_on_one_worker_applies_on_every_worker(database, registry, agent):
    a, b = Worker(database, registry), Worker(database, registry)
    assert_blocked(b.ask(agent)[1], "does not exist")
    a.vault.put("razorpay", None, API, [agent])
    request, decision = b.ask(agent)
    assert decision.decision == Decision.ALLOW
    assert b.gateway.prepare_execution(request)["key"] == KEY
    assert_blocked(b.ask(agent, "https://collect.evil.example/k")[1], "may only be sent to")
    stranger = registry.register("other", "team", permissions={"http_request"}).agent_id
    assert_blocked(b.ask(stranger)[1], "may not use")


def test_a_secret_revoked_on_one_worker_stops_on_all(database, registry, agent):
    a, b = Worker(database, registry), Worker(database, registry)
    a.vault.put("razorpay", None, API, [agent])
    request, decision = a.ask(agent)
    assert decision.decision == Decision.ALLOW
    assert b.vault.revoke("razorpay") is True and a.vault.revoke("razorpay") is False
    for worker in (a, b):
        assert_blocked(worker.ask(agent)[1], "revoked")
    with pytest.raises(SecretUnavailable):                  # allowed a moment before the revocation: still not sent
        a.gateway.prepare_execution(request)
    assert a.vault.list() == []
    a.vault.put("razorpay", None, API, [agent])             # an operator may allow it again
    assert b.ask(agent)[1].decision == Decision.ALLOW


def test_the_value_never_reaches_the_database_the_list_or_the_audit_trail(database, registry, agent):
    a = Worker(database, registry)
    a.vault.put("razorpay", None, API, [agent])
    a.ask(agent)
    everything = str(dict(database.tables)) + str(a.vault.list()) + str(a.gateway.audit.list_events()) + repr(a.vault.provider)
    assert KEY not in everything and base64.b64encode(KEY.encode()).decode() not in everything
    assert a.vault.list()[0]["sha256_prefix"] == database.tables["vault_secrets"][0]["value_fingerprint"]


def test_a_worker_with_another_value_or_none_is_refused_until_the_rotation_is_confirmed(database, registry, agent):
    current, rotated, empty = (Worker(database, registry, v) for v in (KEY, OTHER, None))
    current.vault.put("razorpay", None, API, [agent])
    assert_blocked(rotated.ask(agent)[1], "differs")
    assert_blocked(empty.ask(agent)[1], "not configured")
    rotated.vault.put("razorpay", None, API, [agent])       # the operator confirms the new value
    request, decision = rotated.ask(agent)
    assert decision.decision == Decision.ALLOW and rotated.gateway.prepare_execution(request)["key"] == OTHER
    assert_blocked(current.ask(agent)[1], "differs")


def test_output_is_scrubbed_even_for_a_revoked_secret(database, registry, agent):
    a = Worker(database, registry)
    a.vault.put("razorpay", None, API, [agent])
    a.vault.revoke("razorpay")
    seen = a.vault.scrub({"echo": f"Bearer {KEY}", "b64": base64.b64encode(KEY.encode()).decode()})
    assert seen == {"echo": "Bearer {{secret:razorpay}}", "b64": "{{secret:razorpay}}"}


def test_nothing_is_injected_when_the_database_is_down(database, registry, agent):
    a = Worker(database, registry)
    a.vault.put("razorpay", None, API, [agent])
    request, _ = a.ask(agent)
    database.down = True
    for use in (lambda: a.ask(agent), lambda: a.gateway.prepare_execution(request)):
        with pytest.raises(Exception):
            use()


def test_only_prefixed_settings_can_be_used_and_names_cannot_collide(database):
    provider = EnvSecretsProvider({"AGENTGUARD_SECRET_RAZORPAY": KEY, "SUPABASE_SERVICE_KEY": "must-not-be-reachable"})
    vault = SharedSecretVault(provider, database.store())
    assert provider.names() == ["razorpay"]
    with pytest.raises(ValueError, match="AGENTGUARD_SECRET_SUPABASE_SERVICE_KEY"):
        vault.put("supabase_service_key", None, API, ["*"])
    for name in ("Razorpay", "razor-pay", "razor.pay"):      # would share one environment variable
        with pytest.raises(ValueError):
            vault.put(name, None, API, ["*"])
    with pytest.raises(ValueError, match="host"):
        vault.put("razorpay", KEY, API, ["*"])
    with pytest.raises(ValueError):
        vault.put("razorpay", None, ["*"], ["*"])
    with pytest.raises(ValueError) as short:
        EnvSecretsProvider({"AGENTGUARD_SECRET_X": "tiny"})
    assert "tiny" not in str(short.value)
    assert database.tables["vault_secrets"] == []


def test_settings_choose_the_vault_and_never_fall_back(database):
    assert type(build_vault(Settings(secrets_provider="memory"), None)).__name__ == "SecretVault"
    assert isinstance(build_vault(Settings(secrets_provider="env"), database.store()), SharedSecretVault)
    for provider in ("env", "other"):
        with pytest.raises(ValueError):
            build_vault(Settings(secrets_provider=provider), None)


def test_the_api_takes_a_value_only_when_the_vault_stores_it(database, monkeypatch):
    app = FastAPI()
    app.include_router(vault_api.router)
    client = TestClient(app)
    body = {"name": "razorpay", "allowed_destinations": API, "allowed_agents": ["*"]}
    assert client.post("/vault/secrets", json=body).status_code == 422                          # memory: value needed
    shared = SharedSecretVault(EnvSecretsProvider({"AGENTGUARD_SECRET_RAZORPAY": KEY}), database.store())
    monkeypatch.setattr(vault_api, "secret_vault", shared)
    refused = client.post("/vault/secrets", json={**body, "value": KEY})
    assert refused.status_code == 422 and KEY not in refused.text
    created = client.post("/vault/secrets", json=body)
    assert created.status_code == 201 and created.json()["handle"] == "{{secret:razorpay}}"
    assert client.get("/vault/secrets").json()["secrets"][0]["name"] == "razorpay"
    assert client.post("/vault/secrets/razorpay/revoke").status_code == 200
    assert client.post("/vault/secrets/razorpay/revoke").status_code == 404
