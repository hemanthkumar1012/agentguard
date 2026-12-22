"""Suspending an agent or revoking a credential or delegation counts on every worker, from the next request.

Each worker has its own registry, broker and gateway over the real Supabase client; they share only the
server in tests/supabase_stand_in.py.
"""
import pytest

from app.agent_auth import AgentAuthorization
from app.audit import AuditLedger
from app.credentials import CredentialBroker
from app.domain import ActionRequest, Decision
from app.gateway import ToolGateway
from app.identity import AgentRegistry, AgentStatus
from app.metrics import snapshot
from tests.supabase_stand_in import StandIn


class Worker:
    def __init__(self, database):
        store = database.store()
        self.registry, self.credentials = AgentRegistry(store=store), CredentialBroker(store=store)
        self.delegations = AgentAuthorization(self.registry, store=store)
        self.gateway = ToolGateway(self.registry, AuditLedger(), self.credentials)

    def call(self, agent_id, credential):
        return self.gateway.authorize(ActionRequest(
            agent_id=agent_id, tool="demo", action="echo", target="demo",
            credential_id=credential.credential_id, credential_token=credential.token)).decision


@pytest.fixture
def database():
    with StandIn() as stand_in:
        yield stand_in


@pytest.fixture
def setup(database):
    a = Worker(database)
    agent = a.registry.register("agent", "team", permissions={"echo"}).agent_id
    b = Worker(database)
    credential = a.credentials.issue(agent, "demo", {"echo"})
    assert a.call(agent, credential).decision == b.call(agent, credential).decision == Decision.ALLOW
    return a, b, agent, credential


@pytest.mark.parametrize("change, status", [("suspend", "suspended"), ("revoke", "revoked")])
def test_an_agent_stopped_on_one_worker_is_stopped_on_all(setup, change, status):
    a, b, agent, credential = setup
    getattr(a.registry, change)(agent)
    for worker in (a, b):
        decision = worker.call(agent, credential)
        assert decision.decision == Decision.BLOCK and status in decision.reason


def test_a_credential_revoked_elsewhere_stops_on_the_worker_that_issued_it(setup):
    a, b, agent, credential = setup
    assert b.credentials.revoke(credential.credential_id) is True
    for worker in (a, b):
        decision = worker.call(agent, credential)
        assert decision.decision == Decision.BLOCK and "revoked" in decision.reason
    assert a.credentials.revoke(credential.credential_id) is False        # already done


def test_a_token_is_still_checked_against_agent_tool_scope_and_secret(setup):
    a, _, agent, credential = setup
    valid = (credential.credential_id, agent, "demo", "echo", credential.token)
    assert a.credentials.validate(*valid)
    for position, wrong in enumerate(["cred_x", "agt_x", "crm", "delete", "wrong"]):
        assert not a.credentials.validate(*(wrong if i == position else v for i, v in enumerate(valid)))
    assert not a.credentials.validate(*valid[:4])


def test_an_agent_registered_later_works_on_a_worker_that_was_already_running(setup):
    a, b, _, _ = setup
    late = a.registry.register("late", "team", permissions={"echo"}).agent_id
    assert b.call(late, a.credentials.issue(late, "demo", {"echo"})).decision == Decision.ALLOW


def test_a_delegation_revoked_on_one_worker_ends_on_all(setup):
    a, b, agent, _ = setup
    target = a.registry.register("target", "team", permissions={"echo"}).agent_id
    a.delegations.grant(agent, target, {"echo"})
    assert b.delegations.check(agent, target, "echo").allowed
    assert b.delegations.revoke(agent, target) is True
    assert not a.delegations.check(agent, target, "echo").allowed
    assert not b.delegations.check(target, agent, "echo").allowed         # a delegation has a direction


def test_a_stopped_agent_can_be_stopped_from_any_worker_and_the_console_agrees(setup):
    a, b, agent, _ = setup
    late = a.registry.register("late", "team").agent_id
    assert b.registry.suspend(late).status == AgentStatus.SUSPENDED
    assert snapshot(a.registry, AuditLedger())["agents"] == {"total": 2, "active": 1, "suspended": 1, "revoked": 0}
    with pytest.raises(KeyError):
        b.registry.suspend("agt_missing")


def test_nothing_is_allowed_from_memory_when_the_database_is_down(setup, database):
    a, _, agent, credential = setup
    database.down = True
    with pytest.raises(Exception):
        a.call(agent, credential)


def test_the_agent_list_does_not_query_once_per_agent(setup, database):
    a, *_ = setup
    for n in range(5):
        a.registry.register(f"agent{n}", "team", permissions={"echo"})
    database.requests.clear()
    assert all(agent.permissions == {"echo"} for agent in a.registry.list_agents())
    assert database.requests == [("GET", "agents")]
