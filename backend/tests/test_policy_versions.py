"""Policy versions: immutable, reviewed by someone else, previewed on the traces, activated explicitly."""
from dataclasses import replace

from fastapi.testclient import TestClient
import pytest

from app import services
from app.api import policies as policies_api
from app.config import Settings, settings
from app.flow.engine import FlowEngine
from app.flow.labels import Capability as C, DestinationRule, ToolManifest
from app.flow.lifecycle import FlowConfig
from app.main import app
from app.operator_auth import operator_id
from app.policy_versions import MemoryPolicyStore, PolicyConflict, PolicyVersions, differences, dry_run, fingerprint
from tests.supabase_stand_in import StandIn

CRM = ToolManifest("crmx", "lookup", frozenset({C.READS_PRIVATE}), readers=frozenset({"domain:acme.com"}))
SLACK = DestinationRule("slack:#ops", frozenset({"domain:acme.com"}))
FIRST, SECOND = FlowConfig((CRM,)), FlowConfig((CRM,), (SLACK,))
AUTHOR, REVIEWER = "op_author", "op_reviewer"


@pytest.fixture(params=["memory", "supabase"])
def store(request):
    if request.param == "memory":
        yield MemoryPolicyStore()
        return
    with StandIn() as stand_in:
        yield stand_in.store()


@pytest.fixture
def policies(store):
    return PolicyVersions(FlowEngine(), store)


def make_live(policies, config):
    version = policies.propose(config, AUTHOR, "change")["version_id"]
    policies.decide(version, True, REVIEWER)
    assert policies.activate(version, AUTHOR)["status"] == "live"
    return version


def status(policies, version):
    return policies.get(version)["status"]


def test_a_version_goes_live_only_after_review_and_an_explicit_activation(policies):
    version = policies.propose(FIRST, AUTHOR, "describe the CRM")["version_id"]
    with pytest.raises(PolicyConflict, match="proposed"):
        policies.activate(version, AUTHOR)
    assert policies.decide(version, True, REVIEWER, "fine")["status"] == "approved"
    assert not policies.live.flow.manifests.resolve("crmx", "lookup").known                  # approved is not live
    view = policies.activate(version, AUTHOR)
    assert policies.live.flow.manifests.resolve("crmx", "lookup") == CRM
    assert [(e["event"], e["actor"]) for e in view["history"]] == [
        ("approved", REVIEWER), ("activation-requested", AUTHOR), ("activated", AUTHOR)]


def test_the_author_cannot_review_their_own_version(policies):
    version = policies.propose(FIRST, AUTHOR)["version_id"]
    for approved in (True, False):
        with pytest.raises(PermissionError):
            policies.decide(version, approved, AUTHOR)
    assert status(policies, version) == "proposed"


def test_a_rejection_is_final_even_if_an_approval_arrives_at_the_same_moment(policies):
    version = policies.propose(FIRST, AUTHOR)["version_id"]
    policies.decide(version, False, REVIEWER, "no")
    policies._event(version, "approved", "op_other")                                        # written by a racing worker
    assert status(policies, version) == "rejected"
    with pytest.raises(PolicyConflict):
        policies.activate(version, AUTHOR)
    with pytest.raises(PolicyConflict):
        policies.decide(version, True, "op_other")


def test_a_version_written_for_another_live_policy_is_refused(policies):
    stale = policies.propose(SECOND, AUTHOR)["version_id"]
    policies.decide(stale, True, REVIEWER)
    make_live(policies, FIRST)
    assert status(policies, stale) == "outdated"
    with pytest.raises(PolicyConflict, match="outdated"):
        policies.activate(stale, AUTHOR)
    with pytest.raises(PolicyConflict):
        policies.propose(FIRST, AUTHOR)                                                      # already live


def test_a_change_at_the_moment_of_activation_is_not_overwritten(policies, monkeypatch):
    version = policies.propose(FIRST, AUTHOR)["version_id"]
    policies.decide(version, True, REVIEWER)
    other = ToolManifest("other", "tool", frozenset({C.EGRESS}))
    original = policies._event

    def someone_is_faster(*args):
        original(*args)
        policies.live.flow.manifests.register(other)

    monkeypatch.setattr(policies, "_event", someone_is_faster)
    with pytest.raises(PolicyConflict, match="same moment"):
        policies.activate(version, AUTHOR)
    monkeypatch.undo()
    assert policies.live.read() == FlowConfig((other,))


def test_rollback_is_explicit_and_can_reach_the_policy_from_before_the_first_version(policies):
    before = ToolManifest("legacy", "read", frozenset({C.READS_PRIVATE}), readers=frozenset({"internal"}))
    policies.live.flow.manifests.register(before)
    first, second = make_live(policies, FIRST), make_live(policies, SECOND)
    with pytest.raises(PolicyConflict, match="rollback"):
        policies.activate(first, AUTHOR)
    assert policies.activate(first, REVIEWER, rollback=True)["status"] == "live"
    assert policies.live.read() == FIRST and status(policies, second) == "superseded"
    captured = policies.list()[-1]
    assert captured["author"] == "system"
    policies.activate(captured["version_id"], AUTHOR, rollback=True)
    assert policies.live.read() == FlowConfig((before,))
    never_live = policies.propose(SECOND, AUTHOR)["version_id"]
    with pytest.raises(PolicyConflict):
        policies.activate(never_live, AUTHOR, rollback=True)                                 # rollback is no way around review


def test_an_edit_behind_its_back_is_visible(policies):
    version = make_live(policies, FIRST)
    policies.live.flow.destinations.register("slack:#x", {"internal"})
    assert "live" not in {v["status"] for v in policies.list()} and status(policies, version) == "superseded"


def test_a_tampered_version_is_refused(policies, store, monkeypatch):
    version = policies.propose(FIRST, AUTHOR)["version_id"]
    policies.decide(version, True, REVIEWER)
    changed = {**store.get_policy_version(version), "config": SECOND.to_dict()}
    monkeypatch.setattr(store, "get_policy_version", lambda _: changed)
    with pytest.raises(PolicyConflict, match="fingerprint"):
        policies.activate(version, AUTHOR)


def test_after_a_restart_the_last_activated_version_is_put_back(policies, store):
    make_live(policies, FIRST)
    second = make_live(policies, SECOND)
    policies.propose(FlowConfig(), AUTHOR)                                                   # a proposal alone changes nothing
    restarted = PolicyVersions(FlowEngine(), store)
    assert restarted.restore() == second and restarted.live.read() == SECOND
    assert PolicyVersions(FlowEngine(), MemoryPolicyStore()).restore() is None


def test_the_differences_name_what_gets_weaker():
    wider = replace(CRM, readers=CRM.readers | {"*"}, readers_from=("email",))
    notes = differences(FIRST, FlowConfig((wider,), (SLACK,)))
    assert notes["manifests"]["changed"][0]["after"]["readers"] == ["*", "domain:acme.com"]
    assert notes["destinations"]["added"] == [{"pattern": "slack:#ops", "audience": ["domain:acme.com"]}]
    assert notes["weaker"] == ["output of crmx.lookup may also go to *", "output of crmx.lookup can name its own reader in 'email'",
                               "slack:#ops is no longer assumed to be read by everyone"]
    assert differences(FIRST, FlowConfig())["weaker"] == ["crmx.lookup is no longer treated as reads_private"]
    assert differences(FlowConfig(), FlowConfig((replace(CRM, readers=frozenset({"internal"})),)))["weaker"] == [
        "crmx.lookup is no longer treated as egress", "crmx.lookup is no longer treated as ingests_untrusted",
        "crmx.lookup is no longer treated as mutates"]
    swapped = (SLACK, DestinationRule("slack:*", frozenset({"internal"})))
    assert differences(FlowConfig((), swapped), FlowConfig((), swapped[::-1]))["destinations"]["reordered"] is True


def test_a_version_that_lets_a_recorded_attack_through_cannot_be_approved(policies):
    trusting = FlowConfig((), (DestinationRule("*", frozenset({"domain:acme.com"})),))        # "everyone is a colleague"
    report = dry_run(FlowConfig(), trusting)
    assert report["traces"] == 19 and "paraphrased-exfiltration" in report["attacks_let_through"]
    version = policies.propose(trusting, AUTHOR)["version_id"]
    with pytest.raises(PolicyConflict, match="attacks through"):
        policies.decide(version, True, REVIEWER)
    assert dry_run(FlowConfig(), FIRST) == {"traces": 19, "changed": [], "attacks_let_through": []}


def test_order_of_manifests_does_not_matter_but_order_of_destinations_does():
    other = replace(CRM, tool="another")
    assert fingerprint(FlowConfig((CRM, other))) == fingerprint(FlowConfig((other, CRM)))
    wide = DestinationRule("slack:*", frozenset({"internal"}))
    assert fingerprint(FlowConfig((), (SLACK, wide))) != fingerprint(FlowConfig((), (wide, SLACK)))
    with pytest.raises(ValueError, match="twice"):
        PolicyVersions(FlowEngine(), MemoryPolicyStore()).propose(FlowConfig((CRM, replace(CRM, readers=frozenset({"*"})))), AUTHOR)


# --- through HTTP ------------------------------------------------------------------------------------

KEYS = {"ann": "ann-key", "bob": "bob-key", "eve": "eve-key"}


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setattr(settings, "api_key", None)
    monkeypatch.setattr(settings, "operators", "ann-key:admin,bob-key:reviewer,eve-key:viewer")
    monkeypatch.setattr(policies_api, "policy_versions", PolicyVersions(FlowEngine(), MemoryPolicyStore()))
    client = TestClient(app)

    def call(who, method, path, body=None):
        return client.request(method, f"/api/v1{path}", json=body, headers={"x-api-key": KEYS[who]} if who else {})
    return call


PROPOSAL = {"manifests": FIRST.to_dict()["manifests"], "destinations": [], "note": "describe the CRM"}


def test_roles_through_the_api(api):
    assert api("bob", "POST", "/policies", PROPOSAL).status_code == 403
    created = api("ann", "POST", "/policies", PROPOSAL)
    assert created.status_code == 201 and created.json()["author"] == operator_id("ann-key")
    assert created.json()["dry_run"]["attacks_let_through"] == []
    path = f"/policies/{created.json()['version_id']}"
    assert api("ann", "POST", f"{path}/decision", {"approved": True}).status_code == 403          # her own version
    assert api("eve", "POST", f"{path}/decision", {"approved": True}).status_code == 403
    assert api("bob", "POST", f"{path}/activate", {}).status_code == 403
    assert api("ann", "POST", f"{path}/activate", {}).status_code == 409                          # not reviewed yet
    assert api("bob", "POST", f"{path}/decision", {"approved": True}).json()["status"] == "approved"
    assert api("ann", "POST", f"{path}/activate", {}).json()["status"] == "live"
    assert api("eve", "GET", "/policies").json()["versions"][0]["status"] == "live"
    assert api("eve", "GET", "/policies/live").json()["manifests"] == PROPOSAL["manifests"]
    assert api("eve", "GET", "/policies/pol_missing").status_code == 404
    events = [e for e in api("eve", "GET", "/gateway/audit").json()["events"] if e["event_type"] == "policy.change"]
    assert [(e["action"], e["decision"]) for e in reversed(events)][-5:] == [
        ("policy.propose", "allow"), ("policy.approve", "block"), ("policy.activate", "block"), ("policy.approve", "allow"),
        ("policy.activate", "allow")]
    assert not any(key in str(events) for key in KEYS.values())


def test_bad_proposals_are_refused(api):
    bad = {**PROPOSAL, "manifests": [{**PROPOSAL["manifests"][0], "readers": ["everybody"]}]}
    assert api("ann", "POST", "/policies", bad).status_code == 422
    assert api("ann", "POST", "/policies", {**PROPOSAL, "manifests": PROPOSAL["manifests"] * 2}).status_code == 422
    assert api("ann", "POST", "/policies", {"manifests": [], "destinations": []}).status_code == 422   # no note


def test_without_operator_keys_nobody_can_review(api, monkeypatch):
    version = api("ann", "POST", "/policies", PROPOSAL).json()["version_id"]                  # so it is not self-review
    monkeypatch.setattr(settings, "operators", None)
    assert api(None, "POST", f"/policies/{version}/decision", {"approved": True}).status_code == 403


def test_required_governance_closes_the_direct_way(api, monkeypatch):
    assert api("ann", "GET", "/policies").json()["governance"] == "off"
    monkeypatch.setattr(settings, "policy_governance", "required")
    for path, body in (("/flow/manifests", PROPOSAL["manifests"][0]), ("/flow/destinations", {"pattern": "x", "audience": ["*"]})):
        assert api("ann", "POST", path, body).status_code == 409


def test_required_governance_does_not_start_half_configured():
    with StandIn() as stand_in:
        store = stand_in.store()
        two = {"policy_governance": "required", "api_key": None, "operators": "a:admin,b:reviewer"}
        make_live(PolicyVersions(FlowEngine(), store), FIRST)
        started = services.build_policy_versions(Settings(**two), store, FlowEngine())
        assert started.live.read() == FIRST                                                  # and it restores the policy
        for changes, with_store in (({}, None), ({"operators": "a:admin"}, store), ({"operators": "a:admin,b:viewer"}, store),
                                    ({"policy_governance": "maybe"}, store)):
            with pytest.raises(ValueError):
                services.build_policy_versions(Settings(**{**two, **changes}), with_store, FlowEngine())
