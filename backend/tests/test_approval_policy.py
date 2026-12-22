"""An approval counts only for the policy it was given under: a change means a human must look again."""
import pytest

from app.approvals import ApprovalStore
from app.audit import AuditLedger
from app.config import settings
from app.domain import ActionRequest, Decision
from app.flow.engine import FlowEngine
from app.flow.labels import Capability as C, ToolManifest
from app.flow.session import FlowStateUnavailable
from app.gateway import FLOW_STATE_UNAVAILABLE_REASON, ToolGateway
from app.identity import AgentRegistry
from tests.supabase_stand_in import StandIn

LEDGER = ToolManifest("erp", "read_ledger", frozenset({C.READS_PRIVATE}), readers=frozenset({"domain:acme.com"}))
MAIL = ToolManifest("gmail", "send_email", frozenset({C.EGRESS}), destination_field="to")


class World:
    """A session that has read the ledger wants to mail an outside accountant: approval needed (F2)."""

    def __init__(self, store=None):
        self.registry = AgentRegistry()
        self.agent = self.registry.register("books", "team", permissions={"read_ledger", "send_email"}).agent_id
        self.approvals = ApprovalStore(store=store)
        self.flow = FlowEngine(mode="enforce")
        for manifest in (LEDGER, MAIL):
            self.flow.manifests.register(manifest)
        self.gateway = ToolGateway(self.registry, AuditLedger(), approvals=self.approvals, flow=self.flow)
        self.gateway.authorize(ActionRequest(agent_id=self.agent, tool="erp", action="read_ledger", target="erp"))

    def send(self, approval_id=None, consume=True):
        return self.gateway.authorize(ActionRequest(
            agent_id=self.agent, tool="gmail", action="send_email", target="gmail", approval_id=approval_id,
            execution_payload={"to": "ca@audit.example", "body": "summary"}), consume_approval=consume).decision

    def approved(self):
        asked = self.send()
        assert asked.decision == Decision.REQUIRE_APPROVAL
        self.approvals.decide(asked.approval_id, True, "reviewer")
        return asked.approval_id


@pytest.fixture
def world():
    return World()


def narrow_mail(world):
    world.flow.manifests.register(ToolManifest("gmail", "send_email", frozenset({C.EGRESS, C.MUTATES}), destination_field="to"))


def rename_audience(world):
    world.flow.destinations.register("*@audit.example", {"group:auditors"})


def new_version(world):
    settings.policy_version = "2027.01"


@pytest.mark.parametrize("change", [narrow_mail, rename_audience, new_version])
def test_a_policy_change_cancels_an_approval_given_before_it(world, change, monkeypatch):
    monkeypatch.setattr(settings, "policy_version", settings.policy_version)       # restored afterwards
    approval_id = world.approved()
    change(world)
    for consume in (False, True):
        refused = world.send(approval_id, consume)
        assert refused.decision == Decision.BLOCK and "policy changed" in refused.reason
    again = world.approved()                                                       # asking again works
    assert again != approval_id and world.send(again).decision == Decision.ALLOW


def test_without_a_change_the_approval_works_once(world):
    approval_id = world.approved()
    assert world.send(approval_id).decision == Decision.ALLOW
    assert "consumed" in world.send(approval_id).reason


def test_a_change_to_an_unrelated_tool_or_destination_does_not_cancel_it(world):
    approval_id = world.approved()
    world.flow.manifests.register(ToolManifest("jira", "create", frozenset({C.EGRESS})))
    world.flow.destinations.register("*@partner.example", {"group:partner"})
    assert world.send(approval_id).decision == Decision.ALLOW


def test_a_changed_request_is_reported_as_such(world):
    approval_id = world.approved()
    narrow_mail(world)
    other = world.gateway.authorize(ActionRequest(
        agent_id=world.agent, tool="gmail", action="send_email", target="gmail", approval_id=approval_id,
        execution_payload={"to": "ca@audit.example", "body": "something else"})).decision
    assert "does not match this request" in other.reason


def test_unreadable_policy_blocks_instead_of_trusting_the_approval(world, monkeypatch):
    approval_id = world.approved()

    def unavailable(request):
        raise FlowStateUnavailable("down", "timeout")

    monkeypatch.setattr(world.flow, "policy_for", unavailable)
    decision = world.send(approval_id)
    assert decision.decision == Decision.BLOCK and decision.reason == FLOW_STATE_UNAVAILABLE_REASON
    assert "flow-state:timeout" in decision.risk_factors
    monkeypatch.undo()
    assert world.send(approval_id).decision == Decision.ALLOW                      # and it was not used up


def test_the_binding_is_kept_in_the_existing_database_column():
    with StandIn() as database:
        world = World(database.store())
        approval_id = world.approved()
        row = database.tables["approvals"][0]
        assert set(row) <= {"id", "created_at", "approval_id", "event_id", "requested_by", "request_fingerprint", "status", "decision_note",
                            "expires_at", "decided_by", "decided_at", "consumed_at"}                 # no migration needed
        stored = world.approvals.get(approval_id)
        assert len(stored.request_fingerprint) == 64 and stored.policy_fingerprint
        rename_audience(world)
        assert "policy changed" in world.send(approval_id).reason
        # a row written by the previous release has no policy part: it cannot be verified
        again = world.approved()
        old = next(r for r in database.tables["approvals"] if r["approval_id"] == again)
        old["request_fingerprint"] = old["request_fingerprint"].split(":")[0]
        assert "policy changed" in world.send(again).reason
