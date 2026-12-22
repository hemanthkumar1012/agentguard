"""One approval means one execution, however many workers share the database.

Each worker is an ApprovalStore over the real Supabase client and the server in tests/supabase_stand_in.py.
"""
from datetime import datetime, timedelta, timezone
from threading import Barrier, Thread

import pytest

from app.approvals import ApprovalStore
from app.audit import AuditLedger
from app.domain import ActionRequest, Decision
from app.gateway import ToolGateway
from app.identity import AgentRegistry
from tests.supabase_stand_in import StandIn


@pytest.fixture
def database():
    with StandIn() as stand_in:
        yield stand_in


def worker(database, ttl_seconds=900) -> ApprovalStore:
    return ApprovalStore(ttl_seconds, store=database.store())


REQUEST = ActionRequest(agent_id="agt", action="export_data", target="crm")


def approved(store):
    item = store.create("agt", None, store.fingerprint(REQUEST))
    store.decide(item.approval_id, True, "reviewer")
    return item.approval_id


def test_a_second_worker_cannot_consume_the_same_approval(database):
    a, b = worker(database), worker(database)
    approval_id = approved(a)
    b.get(approval_id)                                            # b has seen it while it was still approved
    a.consume(approval_id, REQUEST)
    with pytest.raises(ValueError, match="consumed"):
        b.consume(approval_id, REQUEST)
    assert database.tables["approvals"][0]["status"] == "consumed"


def test_simultaneous_requests_get_exactly_one_execution(database):
    """All workers read 'approved' first, so only the database can pick the winner."""
    workers = [worker(database) for _ in range(6)]
    registry = AgentRegistry()
    agent = registry.register("a", "t", permissions={"echo"}).agent_id
    request = ActionRequest(agent_id=agent, action="echo", target="crm", data_classification="pii", risk_score=45)
    gateways = [ToolGateway(registry, AuditLedger(), approvals=w) for w in workers]
    pending = gateways[0].authorize(request).decision
    assert pending.decision == Decision.REQUIRE_APPROVAL
    workers[1].decide(pending.approval_id, True, "reviewer")
    request = request.model_copy(update={"approval_id": pending.approval_id})
    decisions = []
    # used once: the losers read again to say why they lost
    database.reads_meet = Barrier(len(workers), action=lambda: setattr(database, "reads_meet", None))

    def run(gateway):
        decisions.append(gateway.authorize(request, consume_approval=True).decision)

    threads = [Thread(target=run, args=(g,)) for g in gateways]
    for t in threads:
        t.start()
    for t in threads:
        t.join(15)
    assert [d.decision for d in decisions].count(Decision.ALLOW) == 1, decisions
    assert sum(d.decision == Decision.BLOCK and "consumed" in d.reason for d in decisions) == len(workers) - 1


def test_a_decision_made_on_another_worker_is_seen_and_is_final(database):
    a, b = worker(database), worker(database)
    item = a.create("agt", None, a.fingerprint(REQUEST))
    b.decide(item.approval_id, False, "reviewer-b", "no")
    assert a.get(item.approval_id).status == "denied"
    with pytest.raises(ValueError, match="already denied"):
        a.decide(item.approval_id, True, "reviewer-a")
    with pytest.raises(ValueError, match="denied"):
        a.consume(item.approval_id, REQUEST)
    assert database.tables["approvals"][0]["decided_by"] == "reviewer-b"


def test_two_reviewers_at_the_same_moment_get_one_decision(database, monkeypatch):
    a, b = worker(database), worker(database)
    item = a.create("agt", None, a.fingerprint(REQUEST))
    original = a.store.transition_approval

    def b_is_faster(*args, **kwargs):
        monkeypatch.undo()
        b.decide(item.approval_id, False, "reviewer-b")
        return original(*args, **kwargs)

    monkeypatch.setattr(a.store, "transition_approval", b_is_faster)
    with pytest.raises(ValueError, match="already denied"):
        a.decide(item.approval_id, True, "reviewer-a")
    assert database.tables["approvals"][0]["status"] == "denied"


def test_expiry_never_overwrites_a_consumed_approval(database):
    a, b = worker(database), worker(database)
    approval_id = approved(a)
    stale = b.get(approval_id)
    a.consume(approval_id, REQUEST)
    stale.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    assert b._expire(stale).status == "consumed"
    assert database.tables["approvals"][0]["status"] == "consumed"


def test_an_approval_that_ran_out_is_refused_and_recorded(database):
    a = worker(database)
    approval_id = approved(a)
    database.tables["approvals"][0]["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    with pytest.raises(ValueError, match="expired"):
        worker(database).consume(approval_id, REQUEST)
    assert database.tables["approvals"][0]["status"] == "expired"


def test_the_list_shows_what_other_workers_did(database):
    a, b = worker(database), worker(database)
    approval_id = approved(a)
    assert [x.status for x in b.list()] == ["approved"]
    a.consume(approval_id, REQUEST)
    assert [x.status for x in b.list()] == ["consumed"]


def test_one_process_without_a_database_still_allows_one_use():
    store = ApprovalStore()
    approval_id = approved(store)
    results = []

    def use():
        try:
            results.append(store.consume(approval_id, REQUEST).status)
        except ValueError as exc:
            results.append(str(exc))

    threads = [Thread(target=use) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("consumed") == 1
