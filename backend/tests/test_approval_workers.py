"""One approval means one execution, however many workers share the database.

Each worker is an ApprovalStore over the real Supabase client. The client talks HTTP to a small server
in this process that does what PostgREST does with the requests used here: a filtered PATCH changes only
matching rows, one request at a time, and returns the rows it changed. It is a stand-in, not Supabase.
"""
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from threading import Barrier, Lock, Thread
from urllib.parse import parse_qsl, urlparse

import pytest
from supabase import create_client

from app.approvals import ApprovalStore
from app.audit import AuditLedger
from app.domain import ActionRequest, Decision
from app.gateway import ToolGateway
from app.identity import AgentRegistry
from app.supabase_store import SupabaseStore

FAKE_KEY = "eyJhbGciOiJub25lIn0.eyJyb2xlIjoidGVzdCJ9.dGVzdA"       # shaped like a JWT, signs nothing


class Database:
    def __init__(self):
        self.rows, self.lock, self.reads_meet = [], Lock(), None
        database = self

        class Handler(BaseHTTPRequestHandler):
            def handle_request(self):
                body = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or "null")
                filters = [(k, v) for k, v in parse_qsl(urlparse(self.path).query) if k not in {"select", "limit", "order", "columns"}]
                with database.lock:
                    rows = [r for r in database.rows if all(database.matches(r, k, v) for k, v in filters)]
                    if self.command == "POST":
                        rows = [body] if isinstance(body, dict) else body
                        database.rows += rows
                    elif self.command == "PATCH":
                        for row in rows:
                            row.update(body)
                    payload = json.dumps(rows).encode()
                meet = database.reads_meet
                if self.command == "GET" and meet:
                    meet.wait(5)                  # every worker has read before any may write
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = do_PATCH = handle_request

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        Thread(target=self.server.serve_forever, daemon=True).start()

    @staticmethod
    def matches(row, column, condition):
        operator, _, value = condition.partition(".")
        assert operator in {"eq", "is"}, condition
        return row.get(column) is None if operator == "is" else row.get(column) == value

    def worker(self, ttl_seconds=900) -> ApprovalStore:
        client = create_client(f"http://127.0.0.1:{self.server.server_port}", FAKE_KEY)
        return ApprovalStore(ttl_seconds, store=SupabaseStore(client))


@pytest.fixture
def database():
    database = Database()
    yield database
    database.server.shutdown()
    database.server.server_close()


REQUEST = ActionRequest(agent_id="agt", action="export_data", target="crm")


def approved(worker):
    item = worker.create("agt", None, worker.fingerprint(REQUEST))
    worker.decide(item.approval_id, True, "reviewer")
    return item.approval_id


def test_a_second_worker_cannot_consume_the_same_approval(database):
    a, b = database.worker(), database.worker()
    approval_id = approved(a)
    b.get(approval_id)                                            # b has seen it while it was still approved
    a.consume(approval_id, REQUEST)
    with pytest.raises(ValueError, match="consumed"):
        b.consume(approval_id, REQUEST)
    assert database.rows[0]["status"] == "consumed"


def test_simultaneous_requests_get_exactly_one_execution(database):
    """All workers read 'approved' first, so only the database can pick the winner."""
    workers = [database.worker() for _ in range(6)]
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
    a, b = database.worker(), database.worker()
    item = a.create("agt", None, a.fingerprint(REQUEST))
    b.decide(item.approval_id, False, "reviewer-b", "no")
    assert a.get(item.approval_id).status == "denied"
    with pytest.raises(ValueError, match="already denied"):
        a.decide(item.approval_id, True, "reviewer-a")
    with pytest.raises(ValueError, match="denied"):
        a.consume(item.approval_id, REQUEST)
    assert database.rows[0]["decided_by"] == "reviewer-b"


def test_two_reviewers_at_the_same_moment_get_one_decision(database, monkeypatch):
    a, b = database.worker(), database.worker()
    item = a.create("agt", None, a.fingerprint(REQUEST))
    original = a.store.transition_approval

    def b_is_faster(*args, **kwargs):
        monkeypatch.undo()
        b.decide(item.approval_id, False, "reviewer-b")
        return original(*args, **kwargs)

    monkeypatch.setattr(a.store, "transition_approval", b_is_faster)
    with pytest.raises(ValueError, match="already denied"):
        a.decide(item.approval_id, True, "reviewer-a")
    assert database.rows[0]["status"] == "denied"


def test_expiry_never_overwrites_a_consumed_approval(database):
    a, b = database.worker(), database.worker()
    approval_id = approved(a)
    stale = b.get(approval_id)
    a.consume(approval_id, REQUEST)
    stale.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    assert b._expire(stale).status == "consumed"
    assert database.rows[0]["status"] == "consumed"


def test_an_approval_that_ran_out_is_refused_and_recorded(database):
    a = database.worker()
    approval_id = approved(a)
    database.rows[0]["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    with pytest.raises(ValueError, match="expired"):
        database.worker().consume(approval_id, REQUEST)
    assert database.rows[0]["status"] == "expired"


def test_the_list_shows_what_other_workers_did(database):
    a, b = database.worker(), database.worker()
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
