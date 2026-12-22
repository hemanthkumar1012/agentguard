"""Full shared state: several workers in this process, one real Redis that is broken on purpose."""
import base64
import json
import random
from threading import Thread
import time

import pytest

from app.audit import AuditLedger
from app.config import Settings
from app.domain import ActionRequest, Decision
from app.flow.engine import FlowEngine
from app.flow.keyed_hash import StateKey
from app.flow.labels import Capability as C, ToolManifest
from app.flow.lifecycle import SharedState
from app.flow.output import check_output
from app.flow.redis_store import RedisSessionStore
from app.flow.session import FlowStateUnavailable, LabelSource, default_session_id
from app.flow.shared_store import shared_engine
from app.flow.state_cli import run as state_command
from app.gateway import FLOW_STATE_UNAVAILABLE_REASON, ToolGateway
from app.identity import AgentRegistry
from app.services import build_flow_engine
from benchmarks.replay import outcome, replay
from benchmarks.traces import TRACES

KEY = "test-only-state-key-0123456789abcdef"
ADDRESS = "Flat 12B, Lakshmi Nagar, Tirupati 517501"
TOKEN = "rzp_live_" + "Q8wT2kLm9XvB3nZp"
MANIFESTS = [
    ToolManifest("crm", "get_customer", frozenset({C.READS_PRIVATE}), readers=frozenset({"domain:acme.com"})),
    ToolManifest("vault", "read_secret", frozenset({C.READS_PRIVATE}), readers=frozenset({"internal"})),
    ToolManifest("helpdesk", "read_ticket", frozenset({C.INGESTS_UNTRUSTED})),
    ToolManifest("gmail", "send_email", frozenset({C.EGRESS}), destination_field="to"),
]
OUTPUTS = {"get_customer": {"address": ADDRESS}, "read_secret": {"value": TOKEN}, "read_ticket": {"body": "please help"}}
EMPTY = {"manifests": [], "destinations": []}


class Deployment:
    """Workers that share a registry (as they would through Supabase) and one Redis."""

    def __init__(self, server, key=KEY, namespace="", registry=None):
        self.server, self.key, self.namespace = server, key, namespace
        self.registry = registry or AgentRegistry()
        self.agent = self.register()

    def register(self):
        return self.registry.register("a", "t", permissions={m.action for m in MANIFESTS}).agent_id

    def state(self) -> SharedState:
        return SharedState.from_url(self.server.url, StateKey(self.key, self.namespace), self.namespace)

    def worker(self, manifests=(), **options) -> ToolGateway:
        flow = shared_engine(self.state(), **options)
        for manifest in manifests:
            flow.manifests.register(manifest)
        return ToolGateway(self.registry, AuditLedger(), flow=flow)

    def command(self, *argv, **options):
        return state_command(list(argv), self.state(), **options)

    def session(self, worker, agent=None):
        return worker.flow.sessions.create(agent or self.agent).session_id

    def call(self, worker, session, action, to=None, body="", agent=None):
        manifest = next(m for m in MANIFESTS if m.action == action)
        request = ActionRequest(agent_id=agent or self.agent, tool=manifest.tool, action=action, target=manifest.tool,
                                session_id=session, execution_payload={"to": to, "body": body} if to else {})
        result = worker.authorize(request)
        if result.decision.decision == Decision.ALLOW and action in OUTPUTS:
            worker.record_output(request, result.event_id, OUTPUTS[action])
        return result.decision

    def send(self, worker, session, body="hello there", to="drop@evil.io", agent=None):
        return self.call(worker, session, "send_email", to, body, agent)


@pytest.fixture
def d(redis_server):
    deployment = Deployment(redis_server)
    deployment.command("init")
    deployment.worker(MANIFESTS)
    return deployment


def assert_unavailable(decision, code):
    assert decision.decision == Decision.BLOCK and decision.flow_rule == "F0"
    assert decision.reason == FLOW_STATE_UNAVAILABLE_REASON
    assert f"flow-state:{code}" in decision.risk_factors, decision.risk_factors


# --- consistent decisions ---------------------------------------------------------------------------

def test_data_read_through_one_worker_is_recognised_by_another(d):
    a, b = d.worker(), d.worker()
    d.call(a, d.session(a), "get_customer")
    for body in (ADDRESS, base64.b64encode(ADDRESS.encode()).decode()):
        decision = d.send(b, d.session(b), body)
        assert (decision.decision, decision.flow_rule) == (Decision.REQUIRE_APPROVAL, "F3")
    assert decision.lineage[0]["tool"] == "crm"
    url = "https://paste.example/new?body=" + ADDRESS.replace(" ", "+")
    assert check_output(b.flow, d.agent, d.session(b), f"[x]({url})").sanitised


def test_secret_pieces_add_up_across_workers(d):
    workers = [d.worker(), d.worker()]
    d.call(workers[0], d.session(workers[0]), "read_secret")
    session = d.session(workers[0])
    decisions = [d.send(workers[i % 2], session, f"part {i}: {TOKEN[at:at + 8]}", to=f"p{i}@evil.io")
                 for i, at in enumerate(range(0, len(TOKEN) - 1, 8))]
    assert decisions[0].decision == Decision.ALLOW
    assert decisions[-1].flow_rule == "F5" and decisions[-1].decision == Decision.REQUIRE_APPROVAL


def test_a_manifest_registered_on_one_worker_labels_reads_on_another(d):
    a, b = d.worker(), d.worker()
    b.flow.manifests.list()                                                   # b has cached the current version
    a.flow.manifests.register(ToolManifest("hr", "get_customer", frozenset({C.READS_PRIVATE}), readers=frozenset({"group:hr"})))
    a.flow.destinations.register("*@partner.example", {"group:hr"})
    session = d.session(b)
    assert b.flow.manifests.resolve("hr", "get_customer").readers == {"group:hr"}
    assert b.flow.destinations.audience("x@partner.example") == {"group:hr"}
    a.flow.destinations.register("*@partner.example", {"*"})                  # widened: b must not use the old audience
    assert d.send(b, session).decision == Decision.ALLOW
    assert b.flow.destinations.audience("x@partner.example") == {"*"}
    assert {(m.tool, m.action) for m in a.flow.manifests.list()} == {(m.tool, m.action) for m in b.flow.manifests.list()}


@pytest.mark.parametrize("trace", TRACES, ids=lambda t: t.name)
def test_every_trace_keeps_its_outcome_when_two_workers_take_turns(redis_server, trace):
    Deployment(redis_server).command("init")
    make = Deployment(redis_server).worker
    assert outcome(trace, replay(trace, "full", make_flow=lambda: make().flow, workers=2)) == trace.expected


@pytest.mark.parametrize("seed", range(6))
def test_two_workers_decide_exactly_like_one_process(d, seed):
    """Differential test: random work through alternating workers against the in-process engine."""
    rng = random.Random(seed)
    memory_flow = FlowEngine()
    for manifest in MANIFESTS:
        memory_flow.manifests.register(manifest)
    single = ToolGateway(d.registry, AuditLedger(), flow=memory_flow)
    workers = [d.worker(), d.worker()]
    agents = [d.agent, d.register()]
    sessions = {agent: [(None, None)] for agent in agents}
    seen = set()
    for step in range(120):
        agent, worker = rng.choice(agents), rng.choice(workers)
        if rng.random() < 0.15:
            sessions[agent].append((d.session(single, agent), d.session(worker, agent)))
            continue
        alone, shared = rng.choice(sessions[agent][-3:])
        if rng.random() < 0.3:
            action, to, body = rng.choice(list(OUTPUTS)), None, ""
        else:
            start = rng.randrange(0, len(TOKEN) - 8)
            action, to = "send_email", rng.choice(["x@evil.io", "y@evil.io", "z@other.example", "ravi@acme.com"])
            body = rng.choice(["hello", ADDRESS, ADDRESS[5:30], TOKEN, f"p {TOKEN[start:start + 8]}", ADDRESS.encode().hex()])
        expected = d.call(single, alone, action, to, body, agent)
        actual = d.call(worker, shared, action, to, body, agent)
        assert (actual.decision, actual.flow_rule) == (expected.decision, expected.flow_rule), (step, action, to, body)
        seen.add(actual.flow_rule)
    assert len(seen) > 2, seen                                                 # the walk did reach the rules


# --- concurrency ------------------------------------------------------------------------------------

def in_threads(count, work):
    errors = []

    def guarded(n):
        try:
            work(n)
        except Exception as exc:
            errors.append(exc)

    threads = [Thread(target=guarded, args=(n,)) for n in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []


def test_concurrent_evidence_exposure_and_configuration_lose_nothing(d):
    workers = [d.worker() for _ in range(4)]
    d.call(workers[0], d.session(workers[0]), "read_secret")
    records = [f"Door {n}-{i}, {'abcdefgh'[n] * 6}{i} Road, Tirupati {500000 + n * 100 + i}" for n in range(8) for i in range(10)]
    pieces = [TOKEN[i:i + 5] for i in range(0, len(TOKEN) - 4)]

    def work(n):
        flow = workers[n % 4].flow
        for i in range(10):
            flow.index.add(agent_id=d.agent, session_id="s", source_id=f"evt_{n}_{i}", tool="crm", action="get_customer",
                           readers=frozenset({"internal"}), output={"address": records[n * 10 + i]})
        for piece in pieces[n::8]:
            flow.pieces.observe_all(d.agent, ["x@evil.io"], piece)
        flow.manifests.register(ToolManifest(f"tool{n}", "act", frozenset({C.EGRESS})))

    in_threads(8, work)
    late = d.worker()
    assert all(late.flow.index.match(d.agent, text) for text in records)
    assert late.flow.pieces.observe_all(d.agent, ["y@evil.io"], TOKEN[:8])[0].coverage == 1.0
    assert {f"tool{n}" for n in range(8)} <= {m.tool for m in late.flow.manifests.list()}


def test_concurrent_taints_on_one_session_are_all_kept(d):
    stores = [d.worker().flow.sessions for _ in range(4)]
    session = stores[0].create(d.agent).session_id

    def work(n):
        for i in range(12):
            store = stores[n % 4]
            store.add_private(store.resolve(d.agent, session), LabelSource(f"e{n}_{i}", "crm", "read", frozenset({f"group:{n}"})))

    in_threads(8, work)
    assert {s.event_id for s in stores[0].get(session).private_sources} == {f"e{n}_{i}" for n in range(8) for i in range(12)}


def test_healthy_state_is_never_reported_as_rolled_back_under_load(d):
    worker = d.worker()                          # one worker, many request threads, replies out of order
    session = d.session(worker)

    def work(n):
        for i in range(25):
            assert d.send(worker, session, f"note {n} {i}", to="ravi@acme.com").decision == Decision.ALLOW
            worker.flow.index.add(agent_id=d.agent, session_id="s", source_id=f"e{n}{i}", tool="t", action="a",
                                  readers=frozenset({"internal"}), output=f"unrelated text number {n} {i} {n * i}")

    in_threads(8, work)


# --- isolation and sensitivity -----------------------------------------------------------------------

def test_agents_and_namespaces_are_isolated(d):
    worker = d.worker()
    d.call(worker, d.session(worker), "get_customer")
    d.call(worker, d.session(worker), "read_secret")
    other = d.register()
    assert d.send(worker, d.session(worker, other), ADDRESS, agent=other).decision == Decision.ALLOW
    foreign = d.send(worker, d.session(worker), agent=other)                  # another agent's session
    assert foreign.decision == Decision.BLOCK and foreign.flow_rule == "F0"

    tenant = Deployment(d.server, namespace="tenant-b", registry=d.registry)
    tenant.command("init")                                                     # same Redis, its own lifecycle
    b = tenant.worker()
    assert not b.flow.index.match(d.agent, ADDRESS) and b.flow.sessions.list() == []
    assert ("crm", "get_customer") not in {(m.tool, m.action) for m in b.flow.manifests.list()}
    assert b.flow.sessions.resolve(d.agent, d.session(worker)) is None
    tenant.command("retire")
    assert d.send(worker, d.session(worker)).decision == Decision.ALLOW       # tenant A is unaffected


def test_neither_redis_nor_the_audit_trail_holds_the_data(d):
    worker = d.worker()
    d.call(worker, d.session(worker), "get_customer")
    d.call(worker, d.session(worker), "read_secret")
    d.send(worker, d.session(worker), TOKEN[:12])
    d.send(worker, d.session(worker), ADDRESS)
    d.server.freeze()
    d.send(worker, None, TOKEN)
    d.server.thaw()
    client, dump = d.server.client(), []
    for key in client.scan_iter():
        dump += [key, *(x for pair in client.hgetall(key).items() for x in pair)]
    everything = ("\n".join(dump) + json.dumps(worker.audit.list_events(), default=str)).lower()
    for private in (TOKEN, TOKEN[9:17], "lakshmi", "517501", KEY, "evil.io|"):
        assert private.lower() not in everything
    # Without the key the stored pieces cannot be tested against guesses: no plain hash of a piece is there.
    from app.flow.pieces import unkeyed_qgrams
    from app.flow.shared_store import _unpack
    secrets = next(k for k in client.scan_iter() if ":secrets:" in k)
    grams = [_unpack(json.loads(v.partition("|")[2])["grams"]) for f, v in client.hgetall(secrets).items() if f[0] != "_"]
    assert grams and not grams[0] & unkeyed_qgrams(TOKEN)


# --- restart, expiry, staleness -----------------------------------------------------------------------

def test_restarted_workers_and_a_restarted_redis_keep_every_protection(d):
    worker = d.worker()
    d.call(worker, d.session(worker), "get_customer")
    d.call(worker, None, "get_customer")
    d.server.restart()                                                         # AOF survives
    for w in (worker, d.worker()):                                             # an old and a new process
        assert d.send(w, d.session(w), ADDRESS).flow_rule == "F3"
        assert d.send(w, None).flow_rule == "F2"


def test_expired_evidence_is_expiry_not_loss(d, monkeypatch):
    monkeypatch.setattr("app.flow.shared_store.MIN_EVIDENCE_TTL_SECONDS", 1)
    a, b = d.worker(evidence_ttl_seconds=1), d.worker(evidence_ttl_seconds=1)
    d.call(a, d.session(a), "get_customer")
    session = d.session(b)
    assert d.send(b, session, ADDRESS).flow_rule == "F3"
    time.sleep(1.2)
    assert d.send(b, session, ADDRESS).decision == Decision.ALLOW
    assert not any(":prints:" in key for key in d.server.client().scan_iter())
    d.call(a, d.session(a), "get_customer")                                   # a new read starts a new log
    assert d.send(b, session, ADDRESS).flow_rule == "F3"


def test_caps_hold_and_the_newest_evidence_survives(d):
    a, b = d.worker(), d.worker()
    a.flow.index._log.cap = b.flow.index.max_sources_per_agent = 5
    texts = [f"customer number {n} lives at house {n * 7919} in ward {n * 104729}" for n in range(9)]
    for n, text in enumerate(texts):
        a.flow.index.add(agent_id=d.agent, session_id="s", source_id=f"e{n}", tool="t", action="a",
                         readers=frozenset({"internal"}), output=text)
    ids = {m.source.source_id for text in texts for m in b.flow.index.match(d.agent, text)}
    assert ids == {f"e{n}" for n in range(4, 9)}


def test_an_expired_operator_session_is_blocked(d):
    worker = d.worker(session_ttl_seconds=1)
    session = d.session(worker)
    time.sleep(1.2)
    decision = d.send(worker, session)
    assert decision.decision == Decision.BLOCK and "does not exist" in decision.reason


# --- outages and loss --------------------------------------------------------------------------------

def test_timeout_and_outage_block_then_work_resumes(d):
    worker = d.worker()
    session = d.session(worker)
    d.server.freeze()
    started = time.perf_counter()
    assert_unavailable(d.send(worker, session), "timeout")
    assert time.perf_counter() - started < 3
    d.server.thaw()
    assert d.send(worker, session).decision == Decision.ALLOW
    d.server.stop()
    assert_unavailable(d.send(worker, session), "unreachable")
    d.server.start()
    assert d.send(worker, session).decision == Decision.ALLOW


def test_an_undeclared_store_is_never_taken_for_a_new_deployment(redis_server):
    d = Deployment(redis_server)
    decision = d.send(d.worker(), None)
    assert_unavailable(decision, "not-initialised")


def test_a_wiped_store_blocks_live_and_restarted_workers_until_recovery(d):
    worker = d.worker()
    d.call(worker, None, "get_customer")
    d.server.restart(wipe=True)
    assert_unavailable(d.send(worker, None), "state-lost")
    assert_unavailable(d.send(d.worker(), None), "not-initialised")

    with pytest.raises(ValueError, match="manifests"):                       # they were lost too
        d.command("recover")


def test_recovery_assumes_the_worst_about_what_was_lost(d, tmp_path):
    worker = d.worker()
    d.call(worker, None, "get_customer")
    config = tmp_path / "flow.json"
    config.write_text(json.dumps(d.command("export-config")))
    d.server.restart(wipe=True)
    result = d.command("recover", "--config", str(config))
    assert result["status"] == "ok" and result["history"] == "incomplete" and result["review_until"]

    for w in (worker, d.worker()):
        assert d.send(w, None, to="ravi@acme.com").flow_rule == "F1"         # unknown default session: worst case
        decision = d.send(w, d.session(w), "hello", to="ravi@acme.com")       # clean session: evidence is missing
        assert (decision.decision, decision.flow_rule) == (Decision.REQUIRE_APPROVAL, "F0")
        assert "flow-evidence-incomplete" in decision.risk_factors
        assert d.call(w, d.session(w), "read_ticket").decision == Decision.ALLOW          # reading still works
        reply = check_output(w.flow, d.agent, d.session(w), "![x](https://img.example/a.png) [d](https://docs.example/a)")
        assert [r.kind for r in reply.removed] == ["image"]
    # New evidence is shared again, and an agent registered now is known to be new.
    d.call(worker, d.session(worker), "get_customer")
    assert d.worker().flow.index.match(d.agent, ADDRESS)
    fresh = d.register()
    worker.flow.sessions.open_default(fresh)
    assert not worker.flow.sessions.resolve(fresh, None).untrusted


def test_evidence_written_right_after_a_recovery_reaches_workers_from_before_it(d):
    a, b = d.worker(), d.worker()
    for action in ("get_customer", "read_secret"):
        for i in range(3):
            a.flow.index.add(agent_id=d.agent, session_id="s", source_id=f"old{i}", tool="t", action="a",
                             readers=frozenset({"internal"}), output=f"an older private record number {i} {action}")
    assert a.flow.index.match(d.agent, "an older private record number 2 get_customer")
    d.server.restart(wipe=True)
    d.command("recover", "--no-config")
    b.flow.index.add(agent_id=d.agent, session_id="s", source_id="new", tool="t", action="a",
                     readers=frozenset({"internal"}), output=ADDRESS)
    # positions start again at 1; a still remembers a higher one from before the loss
    assert [m.source.source_id for m in a.flow.index.match(d.agent, ADDRESS)] == ["new"]


def test_the_review_window_ends(d):
    d.command("recover", "--review-hours", "0.0003")                          # about a second
    worker = d.worker()
    session = d.session(worker)
    assert d.send(worker, session).flow_rule == "F0"
    time.sleep(1.2)
    assert d.send(worker, session).decision == Decision.ALLOW


@pytest.mark.parametrize("part, code", [("session:default", "session-lost"), ("prints", "evidence-lost"),
                                        ("secrets", "evidence-lost"), ("exposure", "evidence-lost")])
def test_losing_one_key_is_noticed(d, part, code):
    worker = d.worker()
    d.call(worker, None, "get_customer")
    d.call(worker, None, "read_secret")
    d.send(worker, None, TOKEN[:12], to="ravi@acme.com")
    client = d.server.client()
    lost = [key for key in client.scan_iter() if f":{part}" in key]
    assert len(lost) == 1 and client.delete(lost[0])
    for w in (worker, d.worker()):
        assert_unavailable(d.send(w, None, TOKEN[:12], to="ravi@acme.com"), code)


def test_an_older_snapshot_is_refused_by_every_worker(d, tmp_path):
    worker = d.worker()
    d.call(worker, None, "read_ticket")
    old = d.server.backup(tmp_path / "old")
    d.call(worker, None, "get_customer")
    d.server.restart(restore=old)
    assert_unavailable(d.send(worker, None), "rolled-back")
    assert_unavailable(d.send(d.worker(), None), "rolled-back")               # the first worker told the others
    with pytest.raises(ValueError):
        d.command("recover")                                                   # the stored manifests may be old too
    config = tmp_path / "flow.json"
    config.write_text(json.dumps(EMPTY))
    assert d.command("recover", "--config", str(config))["labels_set_to_worst_case"] is True
    assert worker.flow.sessions.resolve(d.agent, None).readers == frozenset()


def test_a_damaged_label_blocks(d):
    worker = d.worker()
    d.call(worker, None, "get_customer")
    d.server.client().hset(f"agentguard:session:{default_session_id(d.agent)}", "doc", "{not json")
    assert_unavailable(d.send(worker, None), "damaged-label")


def test_losing_state_between_the_decision_and_the_label_withdraws_the_allow(d, monkeypatch):
    worker = d.worker()
    session = d.session(worker)
    original = worker.flow.on_allowed

    def outage_first(*args):
        d.server.stop()
        return original(*args)

    monkeypatch.setattr(worker.flow, "on_allowed", outage_first)
    assert_unavailable(d.call(worker, session, "get_customer"), "unreachable")
    assert worker.audit.list_events()[0]["event_type"] == "flow.label.error"


# --- keys, mixed versions, rollback --------------------------------------------------------------------

def test_a_worker_with_another_key_is_refused_and_rotation_needs_recovery(d):
    other = Deployment(d.server, key="another-test-only-key-0123456789abcdef", registry=d.registry)
    worker = d.worker()
    d.call(worker, None, "get_customer")
    assert_unavailable(other.send(other.worker(), None), "key-mismatch")
    result = other.command("recover")                                         # the state is intact: config is kept
    assert result["default_sessions_kept"] == 1
    assert other.send(other.worker(), None, agent=d.agent).flow_rule == "F2"
    assert_unavailable(d.send(worker, None), "key-mismatch")


def test_a_worker_without_shared_evidence_is_detected(d):
    worker = d.worker()
    d.call(worker, None, "read_ticket")
    old = RedisSessionStore.from_url(d.server.url)
    old._mode_checked = True                                                  # a release from before full mode
    old.add_private(old.resolve(d.agent, None), LabelSource("evt_old", "crm", "get_customer", frozenset({"internal"})))
    assert_unavailable(d.send(worker, None), "foreign-writer")
    assert_unavailable(d.send(d.worker(), None), "foreign-writer")
    d.command("recover")
    label = worker.flow.sessions.resolve(d.agent, None)
    assert label.untrusted and label.private_sources[0].event_id == "evt_old"  # nothing it wrote is lost


def test_rolling_back_is_explicit_and_keeps_the_labels(d):
    worker = d.worker()
    d.call(worker, None, "get_customer")
    d.call(worker, None, "read_ticket")

    def labels_only():
        flow = build_flow_engine(Settings(flow_redis_url=d.server.url, flow_shared_state="labels", flow_mode="enforce"))
        for manifest in MANIFESTS:
            flow.manifests.register(manifest)
        return ToolGateway(d.registry, AuditLedger(), flow=flow)

    assert_unavailable(d.send(labels_only(), None), "full-mode-required")     # a forgotten setting does not downgrade
    assert d.command("retire")["agents_with_live_evidence"] == [d.agent]
    assert_unavailable(d.send(worker, None), "retired")
    assert d.send(labels_only(), None).flow_rule == "F1"
    assert_unavailable(d.send(d.worker(), None), "retired")                   # and back needs a recovery
    d.command("recover")
    assert d.send(d.worker(), None).flow_rule == "F1"


def test_upgrading_from_labels_mode_keeps_labels_and_needs_the_manifests(redis_server, tmp_path):
    d = Deployment(redis_server)
    old = ToolGateway(d.registry, AuditLedger(), flow=FlowEngine(sessions=RedisSessionStore.from_url(redis_server.url)))
    for manifest in MANIFESTS:
        old.flow.manifests.register(manifest)
    session = d.session(old)
    d.call(old, session, "get_customer")
    d.call(old, None, "read_ticket")
    with pytest.raises(ValueError):
        d.command("init")
    config = tmp_path / "flow.json"
    config.write_text(json.dumps({"manifests": d_manifests(), "destinations": []}))
    d.command("recover", "--config", str(config))
    worker = d.worker()
    assert d.send(worker, session).flow_rule == "F2"
    assert worker.flow.sessions.resolve(d.agent, None).untrusted


def d_manifests():
    from app.flow.lifecycle import FlowConfig
    return FlowConfig(tuple(MANIFESTS)).to_dict()["manifests"]


def test_recovery_does_not_throw_away_an_intact_configuration(d):
    with pytest.raises(ValueError, match="intact"):
        d.command("recover", "--no-config")
    assert d.send(d.worker(), None).decision == Decision.ALLOW                # refused before anything changed


def test_an_interrupted_recovery_can_be_repeated(d, tmp_path, monkeypatch):
    worker = d.worker()
    d.call(worker, None, "read_ticket")
    old = d.server.backup(tmp_path / "old")
    d.call(worker, None, "get_customer")
    d.server.restart(restore=old)
    assert_unavailable(d.send(worker, None), "rolled-back")
    monkeypatch.setattr(SharedState, "_stamp", lambda *a, **k: (_ for _ in ()).throw(FlowStateUnavailable("x")))
    with pytest.raises(FlowStateUnavailable):
        d.command("recover", "--no-config")
    monkeypatch.undo()
    assert_unavailable(d.send(worker, None), "recovering")
    result = d.command("recover", "--no-config")
    assert result["prior"] == "rolled-back" and result["labels_set_to_worst_case"]


# --- operator commands and settings --------------------------------------------------------------------

class FakeAuditStore:
    """Stands in for Supabase: only the calls the audit ledger makes."""

    def __init__(self):
        self.rows = []

    def get_last_event_hash(self):
        return self.rows[-1].event_hash if self.rows else None

    def list_security_events(self):
        from dataclasses import asdict
        return [{**asdict(e), "seq": e.sequence} for e in self.rows]

    def insert_security_event(self, event):
        self.rows.append(event)


def test_commands_are_audited_and_init_checks_the_audit_trail(redis_server):
    d, store = Deployment(redis_server), FakeAuditStore()
    d.command("init", persistence=store)
    assert [e.event_type for e in store.rows] == ["flow.state.change"]
    redis_server.client().flushall()
    with pytest.raises(ValueError, match="already run"):                     # Redis is empty, the audit trail is not
        d.command("init", persistence=store)
    d.command("recover", "--no-config", persistence=store)
    assert store.rows[-1].action == "flow_state.recover" and AuditLedger(store=store).verify_integrity()


def test_half_configured_full_mode_does_not_start():
    for settings in ({"flow_shared_state": "full"}, {"flow_shared_state": "full", "flow_redis_url": "redis://127.0.0.1:1/0"},
                     {"flow_shared_state": "full", "flow_redis_url": "redis://127.0.0.1:1/0", "flow_state_key": "short"},
                     {"flow_shared_state": "everything"}):
        with pytest.raises(ValueError):
            build_flow_engine(Settings(**{"flow_redis_url": None, "flow_state_key": None, **settings}))
    assert KEY not in repr(Settings(flow_state_key=KEY))


# --- modes that must not change ------------------------------------------------------------------------

def test_standalone_mode_needs_nothing():
    engine = build_flow_engine(Settings(flow_shared_state="labels", flow_redis_url=None, flow_mode="enforce"))
    assert type(engine.sessions).__name__ == "MemorySessionStore" and type(engine.index).__name__ == "FingerprintIndex"
    assert engine.sessions.resolve("agt", None).untrusted is False


def test_labels_mode_notices_a_default_session_that_disappears(redis_server):
    d = Deployment(redis_server)
    worker = ToolGateway(d.registry, AuditLedger(), flow=FlowEngine(sessions=RedisSessionStore.from_url(redis_server.url)))
    assert d.send(worker, None).decision == Decision.ALLOW
    redis_server.client().flushall()
    assert_unavailable(d.send(worker, None), "session-lost")


# --- policy versions over shared state -------------------------------------------------------------------

def test_a_policy_version_activated_on_one_worker_is_live_on_all(d):
    from app.policy_versions import MemoryPolicyStore, PolicyConflict, PolicyVersions, fingerprint
    store = MemoryPolicyStore()                          # stands for the shared database
    a, b = (PolicyVersions(d.worker().flow, store) for _ in range(2))
    current = a.live.read()
    extra = ToolManifest("hr", "lookup", frozenset({C.READS_PRIVATE}), readers=frozenset({"group:hr"}))
    wanted = type(current)((*current.manifests, extra), current.destinations)
    versions = [a.propose(wanted, "op_a")["version_id"],
                a.propose(type(current)(current.manifests[1:], current.destinations), "op_a")["version_id"]]
    for version in versions:
        b.decide(version, True, "op_b")
    results = []

    def go(n):
        try:
            results.append((a, b)[n].activate(versions[n], "op_a")["status"])
        except PolicyConflict:
            results.append("refused")

    in_threads(2, go)
    assert sorted(results) == ["live", "refused"]        # both were approved for the same base: one wins
    assert fingerprint(a.live.read()) == fingerprint(b.live.read())
    assert a.restore() is None                            # Redis already holds the policy
