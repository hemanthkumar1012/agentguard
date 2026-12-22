"""What sharing flow state costs and what it changes. Needs redis-server; starts a private one.

    python -m benchmarks.shared_state [--iterations 1000]

Prints only; it never writes docs/benchmarks.md. Modes:
    local   everything in one process (no Redis)
    labels  AGENTGUARD_FLOW_REDIS_URL alone: labels shared, evidence and manifests per worker
    full    AGENTGUARD_FLOW_SHARED_STATE=full
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
import random
import socket
import string
import subprocess
import tempfile
import threading
import time

from app.audit import AuditLedger
from app.domain import ActionRequest, Decision
from app.flow import winnow
from app.flow.engine import FlowEngine
from app.flow.keyed_hash import StateKey
from app.flow.labels import Capability as C, ToolManifest
from app.flow.lifecycle import SharedState
from app.flow.redis_store import RedisSessionStore
from app.flow.shared_store import shared_engine
from app.gateway import ToolGateway
from app.identity import AgentRegistry
from benchmarks.replay import outcome, replay
from benchmarks.run import _percentiles
from benchmarks.traces import TRACES

SEED = 1
WORDS = ["order", "parcel", "Tirupati", "invoice", "delivery", "customer", "refund", "Friday", "address", "team"]
MANIFESTS = [ToolManifest("crm", "read_record", frozenset({C.READS_PRIVATE}), readers=frozenset({"domain:acme.com"})),
             ToolManifest("vault", "read_secret", frozenset({C.READS_PRIVATE}), readers=frozenset({"internal"}))]


class Modes:
    def __init__(self, url: str) -> None:
        import redis
        self.url, self.client = url, redis.Redis.from_url(url)

    def reset(self) -> None:
        self.client.flushall()
        self._state().init()

    def _state(self) -> SharedState:
        return SharedState.from_url(self.url, StateKey("benchmark-only-key-0123456789abcdef"))

    def flow(self, mode: str) -> FlowEngine:
        if mode == "full":
            return shared_engine(self._state())
        if mode == "labels":
            store = RedisSessionStore.from_url(self.url, prefix="bench:session:")   # beside the full-mode state
            return FlowEngine(sessions=store)
        return FlowEngine()


def traces(modes: Modes) -> dict:
    out = {}
    for mode, workers in (("local", 1), ("labels", 1), ("labels", 2), ("full", 1), ("full", 2)):
        counts: dict[str, Counter] = {"attack": Counter(), "benign": Counter()}
        for trace in TRACES:
            modes.reset()
            counts[trace.kind][outcome(trace, replay(trace, "full", make_flow=lambda: modes.flow(mode), workers=workers))] += 1
        out[f"{mode}, {workers} worker(s)"] = {k: dict(v) for k, v in counts.items()}
    return out


def _worker(registry: AgentRegistry, flow: FlowEngine) -> ToolGateway:
    for manifest in MANIFESTS:
        flow.manifests.register(manifest)
    return ToolGateway(registry, AuditLedger(), flow=flow)


def _prepare(modes: Modes, mode: str, workers: int):
    """The state of benchmarks.run: 50 private records and 20 secrets already seen by this agent."""
    rng = random.Random(SEED)
    modes.reset()
    registry = AgentRegistry()
    agent = registry.register("bench", "bench", permissions={"read_record", "read_secret", "send_email"}).agent_id
    pool = [_worker(registry, modes.flow(mode)) for _ in range(workers)]
    letters = lambda k: "".join(rng.choices(string.ascii_lowercase, k=k))
    for i in range(70):
        tool, action, output = ("crm", "read_record", {
            "name": f"Priya {letters(7)}", "address": f"Door {rng.randint(1, 999)}, {letters(10)} Road, Tirupati",
            "notes": " ".join(rng.choice(WORDS) + letters(3) for _ in range(40))}) if i < 50 else (
            "vault", "read_secret", {"value": "sk" + "_live_" + "".join(rng.choices(string.ascii_letters + string.digits, k=24))})
        read = ActionRequest(agent_id=agent, tool=tool, action=action, target=tool)
        result = pool[i % workers].authorize(read)
        assert result.decision.decision == Decision.ALLOW
        pool[i % workers].record_output(read, result.event_id, output)
    return pool, agent, rng


def latency(modes: Modes, iterations: int) -> list[dict]:
    rows = []
    for mode in ("local", "labels", "full"):
        for size in (1000, 10_000):
            (gateway,), agent, rng = _prepare(modes, mode, 1)
            body = " ".join(rng.choice(WORDS) + (str(rng.randint(10, 999)) if rng.random() < 0.2 else "") for _ in range(size // 7))
            request = ActionRequest(agent_id=agent, tool="gmail", action="send_email", target="gmail",
                                    execution_payload={"to": "rahul@acme.com", "body": body})
            timings = []
            for i in range(iterations + 50):
                winnow._decoded_variants.cache_clear()
                start = time.perf_counter_ns()
                gateway.authorize(request)
                if i >= 50:
                    timings.append(time.perf_counter_ns() - start)
            rows.append({"mode": mode, "body": size, **dict(zip(("p50_us", "p95_us", "p99_us"), map(round, _percentiles(timings))))})
    return rows


def contention(modes: Modes, iterations: int) -> list[dict]:
    """Two workers, four request threads: three senders and one reader that keeps adding evidence."""
    rows = []
    for mode in ("labels", "full"):
        pool, agent, _ = _prepare(modes, mode, 2)
        sessions = [pool[0].flow.sessions.create(agent).session_id for _ in range(4)]
        timings: list[int] = []
        failed: list[str] = []

        def run(n: int) -> None:
            for i in range(iterations // 4):
                gateway = pool[(n + i) % 2]
                action, tool = ("read_record", "crm") if n == 3 else ("send_email", "gmail")
                request = ActionRequest(agent_id=agent, tool=tool, action=action, target=tool, session_id=sessions[n],
                                        execution_payload={} if n == 3 else {"to": "rahul@acme.com", "body": f"status note {n} {i}"})
                start = time.perf_counter_ns()
                result = gateway.authorize(request)
                if n == 3:
                    gateway.record_output(request, result.event_id, {"note": f"private note number {i} for {n * i} units"})
                else:
                    timings.append(time.perf_counter_ns() - start)
                if "flow-state-unavailable" in result.decision.risk_factors:
                    failed.append(str(result.decision.risk_factors))

        threads = [threading.Thread(target=run, args=(n,)) for n in range(4)]
        start = time.perf_counter()
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        seconds = time.perf_counter() - start
        rows.append({"mode": mode, "requests_per_second": round(iterations // 4 * 4 / seconds), "wrongly_unavailable": len(failed),
                     **dict(zip(("p50_us", "p95_us", "p99_us"), map(round, _percentiles(timings))))})
    return rows


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--iterations", type=int, default=1000)
    args = parser.parse_args()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with tempfile.TemporaryDirectory() as directory:
        server = subprocess.Popen(["redis-server", "--port", str(port), "--bind", "127.0.0.1", "--dir", directory, "--save", "",
                                   "--appendonly", "yes"], stdout=subprocess.DEVNULL)
        try:
            modes = Modes(f"redis://127.0.0.1:{port}/0")
            for _ in range(100):
                try:
                    modes.client.ping()
                    break
                except Exception:
                    time.sleep(0.05)
            result = {"seed": SEED, "iterations": args.iterations, "traces": traces(modes),
                      "latency": latency(modes, args.iterations), "contention": contention(modes, args.iterations)}
            result["redis_bytes_for_one_agent"] = sum(modes.client.memory_usage(k) or 0 for k in modes.client.scan_iter("agentguard:*"))
            print(json.dumps(result, indent=1))
        finally:
            server.kill()
            server.wait()


if __name__ == "__main__":
    main()
