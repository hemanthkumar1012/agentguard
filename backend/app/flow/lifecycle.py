"""The authoritative lifecycle record of shared flow state (AGENTGUARD_FLOW_SHARED_STATE=full).

An empty Redis looks the same whether the deployment is new or has just lost everything. Treating both
as "new" gave agents a clean default session after a data loss. In full mode an operator states which it
is, once, and the answer is kept in one Redis hash (`<prefix>:state`) that every operation checks first:

    epoch         when this state was declared (ms). Missing record = state unavailable, never "new"
    status        ok, or why the state may not be used: rolled-back, foreign-writer, recovering, retired
    key           id of the state key, so a worker with another key is refused
    gen           grows with every write. A value lower than one this worker has already seen means
                  Redis went back in time (old snapshot, failover to a lagging replica)
    history       "new": a session never seen before really is new. "incomplete": state was lost or
                  adopted, so an unknown default session starts with the worst-case label
    review_until  until then outbound requests need a human, because evidence is known to be missing
    config, rev   tool manifests and destination audiences registered by operators
    s:<agent>     this agent's default session exists; if its label is gone, it was lost
    p: q: x:      position and expiry of the agent's fingerprints, secrets and piece exposure

The check and the operation run in one Lua script, so nothing can change in between. Every refusal
raises FlowStateUnavailable, which the gateway turns into a block.

Limits: a rollback is noticed only while some worker that saw the newer state is still running, and
Redis Cluster is not supported (the scripts touch several keys).
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import random
import re
from threading import Lock
import time

from app.flow.keyed_hash import StateKey
from app.flow.labels import Capability, DestinationRule, ToolManifest
from app.flow.session import FlowStateUnavailable, LabelSource, SessionLabel, apply_private, apply_untrusted

NAMESPACE = re.compile(r"^[A-Za-z0-9_-]{0,64}$")
CONFIG_ATTEMPTS = 40
LOG_KINDS = {"p": "prints", "q": "secrets", "x": "exposure"}
UNVERIFIED_HISTORY = LabelSource("state-recovery", "agentguard", "unverified-history", frozenset())


def key_base(namespace: str = "") -> str:
    """Default namespace keeps the key names used before namespaces existed."""
    if not NAMESPACE.match(namespace):
        raise ValueError("AGENTGUARD_FLOW_NAMESPACE may contain only letters, digits, - and _ (at most 64)")
    return f"agentguard@{namespace}" if namespace else "agentguard"


# Every guarded script starts with this. KEYS[1] is the record; ARGV[1..3] are the key id and the newest
# (epoch, gen) this worker has seen. Replies are {code} on refusal, else {ok, epoch, gen, rev,
# review_until or 0 once it has passed, ...}.
_GUARD = """
local R = KEYS[1]
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local function int(n) return string.format('%.0f', n) end
local s = redis.call('HMGET', R, 'epoch', 'status', 'key', 'gen', 'rev', 'review_until')
if s[2] and s[2] ~= 'ok' then return {s[2]} end
if not (s[1] and s[2] and s[3] and s[4]) then
  return {tonumber(ARGV[2]) > 0 and 'state-lost' or 'not-initialised'}
end
if s[3] ~= ARGV[1] then return {'key-mismatch'} end
local epoch, gen = tonumber(s[1]), tonumber(s[4])
if epoch < tonumber(ARGV[2]) or (epoch == tonumber(ARGV[2]) and gen < tonumber(ARGV[3])) then
  redis.call('HSET', R, 'status', 'rolled-back')
  return {'rolled-back'}
end
local function bump() s[4] = int(redis.call('HINCRBY', R, 'gen', 1)) end
local review = tonumber(s[6] or '0') > now and s[6] or '0'
local function ok(...) return {'ok', s[1], s[4], s[5] or '0', review, ...} end
local function ok_all(list)              -- unpack() fails on long lists
  local reply = ok()
  for i = 1, #list do reply[#reply + 1] = list[i] end
  return reply
end
local function refuse(status) redis.call('HSET', R, 'status', status) return {status} end
"""

PING = _GUARD + "return ok()"
CONFIG_READ = _GUARD + "return ok(redis.call('HGET', R, 'config') or '')"
# ARGV[4] expected rev, ARGV[5] config
CONFIG_WRITE = _GUARD + """
if (s[5] or '0') ~= ARGV[4] then return ok(0) end
s[5] = int(tonumber(ARGV[4]) + 1)
redis.call('HSET', R, 'config', ARGV[5], 'rev', s[5])
bump()
return ok(1)
"""

_INIT = """
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
local t = redis.call('TIME')
redis.call('HSET', KEYS[1], 'epoch', string.format('%.0f', t[1] * 1000 + math.floor(t[2] / 1000)), 'status', 'ok',
           'key', ARGV[1], 'gen', '1', 'history', 'new', 'review_until', '0', 'rev', '0')
return 1
"""
_RETIRE = """
if redis.call('HGET', KEYS[1], 'status') ~= 'ok' then return 0 end
redis.call('HSET', KEYS[1], 'status', 'retired')
return 1
"""
# Remembers why the state was unusable, so that a recovery that is interrupted can be run again.
_RECOVER_BEGIN = """
local status = redis.call('HGET', KEYS[1], 'status')
if status ~= 'recovering' then redis.call('HSET', KEYS[1], 'status', 'recovering', 'prior', status or 'missing') end
return redis.call('HGET', KEYS[1], 'prior')
"""
# ARGV: key id, review window in ms, config, then the entries to restore as field, value pairs.
_RECOVER_COMMIT = """
if redis.call('HGET', KEYS[1], 'status') ~= 'recovering' then return 0 end
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local old = redis.call('HMGET', KEYS[1], 'epoch', 'gen', 'rev')
redis.call('DEL', KEYS[1])
for i = 4, #ARGV, 2 do redis.call('HSET', KEYS[1], ARGV[i], ARGV[i + 1]) end
local function int(n) return string.format('%.0f', n) end
redis.call('HSET', KEYS[1], 'epoch', int(math.max(now, (tonumber(old[1] or '0')) + 1)), 'status', 'ok',
           'key', ARGV[1], 'gen', int(tonumber(old[2] or '0') + 1), 'history', 'incomplete',
           'review_until', int(now + tonumber(ARGV[2])), 'config', ARGV[3], 'rev', int(tonumber(old[3] or '0') + 1))
return 1
"""
_STAMP = """
if redis.call('HGET', KEYS[1], 'version') ~= ARGV[1] then return 0 end
redis.call('HSET', KEYS[1], 'version', ARGV[2], 'w', ARGV[2], 'doc', ARGV[3])
return 1
"""


@dataclass(frozen=True)
class FlowConfig:
    """Operator-registered manifests and destination rules, in the shape of the /flow API."""

    manifests: tuple[ToolManifest, ...] = ()
    destinations: tuple[DestinationRule, ...] = ()

    @classmethod
    def from_dict(cls, data: dict) -> "FlowConfig":
        return cls(
            tuple(ToolManifest(tool=m["tool"], action=m["action"],
                               capabilities=frozenset(Capability(c) for c in m["capabilities"]),
                               destination_field=m.get("destination_field"), readers=frozenset(m["readers"]),
                               readers_from=tuple(m.get("readers_from") or ())) for m in data["manifests"]),
            tuple(DestinationRule(d["pattern"], frozenset(d["audience"])) for d in data["destinations"]),
        )

    def to_dict(self) -> dict:
        return {
            "manifests": [{"tool": m.tool, "action": m.action, "capabilities": sorted(c.value for c in m.capabilities),
                           "destination_field": m.destination_field, "readers": sorted(m.readers),
                           "readers_from": list(m.readers_from)} for m in self.manifests],
            "destinations": [{"pattern": d.pattern, "audience": sorted(d.audience)} for d in self.destinations],
        }


@dataclass(frozen=True)
class Reply:
    epoch: int
    review_until: datetime | None
    values: list


class SharedState:
    """Runs guarded scripts for one worker and remembers the newest state that worker has seen."""

    def __init__(self, client, key: StateKey, namespace: str = "") -> None:
        import redis

        self.redis = client
        self.key = key
        self.base = key_base(namespace)
        self.record = f"{self.base}:state"
        self._errors = (redis.RedisError, OSError)
        self._timeout = redis.TimeoutError
        self._scripts: dict[str, Callable] = {}
        self._lock = Lock()
        self._seen = (0, 0)                                      # (epoch, gen)
        self._seen_rev = (0, 0)                                  # (epoch, rev)
        self._config: tuple[tuple[int, int], FlowConfig] = ((0, -1), FlowConfig())

    @classmethod
    def from_url(cls, url: str, key: StateKey, namespace: str = "") -> "SharedState":
        import redis

        return cls(redis.Redis.from_url(url, decode_responses=True, socket_timeout=0.5), key, namespace)

    # --- guarded operations --------------------------------------------------------------------

    def _redis(self, operation: Callable):
        try:
            return operation()
        except self._errors as exc:
            code = "timeout" if isinstance(exc, self._timeout) else "unreachable"
            raise FlowStateUnavailable(f"shared flow state unavailable: {type(exc).__name__}", code) from exc

    def eval(self, lua: str, keys: list[str], args: list):
        script = self._scripts.get(lua) or self._scripts.setdefault(lua, self.redis.register_script(lua))
        return self._redis(lambda: script(keys=keys, args=args))

    def run(self, lua: str, keys: list[str] = (), args: list = ()) -> Reply:
        # Taken before sending: a reply can only be older than this if Redis itself went back in time.
        epoch, gen = self._seen
        reply = self.eval(lua, [self.record, *keys], [self.key.key_id, epoch, gen, *args])
        if reply[0] != "ok":
            raise FlowStateUnavailable(f"shared flow state refused: {reply[0]}", reply[0])
        epoch, gen, rev, review_until = (int(v) for v in reply[1:5])
        with self._lock:
            self._seen = max(self._seen, (epoch, gen))
            self._seen_rev = max(self._seen_rev, (epoch, rev))
        gap = datetime.fromtimestamp(review_until / 1000, timezone.utc) if review_until else None
        return Reply(epoch, gap, reply[5:])

    def ping(self) -> bool:
        self.run(PING)
        return True

    # --- operator configuration ----------------------------------------------------------------

    def config(self) -> FlowConfig:
        """At least as new as this worker's last guarded operation, which every request starts with."""
        loaded, config = self._config
        if loaded == self._seen_rev and loaded[0]:
            return config
        return self._read_config()[1]

    def _read_config(self) -> tuple[int, FlowConfig]:
        epoch, gen = self._seen
        raw = self.eval(CONFIG_READ, [self.record], [self.key.key_id, epoch, gen])
        if raw[0] != "ok":
            raise FlowStateUnavailable(f"shared flow state refused: {raw[0]}", raw[0])
        version = (int(raw[1]), int(raw[3]))
        config = FlowConfig.from_dict(json.loads(raw[5])) if raw[5] else FlowConfig()
        with self._lock:
            self._seen_rev = max(self._seen_rev, version)
            if version > self._config[0]:
                self._config = (version, config)
        return version[1], config

    def update_config(self, change: Callable[[FlowConfig], FlowConfig]) -> None:
        for attempt in range(CONFIG_ATTEMPTS):
            if attempt:
                time.sleep(random.uniform(0, 0.02))
            rev, current = self._read_config()
            wanted = change(current)
            if wanted == current:
                return
            if self.run(CONFIG_WRITE, args=[rev, json.dumps(wanted.to_dict())]).values[0]:
                return
        raise FlowStateUnavailable("flow configuration is being updated too often to write safely", "contention")

    # --- operator commands (app/flow/state_cli.py) ----------------------------------------------

    def _scan(self, pattern: str) -> list[str]:
        return self._redis(lambda: sorted(set(self.redis.scan_iter(match=pattern, count=500))))

    def status(self) -> dict:
        record = self._redis(lambda: self.redis.hgetall(self.record))
        now = self._now_ms()
        live = sorted({f[2:] for f, v in record.items() if f[:2] in ("p:", "q:") and int(v.split(":")[1]) > now})
        review = int(record.get("review_until") or 0)
        return {
            "status": record.get("status", "not-initialised"),
            "history": record.get("history"),
            "key_matches": record.get("key") == self.key.key_id if record.get("key") else None,
            "declared_at": _iso(record.get("epoch")),
            "review_until": _iso(review) if review > now else None,
            "default_sessions": sum(f.startswith("s:") for f in record),
            "agents_with_live_evidence": live,
        }

    def init(self) -> None:
        """Declares a deployment that has never run. Refused if anything at all is already stored."""
        if self._scan(f"{self.base}:*") or not self.eval(_INIT, [self.record], [self.key.key_id]):
            raise ValueError("Redis already holds AgentGuard state; use 'recover' if it is incomplete")

    def retire(self) -> None:
        """Stops full mode before a rollback. Nothing is deleted."""
        if not self.eval(_RETIRE, [self.record], []):
            raise ValueError("shared state is not active, so there is nothing to retire")

    def recover(self, *, review_ms: int, config: FlowConfig | None = None, distrust_labels: bool = False) -> dict:
        """Declares the state usable again after a loss, a rollback, a key change or an upgrade.

        What is still there is kept; what cannot be verified is assumed to be the worst case.
        """
        record = self._redis(lambda: self.redis.hgetall(self.record))
        prior = record.get("prior") if record.get("status") == "recovering" else record.get("status", "missing")
        stale = prior == "rolled-back"
        if config is None:
            if stale or not record.get("config"):
                raise ValueError("tool manifests and destinations cannot be verified; pass them explicitly")
            config = FlowConfig.from_dict(json.loads(record["config"]))
        elif config == FlowConfig() and record.get("config") and not stale:
            raise ValueError("manifests or destinations are stored and intact; leave out the empty configuration to keep them")
        self.eval(_RECOVER_BEGIN, [self.record], [])      # from here on every full-mode worker is refused

        entries: dict[str, str] = {}
        sessions = f"{self.base}:session:"
        for key in self._scan(f"{sessions}*"):
            self._stamp(key, worst_case=stale or distrust_labels)
            if key.startswith(f"{sessions}default:"):
                entries["s:" + key.removeprefix(f"{sessions}default:")] = "1"
        now = self._now_ms()
        for field, name in LOG_KINDS.items():
            prefix = f"{self.base}:{name}:{self.key.key_id}:"
            for key in self._scan(f"{prefix}*"):
                seq = self._redis(lambda: self.redis.hget(key, "_seq"))
                ttl = self._redis(lambda: self.redis.pttl(key))
                if seq is None or ttl <= 0:
                    self._redis(lambda: self.redis.delete(key))     # unusable; the review window covers it
                    continue
                expires = self._now_ms() + ttl
                self._redis(lambda: self.redis.pexpireat(key, expires))
                entries[f"{field}:{key.removeprefix(prefix)}"] = f"{seq}:{expires}"
        flat = [item for pair in entries.items() for item in pair]
        if not self.eval(_RECOVER_COMMIT, [self.record],
                         [self.key.key_id, review_ms, json.dumps(config.to_dict()), *flat]):
            raise ValueError("another recovery finished first; check 'status'")
        return {"prior": prior, "default_sessions_kept": sum(f.startswith("s:") for f in entries),
                "labels_set_to_worst_case": stale or distrust_labels,
                "review_until": _iso(now + review_ms) if review_ms else None}

    def _now_ms(self) -> int:
        seconds, micros = self._redis(lambda: self.redis.time())
        return seconds * 1000 + micros // 1000

    def _stamp(self, key: str, worst_case: bool) -> None:
        for _ in range(CONFIG_ATTEMPTS):
            version, doc = self._redis(lambda: self.redis.hmget(key, "version", "doc"))
            if version is None:
                return                                             # expired meanwhile
            new_version = version
            if worst_case:
                label = SessionLabel.from_dict(json.loads(doc))
                apply_untrusted(label, UNVERIFIED_HISTORY)
                apply_private(label, UNVERIFIED_HISTORY)
                label.version = int(version) + 1
                new_version, doc = str(label.version), json.dumps(label.to_dict())
            if self.eval(_STAMP, [key], [version, new_version, doc]):
                return
        raise FlowStateUnavailable("a worker is still writing labels; stop all workers first", "contention")


def _iso(ms) -> str | None:
    return datetime.fromtimestamp(int(ms) / 1000, timezone.utc).isoformat(timespec="seconds") if ms else None
