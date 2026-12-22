"""Flow state shared by every worker (AGENTGUARD_FLOW_SHARED_STATE=full).

With only labels in Redis, the evidence rules worked per worker: data read through worker A and sent
through worker B was not recognised (F3), pieces of a secret spread over workers never added up (F5),
and a tool described to worker A was an unknown tool to worker B, so its private output was not labelled.

The classes here plug into FlowEngine in place of the in-process ones:

- SharedSessionStore       labels as before, plus: a label that should exist but does not is a loss
- SharedFingerprintIndex   each worker keeps a local copy for matching and checks a sequence number on
- SharedPieceTracker       every request, so a request costs one round trip, not one per fingerprint.
                           Exposure ("which pieces reached which domain") is added up inside Redis
- SharedManifestRegistry, SharedDestinationRegistry   operator configuration

What is stored: keyed hashes, never text (app/flow/keyed_hash.py), with the tool, action, readers and
event id needed to explain a decision. Evidence expires after AGENTGUARD_FLOW_EVIDENCE_TTL without a
new private read by that agent, and is capped at the same sizes as in one process.
"""
from __future__ import annotations

import base64
from datetime import timedelta
import json
from threading import Lock

import numpy as np

from app.flow.fingerprints import FingerprintIndex, Source
from app.flow.labels import DestinationRegistry, DestinationRule, ManifestRegistry, ToolManifest
from app.flow.lifecycle import _GUARD, FlowConfig, SharedState, UNVERIFIED_HISTORY
from app.flow.pieces import (
    COVERAGE_THRESHOLD, MAX_SECRET_LENGTH, MAX_SECRETS_PER_AGENT, MAX_TRACKED_PAIRS_PER_AGENT, MIN_SECRET_LENGTH,
    WINDOW, PieceMatch, Secret, SecretPieceTracker, destination_key, unkeyed_qgrams,
)
from app.flow.redis_store import RedisSessionStore
from app.flow.session import (
    FlowStateUnavailable, SessionLabel, apply_private, apply_untrusted, default_session_id,
)
from app.flow.winnow import fingerprints, normalise

MIN_EVIDENCE_TTL_SECONDS = int(WINDOW / timedelta(seconds=1))

# --- labels -----------------------------------------------------------------------------------------

# KEYS[2] label; ARGV[4] the record field that says this default session exists ("" for other sessions).
# `w` repeats the version on every full-mode write. A worker without shared evidence updates `version`
# only, so a difference shows that it is writing to the same state.
_LOAD = _GUARD + """
local l = redis.call('HMGET', KEYS[2], 'version', 'doc', 'w')
local known = ARGV[4] ~= '' and redis.call('HEXISTS', R, ARGV[4]) == 1
if l[1] then
  if l[3] ~= l[1] or (ARGV[4] ~= '' and not known) then return refuse('foreign-writer') end
  return ok(l[1], l[2])
end
if known then return {'session-lost'} end
return ok('', redis.call('HGET', R, 'history') or '')
"""
# ARGV[5] expected version (0 = must not exist), [6] new version, [7] document, [8] TTL in ms (0 = none)
_STORE = _GUARD + """
local v = redis.call('HMGET', KEYS[2], 'version', 'w')
if not v[1] then
  if ARGV[4] ~= '' and redis.call('HEXISTS', R, ARGV[4]) == 1 then return {'session-lost'} end
  if ARGV[5] ~= '0' then return ok(0) end
elseif v[1] ~= v[2] then return refuse('foreign-writer')
elseif v[1] ~= ARGV[5] then return ok(0) end
redis.call('HSET', KEYS[2], 'version', ARGV[6], 'w', ARGV[6], 'doc', ARGV[7])
if tonumber(ARGV[8]) > 0 then redis.call('PEXPIRE', KEYS[2], ARGV[8]) end
if ARGV[4] ~= '' then redis.call('HSET', R, ARGV[4], '1') end
bump()
return ok(1)
"""


class SharedSessionStore(RedisSessionStore):
    def __init__(self, state: SharedState, ttl_seconds: int = 86_400) -> None:
        super().__init__(state.redis, ttl_seconds)
        self.state = state
        self.prefix = f"{state.base}:session:"

    def _refuse_full_mode_state(self) -> None:
        pass                                    # every operation checks the lifecycle record instead

    @staticmethod
    def _field(session_id: str) -> str:
        return "s:" + session_id.removeprefix("default:") if session_id.startswith("default:") else ""

    def _fetch(self, session_id: str) -> tuple[SessionLabel | None, str]:
        reply = self.state.run(_LOAD, [self.prefix + session_id], [self._field(session_id)])
        if reply.values[0] == "":
            return None, reply.values[1]
        label = self._parse(reply.values[1])
        label.evidence_gap_until = reply.review_until
        return label, ""

    def _load(self, session_id: str) -> SessionLabel | None:
        return self._fetch(session_id)[0]

    def _write(self, label: SessionLabel, expected: int) -> bool:
        ttl = 0 if label.session_id.startswith("default:") else self.ttl_ms
        label.version = expected + 1
        reply = self.state.run(_STORE, [self.prefix + label.session_id],
                               [self._field(label.session_id), expected, label.version, json.dumps(label.to_dict()), ttl])
        return reply.values[0] == 1

    def _resolve_default(self, agent_id: str) -> SessionLabel:
        key = default_session_id(agent_id)
        label, history = self._fetch(key)
        if label is None:
            fresh = SessionLabel(session_id=key, agent_id=agent_id, purpose="default")
            if history != "new":
                # State was lost or adopted, and nothing says this agent is new: assume the worst.
                # Operators start clean sessions with POST /flow/sessions.
                apply_untrusted(fresh, UNVERIFIED_HISTORY)
                apply_private(fresh, UNVERIFIED_HISTORY)
            self._write(fresh, expected=0)          # if another worker was faster, its label is read below
            label = self._load(key)
            if label is None:
                raise FlowStateUnavailable("default session vanished after it was created", "session-lost")
        return label

    def open_default(self, agent_id: str) -> None:
        """For an agent that was registered a moment ago, so it cannot have any history."""
        self._write(SessionLabel(session_id=default_session_id(agent_id), agent_id=agent_id, purpose="default"), 0)

    def ping(self) -> bool:
        return self.state.ping()


# --- evidence ---------------------------------------------------------------------------------------

# One Redis hash per agent and kind: id -> "<seq>|<document>", plus _seq (newest) and _base (first seq
# of this hash, which changes when the previous one expired). The lifecycle record holds
# "<seq>:<expires>" for it, so a hash that is missing before its time was lost, not expired.
_LOG = _GUARD + """
local log, field = KEYS[2], ARGV[4]
local seq, expires = string.match(redis.call('HGET', R, field) or '0:0', '^(%d+):(%d+)$')
seq, expires = tonumber(seq), tonumber(expires)
local live = now < expires
if live and redis.call('HGET', log, '_seq') ~= int(seq) then return {'evidence-lost'} end
if expires == 0 and redis.call('EXISTS', log) == 1 then return {'evidence-lost'} end
"""
# ARGV[5] cap, [6] TTL in ms, [7] id, [8] document. A document seen before keeps its first version and
# becomes the newest, like the in-process index.
_APPEND = _LOG + """
if not live then
  redis.call('DEL', log)
  redis.call('HSET', log, '_base', int(seq + 1), '_seq', '0')
end
seq = seq + 1
local old = redis.call('HGET', log, ARGV[7])
if not old and redis.call('HLEN', log) - 2 >= tonumber(ARGV[5]) then
  local all, first, victim = redis.call('HGETALL', log), nil, nil
  for i = 1, #all, 2 do
    local n = tonumber(string.match(all[i + 1], '^(%d+)|'))
    if n and (not first or n < first) then first, victim = n, all[i] end
  end
  redis.call('HDEL', log, victim)
end
redis.call('HSET', log, ARGV[7], int(seq) .. '|' .. (old and string.match(old, '^%d+|(.*)$') or ARGV[8]), '_seq', int(seq))
expires = now + tonumber(ARGV[6])
redis.call('PEXPIREAT', log, int(expires))
redis.call('HSET', R, field, int(seq) .. ':' .. int(expires))
bump()
return ok(1)
"""
# ARGV[5] newest seq the caller has. Returns seq, base and the newer entries.
_PULL = _LOG + """
if not live then return ok(int(seq), int(seq + 1)) end
local out = {int(seq), redis.call('HGET', log, '_base')}
if seq > tonumber(ARGV[5]) then
  local all = redis.call('HGETALL', log)
  for i = 1, #all, 2 do
    local n = tonumber(string.match(all[i + 1], '^(%d+)|'))
    if n and n > tonumber(ARGV[5]) then out[#out + 1] = all[i]; out[#out + 1] = all[i + 1] end
  end
end
return ok_all(out)
"""


class _EvidenceLog:
    """One agent-keyed log in Redis and the position up to which this worker has copied it."""

    def __init__(self, state: SharedState, field: str, kind: str, cap: int, ttl_seconds: int) -> None:
        self.state, self.field, self.kind, self.cap = state, field, kind, cap
        self.ttl_ms = ttl_seconds * 1000
        self._position: dict[str, tuple[int, int, int]] = {}         # agent -> (epoch, base, seq)
        self._lock = Lock()

    def key(self, agent_id: str) -> str:
        return f"{self.state.base}:{self.kind}:{self.state.key.key_id}:{agent_id}"

    def append(self, agent_id: str, entry_id: str, document: dict) -> None:
        self.state.run(_APPEND, [self.key(agent_id)],
                       [f"{self.field}:{agent_id}", self.cap, self.ttl_ms, entry_id, json.dumps(document)])

    def pull(self, agent_id: str, clear, apply) -> None:
        """Brings the local copy up to date: clear(agent) if it is obsolete, then apply(agent, id, document)."""
        epoch, base, seq = self._position.get(agent_id, (0, 0, 0))
        while True:
            reply = self.state.run(_PULL, [self.key(agent_id)], [f"{self.field}:{agent_id}", seq])
            if reply.epoch == epoch or not epoch:
                break
            epoch, base, seq = reply.epoch, 0, 0                      # declared anew: positions start over
        new_seq, new_base = int(reply.values[0]), int(reply.values[1])
        entries = []
        for entry_id, value in zip(reply.values[2::2], reply.values[3::2]):
            position, _, document = value.partition("|")
            entries.append((int(position), entry_id, document))
        with self._lock:
            have = self._position.get(agent_id, (0, 0, 0))
            if (reply.epoch, new_base) < have[:2]:
                return                                                # a newer reply was applied first
            if (reply.epoch, new_base) > have[:2]:
                clear(agent_id)
                have = (reply.epoch, new_base, 0)
            for position, entry_id, document in sorted(entries):
                if position > have[2]:
                    apply(agent_id, entry_id, json.loads(document))
            self._position[agent_id] = (reply.epoch, new_base, max(have[2], new_seq))


def _pack(values: frozenset[int]) -> str:
    return base64.b64encode(np.array(sorted(values), dtype="<u8").tobytes()).decode()


def _unpack(text: str) -> frozenset[int]:
    return frozenset(np.frombuffer(base64.b64decode(text), dtype="<u8").tolist())


class SharedFingerprintIndex(FingerprintIndex):
    def __init__(self, state: SharedState, ttl_seconds: int) -> None:
        super().__init__()
        self.state = state
        self._log = _EvidenceLog(state, "p", "prints", self.max_sources_per_agent, ttl_seconds)

    def _hash(self, agent_id: str, text: str) -> set[int]:
        return self.state.key.hash_values("prints", agent_id, fingerprints(text))

    def add(self, *, agent_id, session_id, source_id, tool, action, readers, output) -> Source | None:
        prints = self._prints_of(agent_id, output)
        if not prints:
            return None
        packed = _pack(prints)
        self._log.append(agent_id, self.state.key.digest("prints", agent_id, packed.encode()), {
            "source_id": source_id, "session_id": session_id, "tool": tool, "action": action,
            "readers": sorted(readers), "prints": packed})
        return Source(source_id=source_id, agent_id=agent_id, session_id=session_id, tool=tool, action=action,
                      readers=readers, fingerprint_count=len(prints))

    def _clear(self, agent_id: str) -> None:
        with self._lock:
            for table in (self._sources, self._inverted, self._by_content):
                table.pop(agent_id, None)

    def _apply(self, agent_id: str, entry_id: str, doc: dict) -> None:
        prints = _unpack(doc["prints"])
        self._insert(agent_id, Source(source_id=doc["source_id"], agent_id=agent_id, session_id=doc["session_id"],
                                      tool=doc["tool"], action=doc["action"], readers=frozenset(doc["readers"]),
                                      fingerprint_count=len(prints)), prints)

    def match(self, agent_id: str, text: str):
        self._log.pull(agent_id, self._clear, self._apply)
        return super().match(agent_id, text) if self._sources.get(agent_id) else []


# ARGV[5] window in ms, [6] cap, then pairs of (field, mask). A mask has one character per piece of the
# secret: '1' if this request contains it. Values are "<first seen>|<requests>|<mask of everything sent>".
# Returns requests and number of pieces sent so far for each pair.
_OBSERVE = _LOG + """
if not live then redis.call('DEL', log) end
local window, out = tonumber(ARGV[5]), {}
for i = 7, #ARGV, 2 do
  local id, mask = ARGV[i], ARGV[i + 1]
  local first, requests, sent = string.match(redis.call('HGET', log, id) or '', '^(%d+)|(%d+)|([01]+)$')
  if first and (now - tonumber(first) > window or #sent ~= #mask) then first = nil end
  if not first then
    if redis.call('HEXISTS', log, id) == 0 and redis.call('HLEN', log) - 1 >= tonumber(ARGV[6]) then
      local all, oldest, victim = redis.call('HGETALL', log), nil, nil
      for j = 1, #all, 2 do
        local n = tonumber(string.match(all[j + 1], '^(%d+)|'))
        if n and (not oldest or n < oldest) then oldest, victim = n, all[j] end
      end
      redis.call('HDEL', log, victim)
    end
    first, requests, sent = int(now), '0', mask
  end
  local merged, covered = {}, 0
  for j = 1, #mask do
    local hit = string.byte(mask, j) == 49 or string.byte(sent, j) == 49
    merged[j] = hit and '1' or '0'
    if hit then covered = covered + 1 end
  end
  requests = int(tonumber(requests) + 1)
  redis.call('HSET', log, id, first .. '|' .. requests .. '|' .. table.concat(merged))
  out[#out + 1] = requests
  out[#out + 1] = covered
end
seq = seq + 1
expires = now + window
redis.call('HSET', log, '_seq', int(seq))
redis.call('PEXPIREAT', log, int(expires))
redis.call('HSET', R, field, int(seq) .. ':' .. int(expires))
bump()
return ok_all(out)
"""


class SharedPieceTracker(SecretPieceTracker):
    def __init__(self, state: SharedState, ttl_seconds: int) -> None:
        super().__init__()
        self.state = state
        self._log = _EvidenceLog(state, "q", "secrets", MAX_SECRETS_PER_AGENT, ttl_seconds)

    def _hash(self, agent_id: str, text: str) -> set[int]:
        return self.state.key.hash_values("secrets", agent_id, unkeyed_qgrams(text))

    def add(self, *, agent_id, source_id, tool, action, readers, value) -> bool:
        if not MIN_SECRET_LENGTH <= len(normalise(value)) <= MAX_SECRET_LENGTH:
            return False
        packed = _pack(frozenset(self._hash(agent_id, value)))
        # The same secret with the same readers is one entry, whichever worker reads it again.
        identity = json.dumps([packed, sorted(readers)]).encode()
        self._log.append(agent_id, self.state.key.digest("secrets", agent_id, identity), {
            "source_id": source_id, "tool": tool, "action": action, "readers": sorted(readers), "grams": packed})
        return True

    def _clear(self, agent_id: str) -> None:
        with self._lock:
            self._secrets.pop(agent_id, None)
            self._by_gram.pop(agent_id, None)

    def _apply(self, agent_id: str, entry_id: str, doc: dict) -> None:
        secret = Secret(entry_id, doc["source_id"], doc["tool"], doc["action"], frozenset(doc["readers"]), _unpack(doc["grams"]))
        with self._lock:
            secrets = self._secrets.setdefault(agent_id, {})
            by_gram = self._by_gram.setdefault(agent_id, {})
            secrets.pop(entry_id, None)                      # re-inserted as the newest
            if len(secrets) >= MAX_SECRETS_PER_AGENT:
                oldest = next(iter(secrets))
                for gram in secrets.pop(oldest).grams:
                    by_gram.get(gram, set()).discard(oldest)
            secrets[entry_id] = secret
            for gram in secret.grams:
                by_gram.setdefault(gram, set()).add(entry_id)

    def observe_all(self, agent_id: str, destinations: list[str], text: str) -> list[PieceMatch]:
        self._log.pull(agent_id, self._clear, self._apply)
        if not self.has_secrets(agent_id):
            return []
        sent = self._sent_pieces(agent_id, text)
        with self._lock:
            by_gram, secrets = self._by_gram.get(agent_id, {}), self._secrets.get(agent_id, {})
            touched = [secrets[i] for i in {i for gram in sent for i in by_gram.get(gram, ())} if i in secrets]
        if not touched:
            return []
        pairs, args = [], []
        for domain in dict.fromkeys(destination_key(d) for d in destinations):
            hidden = self.state.key.digest("destination", agent_id, domain.encode())
            for secret in touched:
                pairs.append((domain, secret))
                args += [f"{hidden}|{secret.secret_id}", "".join("1" if g in sent else "0" for g in sorted(secret.grams))]
        key = f"{self.state.base}:exposure:{self.state.key.key_id}:{agent_id}"
        window_ms = MIN_EVIDENCE_TTL_SECONDS * 1000
        counts = self.state.run(_OBSERVE, [key], [f"x:{agent_id}", window_ms, MAX_TRACKED_PAIRS_PER_AGENT, *args]).values
        matches = [PieceMatch(secret, domain, covered / len(secret.grams), int(requests))
                   for (domain, secret), requests, covered in zip(pairs, counts[::2], counts[1::2])
                   if covered / len(secret.grams) > COVERAGE_THRESHOLD]
        return sorted(matches, key=lambda m: m.coverage, reverse=True)


# --- operator configuration --------------------------------------------------------------------------

class SharedManifestRegistry(ManifestRegistry):
    """Built-in manifests from the code, overridden by what operators registered on any worker."""

    def __init__(self, state: SharedState, defaults: list[ToolManifest]) -> None:
        self.state = state
        self._defaults = {(m.tool, m.action): m for m in defaults}
        self._merged: tuple[FlowConfig | None, dict] = (None, {})

    @property
    def _items(self) -> dict[tuple[str, str], ToolManifest]:
        config = self.state.config()
        source, merged = self._merged
        if source is not config:
            merged = {**self._defaults, **{(m.tool, m.action): m for m in config.manifests}}
            self._merged = (config, merged)
        return merged

    def refresh(self) -> None:
        self.state.ping()

    def register(self, manifest: ToolManifest) -> ToolManifest:
        def change(config: FlowConfig) -> FlowConfig:
            if manifest in config.manifests:
                return config
            kept = tuple(m for m in config.manifests if (m.tool, m.action) != (manifest.tool, manifest.action))
            return FlowConfig((*kept, manifest), config.destinations)

        self.state.update_config(change)
        return manifest

    def list(self) -> list[ToolManifest]:
        self.refresh()
        return super().list()


class SharedDestinationRegistry(DestinationRegistry):
    def __init__(self, state: SharedState) -> None:
        self.state = state

    @property
    def rules(self) -> list[DestinationRule]:
        return list(self.state.config().destinations)

    def register(self, pattern: str, audience: set[str] | frozenset[str]) -> DestinationRule:
        rule = DestinationRule(pattern=pattern, audience=frozenset(audience))

        def change(config: FlowConfig) -> FlowConfig:
            if rule in config.destinations:
                return config
            kept = tuple(r for r in config.destinations if r.pattern != pattern)
            return FlowConfig(config.manifests, (*kept, rule))

        self.state.update_config(change)
        return rule


def shared_engine(state: SharedState, *, mode: str = "enforce", session_ttl_seconds: int = 86_400,
                  evidence_ttl_seconds: int = 604_800):
    from app.flow.engine import FlowEngine, default_manifests

    if evidence_ttl_seconds < MIN_EVIDENCE_TTL_SECONDS:
        raise ValueError(f"AGENTGUARD_FLOW_EVIDENCE_TTL must be at least {MIN_EVIDENCE_TTL_SECONDS} seconds")
    return FlowEngine(
        mode=mode,
        manifests=SharedManifestRegistry(state, default_manifests()),
        destinations=SharedDestinationRegistry(state),
        sessions=SharedSessionStore(state, session_ttl_seconds),
        index=SharedFingerprintIndex(state, evidence_ttl_seconds),
        pieces=SharedPieceTracker(state, evidence_ttl_seconds),
    )
