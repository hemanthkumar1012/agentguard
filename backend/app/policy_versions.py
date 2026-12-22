"""Versions of the operator policy (tool manifests and destination audiences): propose, review, activate.

- A version is a complete configuration and never changes. What happens to it is a separate, add-only list
  of events (approved, rejected, activated); its status is worked out from them.
- The author cannot approve their own version. People are told apart by operator key, not by a typed name.
- A version is approved and activated against the configuration it was written for. If the live one has
  changed since, it is refused, so nobody's change is silently overwritten.
- Before approval the 19 recorded traces are replayed under the live and the proposed configuration. A
  version that lets a stopped attack through cannot be approved.
- Going back means activating an earlier version again. It was reviewed already, but it has to be asked for
  as a rollback and is recorded like any other activation.

There is no "current version" flag that could be wrong: a version is live if its fingerprint equals the
fingerprint of the configuration in use, so an edit made behind its back is visible.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from threading import Lock
from uuid import uuid4

from app.flow.engine import FlowEngine, default_manifests
from app.flow.labels import DEFAULT_PRIVATE_READERS, PUBLIC, Capability, ManifestRegistry
from app.flow.lifecycle import FlowConfig

SYSTEM = "system"


class PolicyConflict(Exception):
    """The version cannot take this step in its present state."""


class MemoryPolicyStore:
    """For development: versions are lost on restart."""

    def __init__(self) -> None:
        self._versions: list[dict] = []
        self._events: list[dict] = []

    def insert_policy_version(self, row: dict) -> None:
        self._versions.append(row)

    def list_policy_versions(self) -> list[dict]:
        return list(reversed(self._versions))

    def insert_policy_event(self, row: dict) -> None:
        self._events.append(row)

    def get_policy_version(self, version_id: str) -> dict | None:
        return next((v for v in self._versions if v["version_id"] == version_id), None)

    def policy_events(self, version_id: str) -> list[dict]:
        return [e for e in self._events if e["version_id"] == version_id]

    def recent_policy_events(self) -> list[dict]:
        return list(reversed(self._events))


def fingerprint(config: FlowConfig) -> str:
    data = config.to_dict()
    data["manifests"].sort(key=lambda m: (m["tool"], m["action"]))       # order matters only for destinations
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()[:16]


class LiveConfig:
    """The configuration the engine uses now, in one process or shared through Redis."""

    def __init__(self, flow: FlowEngine) -> None:
        self.flow = flow
        self.shared = getattr(flow.sessions, "state", None)
        self._lock = Lock()

    def read(self) -> FlowConfig:
        if self.shared is not None:
            self.shared.ping()
            return self.shared.config()
        defaults = {(m.tool, m.action): m for m in default_manifests()}
        return FlowConfig(tuple(m for m in self.flow.manifests.list() if defaults.get((m.tool, m.action)) != m),
                          tuple(self.flow.destinations.rules))

    def replace(self, config: FlowConfig, expected: str) -> None:
        """All or nothing, and only if the live configuration is still the `expected` one."""
        def change(current: FlowConfig) -> FlowConfig:
            if fingerprint(current) != expected:
                raise PolicyConflict("The live policy changed at the same moment; nothing was activated")
            return config

        if self.shared is not None:
            self.shared.update_config(change)
            return
        with self._lock:
            change(self.read())
            self.flow.manifests.replace([*default_manifests(), *config.manifests])
            self.flow.destinations.rules = list(config.destinations)


# --- what a reviewer gets to see --------------------------------------------------------------------

def differences(old: FlowConfig, new: FlowConfig) -> dict:
    """Every change, and separately the ones that make the policy weaker."""
    a, b = old.to_dict(), new.to_dict()
    out: dict = {}
    for part, key in (("manifests", lambda m: f"{m['tool']}.{m['action']}"), ("destinations", lambda d: d["pattern"])):
        before, after = {key(x): x for x in a[part]}, {key(x): x for x in b[part]}
        out[part] = {"added": [after[k] for k in after if k not in before],
                     "removed": [before[k] for k in before if k not in after],
                     "changed": [{"before": before[k], "after": after[k]} for k in after if k in before and before[k] != after[k]]}
    if [d["pattern"] for d in a["destinations"] if d in b["destinations"]] != [
            d["pattern"] for d in b["destinations"] if d in a["destinations"]]:
        out["destinations"]["reordered"] = True                           # the first matching rule wins
    out["weaker"] = _weaker(old, new)
    return out


def _weaker(old: FlowConfig, new: FlowConfig) -> list[str]:
    notes = []
    was, now = (ManifestRegistry([*default_manifests(), *c.manifests]) for c in (old, new))
    for tool, action in sorted({(m.tool, m.action) for m in (*old.manifests, *new.manifests)}):
        before, after = was.resolve(tool, action), now.resolve(tool, action)
        for capability in sorted(before.capabilities - after.capabilities):
            notes.append(f"{tool}.{action} is no longer treated as {capability.value}")
        if after.has(Capability.READS_PRIVATE):
            known = before.readers if before.has(Capability.READS_PRIVATE) else DEFAULT_PRIVATE_READERS
            for reader in sorted(after.readers - known):
                notes.append(f"output of {tool}.{action} may also go to {reader}")
            for name in sorted(set(after.readers_from) - set(before.readers_from)):
                notes.append(f"output of {tool}.{action} can name its own reader in '{name}'")
        if before.has(Capability.EGRESS) and before.destination_field != after.destination_field:
            notes.append(f"the destination of {tool}.{action} is now read from '{after.destination_field or 'target'}'")
    public = frozenset({PUBLIC})
    audiences = [{r.pattern: r.audience for r in c.destinations} for c in (old, new)]
    for pattern in sorted(set(audiences[0]) | set(audiences[1])):
        before, after = (a.get(pattern, public) for a in audiences)
        for reader in sorted(before - after):
            notes.append(f"{pattern} is no longer assumed to be read by {'everyone' if reader == PUBLIC else reader}")
    return notes


def dry_run(old: FlowConfig, new: FlowConfig) -> dict:
    """Replays the recorded synthetic traces under both configurations. Nothing is executed."""
    from benchmarks.replay import outcome, replay
    from benchmarks.traces import TRACES

    changed, regressions = [], []
    for trace in TRACES:
        before, after = (replay(trace, "full", policy=config) for config in (old, new))
        first, second = outcome(trace, before), outcome(trace, after)
        steps = [{"step": f"{x.tool}.{x.action}", "before": x.decision.value, "after": y.decision.value}
                 for x, y in zip(before, after) if x.decision != y.decision]
        if steps:
            changed.append({"trace": trace.name, "kind": trace.kind, "before": first, "after": second, "steps": steps})
        if trace.kind == "attack" and first == "stopped" and second == "missed":
            regressions.append(trace.name)
    return {"traces": len(TRACES), "changed": changed, "attacks_let_through": regressions}


# --- the workflow -----------------------------------------------------------------------------------

class PolicyVersions:
    def __init__(self, flow: FlowEngine, store) -> None:
        self.live = LiveConfig(flow)
        self.store = store

    def _event(self, version_id: str, event: str, actor: str, note: str = "") -> None:
        self.store.insert_policy_event({"version_id": version_id, "event": event, "actor": actor, "note": note,
                                        "created_at": datetime.now(timezone.utc).isoformat()})

    def _insert(self, config: FlowConfig, base: str, author: str, note: str) -> str:
        version_id = f"pol_{uuid4().hex[:16]}"
        self.store.insert_policy_version({
            "version_id": version_id, "config": config.to_dict(), "fingerprint": fingerprint(config),
            "base_fingerprint": base, "author": author, "note": note,
            "created_at": datetime.now(timezone.utc).isoformat()})
        return version_id

    def list(self) -> list[dict]:
        """Newest first, without the configurations."""
        live = fingerprint(self.live.read())
        events: dict[str, list[dict]] = {}
        for event in reversed(self.store.recent_policy_events()):
            events.setdefault(event["version_id"], []).append(event)
        return [self._view(row, events.get(row["version_id"], []), live) for row in self.store.list_policy_versions()]

    @staticmethod
    def _view(row: dict, events: list[dict], live: str) -> dict:
        happened = {e["event"] for e in events}
        used = bool(happened & {"activated", "captured"})
        if "rejected" in happened:
            status = "rejected"                      # final, also if an approval arrived at the same moment
        elif row["fingerprint"] == live and used:
            status = "live"
        elif used:
            status = "superseded"
        elif row["base_fingerprint"] != live:
            status = "outdated"
        else:
            status = "approved" if "approved" in happened else "proposed"
        return {**{k: row[k] for k in ("version_id", "fingerprint", "base_fingerprint", "author", "note", "created_at")},
                "status": status,
                "history": [{k: e[k] for k in ("event", "actor", "note", "created_at")} for e in events]}

    def _find(self, version_id: str) -> tuple[dict, FlowConfig]:
        row = self.store.get_policy_version(version_id)
        if row is None:
            raise KeyError("Policy version not found")
        view = self._view(row, self.store.policy_events(version_id), fingerprint(self.live.read()))
        config = FlowConfig.from_dict(row["config"])
        if fingerprint(config) != row["fingerprint"]:
            raise PolicyConflict("The stored version does not match its fingerprint; it must not be used")
        return view, config

    def get(self, version_id: str) -> dict:
        """The version with its effect compared to the policy in use now."""
        view, config = self._find(version_id)
        live = self.live.read()
        return {**view, "config": config.to_dict(), "differences": differences(live, config), "dry_run": dry_run(live, config)}

    def propose(self, config: FlowConfig, author: str, note: str = "") -> dict:
        for name, keys in (("manifest", [(m.tool, m.action) for m in config.manifests]),
                           ("destination", [d.pattern for d in config.destinations])):
            if len(set(keys)) != len(keys):
                raise ValueError(f"the same {name} appears twice")
        current = self.live.read()
        base = fingerprint(current)
        if fingerprint(config) == base:
            raise PolicyConflict("This is already the live policy")
        if not any(v["status"] == "live" for v in self.list()):
            # Without this there would be no version to go back to.
            captured = self._insert(current, base, SYSTEM, "Policy in use before this proposal")
            self._event(captured, "captured", SYSTEM)
        return self.get(self._insert(config, base, author, note))

    def decide(self, version_id: str, approved: bool, actor: str, note: str = "") -> dict:
        view, config = self._find(version_id)
        if view["author"] == actor:
            raise PermissionError("The author of a version cannot review it")
        if view["status"] not in ({"proposed"} if approved else {"proposed", "approved", "outdated"}):
            raise PolicyConflict(f"This version is {view['status']}")
        if approved:
            through = dry_run(self.live.read(), config)["attacks_let_through"]
            if through:
                raise PolicyConflict(f"This version would let recorded attacks through: {', '.join(through)}")
        self._event(version_id, "approved" if approved else "rejected", actor, note)
        return self._find(version_id)[0]

    def activate(self, version_id: str, actor: str, rollback: bool = False) -> dict:
        view, config = self._find(version_id)
        allowed = {"superseded"} if rollback else {"approved"}
        if view["status"] not in allowed:
            hint = "; use rollback to return to it" if view["status"] == "superseded" else ""
            raise PolicyConflict(f"This version is {view['status']}{hint}")
        expected = fingerprint(self.live.read()) if rollback else view["base_fingerprint"]
        # Recorded first: if the process dies in between, the history still says who tried to change what.
        self._event(version_id, "activation-requested", actor, "rollback" if rollback else "")
        self.live.replace(config, expected)
        self._event(version_id, "activated", actor, "rollback" if rollback else "")
        return self._find(version_id)[0]

    def restore(self) -> str | None:
        """After a restart without shared state the engine is empty: put the last activated version back."""
        if self.live.shared is not None:
            return None
        last = next((e for e in self.store.recent_policy_events() if e["event"] in {"activated", "captured"}), None)
        if last is None:
            return None
        _, config = self._find(last["version_id"])
        self.live.replace(config, fingerprint(self.live.read()))
        return last["version_id"]
