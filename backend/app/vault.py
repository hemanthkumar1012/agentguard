"""Credential injection: the agent works with handles, the gateway holds the real secrets.

Before, an agent that needed an API key read it from a vault tool, so the key sat in its context. A
prompt injection could then send it anywhere, and even a legitimate call made the inspector see "a
secret leaving" (trace api-key-used-with-its-own-provider needed a human every time).

Now:
- an operator stores the secret with the destinations it may be sent to and the agents that may use it;
- the agent writes a handle such as `{{secret:razorpay}}` wherever the key belongs (a header, a URL);
- the gateway checks every handle in an allowed request: the secret exists, this agent may use it, and
  every destination of the call matches the secret's allowed destinations. If not, the request is
  blocked (rule S1). This check happens before policy, so nothing else can allow it;
- only after the decision, at execution, is the handle replaced by the real value;
- the tool's output is scrubbed before the agent sees it: the real value, and its base64, hex and
  URL-encoded forms, become the handle again (an API that echoes the key back cannot leak it).

So the decision path, the audit trail and the agent's context never contain the secret, and a fully
hijacked agent cannot leak a key it never had.

Two vaults: SecretVault keeps rules and values in this process. SharedSecretVault
(AGENTGUARD_SECRETS_PROVIDER=env) keeps the rules in the database, so that a rule or a revocation counts on
every worker, and takes the values from each worker's own environment (app/secrets_provider.py).
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
from fnmatch import fnmatchcase
import hashlib
import re
from threading import Lock
from urllib.parse import quote

from app.secrets_provider import MIN_SECRET_LENGTH, EnvSecretsProvider

HANDLE = re.compile(r"\{\{\s*secret:([A-Za-z0-9_.-]{1,64})\s*\}\}")
NAME = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class SecretUnavailable(RuntimeError):
    """A handle could not be replaced at execution time. The tool must not run."""


def _fingerprint(value: str) -> str:
    """Enough to tell two versions apart, never enough to recover the value."""
    return hashlib.sha256(value.encode()).hexdigest()[:12]


@dataclass(frozen=True)
class StoredSecret:
    name: str
    value: str = field(repr=False)
    allowed_destinations: tuple[str, ...]
    allowed_agents: tuple[str, ...]          # "*" = any agent
    created_at: datetime

    def metadata(self) -> dict:
        return {
            "name": self.name,
            "allowed_destinations": list(self.allowed_destinations),
            "allowed_agents": list(self.allowed_agents),
            "created_at": self.created_at.isoformat(),
            "sha256_prefix": _fingerprint(self.value),
        }


def handles_in(value) -> set[str]:
    """Names of every {{secret:...}} handle anywhere in a JSON-like value."""
    found: set[str] = set()

    def walk(item, depth=0):
        if depth > 10:
            return
        if isinstance(item, str):
            found.update(HANDLE.findall(item))
        elif isinstance(item, dict):
            for key, inner in item.items():
                walk(key, depth + 1)
                walk(inner, depth + 1)
        elif isinstance(item, (list, tuple)):
            for inner in item:
                walk(inner, depth + 1)

    walk(value)
    return found


def _map_strings(value, change, depth=0):
    if depth > 10:
        return value
    if isinstance(value, str):
        return change(value)
    if isinstance(value, dict):
        return {key: _map_strings(inner, change, depth + 1) for key, inner in value.items()}
    if isinstance(value, list):
        return [_map_strings(inner, change, depth + 1) for inner in value]
    if isinstance(value, tuple):
        return tuple(_map_strings(inner, change, depth + 1) for inner in value)
    return value


class SecretVault:
    def __init__(self) -> None:
        self._secrets: dict[str, StoredSecret] = {}
        self._lock = Lock()

    @staticmethod
    def _rule(name: str, value: str, allowed_destinations: list[str], allowed_agents: list[str]) -> StoredSecret:
        if not NAME.match(name):
            raise ValueError("secret names use letters, digits, '.', '_' or '-' (max 64)")
        if len(value) < MIN_SECRET_LENGTH:
            raise ValueError("secret value is too short to be a credential")
        if not allowed_destinations or any(p.strip() in {"*", "*://*", "http*"} for p in allowed_destinations):
            raise ValueError("a secret must be bound to specific destinations, not to everything")
        if not allowed_agents:
            raise ValueError("name the agents that may use this secret, or '*'")
        return StoredSecret(name, value, tuple(p.strip().lower() for p in allowed_destinations),
                            tuple(allowed_agents), datetime.now(timezone.utc))

    def put(self, name: str, value: str | None, allowed_destinations: list[str], allowed_agents: list[str]) -> StoredSecret:
        if value is None:
            raise ValueError("this vault stores the value, so it must be given")
        secret = self._rule(name, value, allowed_destinations, allowed_agents)
        with self._lock:
            self._secrets[name] = secret
        return secret

    def _find(self, name: str) -> StoredSecret | str:
        """The secret, or why it cannot be used."""
        return self._secrets.get(name) or f"Secret handle '{name}' does not exist or was revoked."

    def _values(self) -> list[tuple[str, str]]:
        return [(secret.name, secret.value) for secret in list(self._secrets.values())]

    def revoke(self, name: str) -> bool:
        with self._lock:
            return self._secrets.pop(name, None) is not None

    def list(self) -> list[dict]:
        return [s.metadata() for s in sorted(self._secrets.values(), key=lambda s: s.name)]

    def check(self, agent_id: str, payload, extra_text: list[str], destinations: list[str]) -> str | None:
        """None if every handle in the request may be used here, otherwise the reason to block."""
        names = handles_in(payload) | handles_in(extra_text)
        for name in sorted(names):
            secret = self._find(name)
            if isinstance(secret, str):
                return secret
            if "*" not in secret.allowed_agents and agent_id not in secret.allowed_agents:
                return f"This agent may not use secret '{name}'."
            for destination in destinations:
                if not any(fnmatchcase(destination.strip().lower(), pattern) for pattern in secret.allowed_destinations):
                    return (f"Secret '{name}' may only be sent to {', '.join(secret.allowed_destinations)}; "
                            f"this request goes to {destination}.")
        return None

    def inject(self, payload):
        """Replaces handles with real values. Call only for an allowed request, right before execution."""
        found = {name: self._find(name) for name in handles_in(payload)}
        for secret in found.values():
            if isinstance(secret, str):              # revoked since the decision
                raise SecretUnavailable(secret)

        def replace(text: str) -> str:
            return HANDLE.sub(lambda m: found[m.group(1)].value if m.group(1) in found else m.group(0), text)
        return _map_strings(payload, replace)

    def scrub(self, output):
        """Turns any copy of a stored secret in tool output back into its handle."""
        forms: list[tuple[str, str]] = []
        for name, value in self._values():
            raw = value.encode()
            handle = "{{secret:%s}}" % name
            for form in {value, base64.b64encode(raw).decode(), base64.b64encode(raw).decode().rstrip("="),
                         base64.urlsafe_b64encode(raw).decode().rstrip("="), raw.hex(), quote(value, safe="")}:
                forms.append((form, handle))
        forms.sort(key=lambda pair: len(pair[0]), reverse=True)   # longest first, so encodings win over substrings

        def replace(text: str) -> str:
            for form, handle in forms:
                if form and form in text:
                    text = text.replace(form, handle)
            return text
        return _map_strings(output, replace)


class SharedSecretVault(SecretVault):
    """Rules in the database, read for every use; values from this worker's provider, never stored."""

    def __init__(self, provider: EnvSecretsProvider, store) -> None:
        super().__init__()
        self.provider = provider
        self.store = store

    def put(self, name: str, value: str | None, allowed_destinations: list[str], allowed_agents: list[str]) -> StoredSecret:
        if value is not None:
            raise ValueError("this vault does not store values; set the value on the host instead")
        if not self.provider.NAME.match(name):
            raise ValueError("secret names use lower-case letters, digits or '_' (max 64) with this provider")
        value = self.provider.get(name)
        if value is None:
            raise ValueError(f"{self.provider.variable(name)} is not set on this worker")
        secret = self._rule(name, value, allowed_destinations, allowed_agents)
        self.store.upsert_vault_secret(name, secret.allowed_destinations, secret.allowed_agents, _fingerprint(value),
                                       secret.created_at)
        return secret

    def revoke(self, name: str) -> bool:
        return self.store.revoke_vault_secret(name)

    def list(self) -> list[dict]:
        return [{"name": row["name"], "allowed_destinations": row["allowed_destinations"],
                 "allowed_agents": row["allowed_agents"], "created_at": row["created_at"],
                 "sha256_prefix": row["value_fingerprint"]}
                for row in sorted(self.store.list_vault_secrets(), key=lambda row: row["name"])]

    def _find(self, name: str) -> StoredSecret | str:
        row = self.store.get_vault_secret(name)
        if row is None:
            return f"Secret handle '{name}' does not exist or was revoked."
        value = self.provider.get(name)
        if value is None:
            return f"Secret '{name}' is not configured on this worker."
        if _fingerprint(value) != row["value_fingerprint"]:
            return f"The value of secret '{name}' on this worker differs from the one an operator registered."
        return StoredSecret(name, value, tuple(row["allowed_destinations"]), tuple(row["allowed_agents"]),
                            datetime.fromisoformat(row["created_at"].replace("Z", "+00:00")))

    def _values(self) -> list[tuple[str, str]]:
        # Everything this worker holds, revoked or not: a revoked key in tool output is still a leak.
        return [(name, self.provider.get(name)) for name in self.provider.names()]
