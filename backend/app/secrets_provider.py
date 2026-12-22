"""Where the vault's real secret values come from.

A provider answers one question: the value for a name, on this worker. Rules (who may use a secret, where it
may go, whether it is revoked) are not its business; they live in the vault. A managed service such as a KMS
can be added by writing another class with the same two methods.
"""
from __future__ import annotations

from collections.abc import Mapping
import re
from typing import Protocol

PREFIX = "AGENTGUARD_SECRET_"
MIN_SECRET_LENGTH = 8


class SecretsProvider(Protocol):
    def names(self) -> list[str]: ...

    def get(self, name: str) -> str | None: ...


class EnvSecretsProvider:
    """Values set in the host's environment settings: AGENTGUARD_SECRET_RAZORPAY holds the secret `razorpay`.

    The prefix is fixed, so a rule can never point at another setting such as the database key. Values are
    read once at start, as environment variables only change with a restart.
    """

    NAME = re.compile(r"^[a-z0-9_]{1,64}$")      # one name per variable: "a-b", "a.b" and "A_B" would collide

    def __init__(self, environment: Mapping[str, str]) -> None:
        self._values = {key.removeprefix(PREFIX).lower(): value for key, value in environment.items()
                        if key.startswith(PREFIX) and value}
        short = sorted(name for name, value in self._values.items() if len(value) < MIN_SECRET_LENGTH)
        if short:
            raise ValueError(f"too short to be a credential: {', '.join(self.variable(name) for name in short)}")

    @staticmethod
    def variable(name: str) -> str:
        return PREFIX + name.upper()

    def names(self) -> list[str]:
        return sorted(self._values)

    def get(self, name: str) -> str | None:
        return self._values.get(name)

    def __repr__(self) -> str:
        return f"EnvSecretsProvider(names={self.names()})"
