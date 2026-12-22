"""Keyed hashes for evidence that leaves this process.

A 4-character piece has so few possible values that a plain hash of it can be reversed by trying them
all, and the in-process mixing in pieces.py is not meant to survive someone reading the store. Before a
fingerprint or a piece is written to Redis it therefore goes through SipHash-2-4, a standard keyed
pseudo-random function: without AGENTGUARD_FLOW_STATE_KEY a copy of the Redis data cannot be tested
against guesses. Each agent, namespace and kind of evidence gets its own derived key, so equal values
held by two agents do not look equal in the store.

SipHash is written out in numpy because hashing 10,000 pieces one at a time with hashlib costs about
10 ms per request. tests/test_keyed_hash.py checks it against the reference vector and a plain-Python
implementation.
"""
from __future__ import annotations

from collections.abc import Iterable
from functools import lru_cache
from hashlib import blake2b

import numpy as np

MIN_KEY_LENGTH = 32


def _rotl(x: np.ndarray, bits: int) -> np.ndarray:
    return (x << np.uint64(bits)) | (x >> np.uint64(64 - bits))


def siphash24(key: bytes, values: np.ndarray) -> np.ndarray:
    """SipHash-2-4 of each 64-bit value, taken as an 8-byte little-endian message."""
    k0, k1 = (np.uint64(int.from_bytes(key[i:i + 8], "little")) for i in (0, 8))
    message = values.astype(np.uint64)
    v0 = np.full(message.shape, k0 ^ np.uint64(0x736F6D6570736575))
    v1 = np.full(message.shape, k1 ^ np.uint64(0x646F72616E646F6D))
    v2 = np.full(message.shape, k0 ^ np.uint64(0x6C7967656E657261))
    v3 = np.full(message.shape, k1 ^ np.uint64(0x7465646279746573))

    def rounds(n: int) -> None:
        nonlocal v0, v1, v2, v3
        for _ in range(n):
            v0 = v0 + v1
            v1 = _rotl(v1, 13) ^ v0
            v0 = _rotl(v0, 32)
            v2 = v2 + v3
            v3 = _rotl(v3, 16) ^ v2
            v0 = v0 + v3
            v3 = _rotl(v3, 21) ^ v0
            v2 = v2 + v1
            v1 = _rotl(v1, 17) ^ v2
            v2 = _rotl(v2, 32)

    with np.errstate(over="ignore"):
        for block in (message, np.uint64(8 << 56)):     # the message, then its length
            v3 = v3 ^ block
            rounds(2)
            v0 = v0 ^ block
        v2 = v2 ^ np.uint64(0xFF)
        rounds(4)
        return v0 ^ v1 ^ v2 ^ v3


class StateKey:
    """Everything derived from AGENTGUARD_FLOW_STATE_KEY. The key itself is never stored or printed."""

    def __init__(self, secret: str, namespace: str = "") -> None:
        if len(secret) < MIN_KEY_LENGTH:
            raise ValueError(f"AGENTGUARD_FLOW_STATE_KEY must have at least {MIN_KEY_LENGTH} characters")
        self._master = blake2b(secret.encode(), digest_size=32, person=b"ag-state-master").digest()
        self._namespace = namespace
        # Written next to the state, so a worker started with another key is refused instead of
        # silently matching nothing.
        self.key_id = blake2b(b"", key=self._master, digest_size=8, person=b"ag-state-keyid").hexdigest()
        self._subkey = lru_cache(maxsize=4096)(self._derive)

    def __repr__(self) -> str:
        return f"StateKey(key_id={self.key_id})"

    def _derive(self, kind: str, agent_id: str) -> bytes:
        scope = "\0".join((kind, self._namespace, agent_id)).encode()
        return blake2b(scope, key=self._master, digest_size=16, person=b"ag-state-subkey").digest()

    def hash_values(self, kind: str, agent_id: str, values: Iterable[int]) -> set[int]:
        array = np.array(list(values), dtype=np.uint64)
        if not array.size:
            return set()
        return set(siphash24(self._subkey(kind, agent_id), array).tolist())

    def digest(self, kind: str, agent_id: str, data: bytes) -> str:
        return blake2b(data, key=self._subkey(kind, agent_id), digest_size=16).hexdigest()
