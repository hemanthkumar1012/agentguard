"""The keyed hash that protects evidence in Redis."""
import random

import numpy as np
import pytest

from app.flow.keyed_hash import StateKey, siphash24

MASK = (1 << 64) - 1
SECRET = "test-only-state-key-0123456789abcdef"


def reference(key: bytes, message: bytes) -> int:
    """SipHash-2-4 for 8-byte messages, one value at a time, straight from the paper."""
    rotl = lambda x, b: ((x << b) | (x >> (64 - b))) & MASK
    k0, k1 = int.from_bytes(key[:8], "little"), int.from_bytes(key[8:], "little")
    v = [k0 ^ 0x736F6D6570736575, k1 ^ 0x646F72616E646F6D, k0 ^ 0x6C7967656E657261, k1 ^ 0x7465646279746573]

    def rounds(n):
        for _ in range(n):
            v[0] = (v[0] + v[1]) & MASK; v[1] = rotl(v[1], 13) ^ v[0]; v[0] = rotl(v[0], 32)
            v[2] = (v[2] + v[3]) & MASK; v[3] = rotl(v[3], 16) ^ v[2]
            v[0] = (v[0] + v[3]) & MASK; v[3] = rotl(v[3], 21) ^ v[0]
            v[2] = (v[2] + v[1]) & MASK; v[1] = rotl(v[1], 17) ^ v[2]; v[2] = rotl(v[2], 32)

    for block in (int.from_bytes(message, "little"), 8 << 56):
        v[3] ^= block; rounds(2); v[0] ^= block
    v[2] ^= 0xFF
    rounds(4)
    return v[0] ^ v[1] ^ v[2] ^ v[3]


def test_published_vector():
    # vectors_sip64[8] of the reference implementation: key 00..0f, message 00..07
    key, message = bytes(range(16)), bytes(range(8))
    expected = int.from_bytes(bytes([0x62, 0x24, 0x93, 0x9A, 0x79, 0xF5, 0xF5, 0x93]), "little")
    assert reference(key, message) == expected
    assert int(siphash24(key, np.array([int.from_bytes(message, "little")], dtype=np.uint64))[0]) == expected


def test_vectorised_version_equals_the_reference():
    rng = random.Random(7)
    key = rng.randbytes(16)
    values = [rng.getrandbits(64) for _ in range(500)] + [0, MASK]
    assert siphash24(key, np.array(values, dtype=np.uint64)).tolist() == [
        reference(key, v.to_bytes(8, "little")) for v in values]


def test_hashes_depend_on_key_agent_kind_and_namespace():
    base = StateKey(SECRET).hash_values("prints", "a", [1, 2, 3])
    assert len(base) == 3
    for other in (StateKey(SECRET + "x").hash_values("prints", "a", [1, 2, 3]), StateKey(SECRET).hash_values("prints", "b", [1, 2, 3]),
                  StateKey(SECRET).hash_values("secrets", "a", [1, 2, 3]), StateKey(SECRET, "t2").hash_values("prints", "a", [1, 2, 3])):
        assert not base & other


def test_short_keys_are_refused_and_the_key_is_never_shown():
    with pytest.raises(ValueError):
        StateKey("short")
    assert SECRET not in repr(StateKey(SECRET))
