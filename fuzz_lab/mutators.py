"""Seeded, bounds-safe input mutators (the classic AFL/libFuzzer set).

Every mutator takes ``(data, rng, dictionary)`` and returns new ``bytes``;
the input is never modified.  All randomness flows through the caller's
``random.Random`` instance, so a campaign is fully reproducible from its
seed.  Empty inputs and empty dictionaries are handled without raising.
"""

from __future__ import annotations

import random
from typing import Callable, List, Sequence

Mutator = Callable[[bytes, random.Random, Sequence[bytes]], bytes]

MAX_LEN = 4096  # hard cap so extension mutators cannot run away


def _rand_pos(rng: random.Random, data: bytes) -> int:
    return rng.randrange(len(data)) if data else 0


def bit_flip(data: bytes, rng: random.Random, dictionary=()) -> bytes:
    """Flip one random bit."""
    if not data:
        return bytes([1 << rng.randrange(8)])
    buf = bytearray(data)
    pos = _rand_pos(rng, data)
    buf[pos] ^= 1 << rng.randrange(8)
    return bytes(buf)


def byte_flip(data: bytes, rng: random.Random, dictionary=()) -> bytes:
    """XOR one random byte with 0xFF."""
    if not data:
        return b"\xff"
    buf = bytearray(data)
    buf[_rand_pos(rng, data)] ^= 0xFF
    return bytes(buf)


def byte_set(data: bytes, rng: random.Random, dictionary=()) -> bytes:
    """Set one random byte to a random (or interesting) value."""
    interesting = [0x00, 0x01, 0x7F, 0x80, 0xAA, 0xBB, 0xFF, 0x10, 0x04]
    value = rng.choice(interesting) if rng.random() < 0.5 else rng.randrange(256)
    if not data:
        return bytes([value])
    buf = bytearray(data)
    buf[_rand_pos(rng, data)] = value
    return bytes(buf)


def arithmetic(data: bytes, rng: random.Random, dictionary=()) -> bytes:
    """Add/subtract a small delta (1..35, AFL-style) to one byte, wrapping."""
    if not data:
        return bytes([rng.randrange(256)])
    buf = bytearray(data)
    pos = _rand_pos(rng, data)
    delta = rng.randint(1, 35) * rng.choice([-1, 1])
    buf[pos] = (buf[pos] + delta) & 0xFF
    return bytes(buf)


def dictionary_insert(data: bytes, rng: random.Random, dictionary=()) -> bytes:
    """Insert a dictionary token at a random position."""
    if not dictionary:
        return byte_set(data, rng, dictionary)
    token = rng.choice(list(dictionary))
    pos = rng.randrange(len(data) + 1)
    return (data[:pos] + token + data[pos:])[:MAX_LEN]


def dictionary_overwrite(data: bytes, rng: random.Random, dictionary=()) -> bytes:
    """Overwrite a slice of the input with a dictionary token.

    This is the mutator that defeats magic-byte comparisons: a near-miss
    seed such as ``\\xff\\x04BUG?`` becomes ``\\xff\\x04BUG!`` when the
    ``BUG!`` token lands exactly over the old value.
    """
    if not dictionary:
        return byte_set(data, rng, dictionary)
    token = rng.choice(list(dictionary))
    if not data:
        return token[:MAX_LEN]
    pos = rng.randrange(len(data))
    return (data[:pos] + token + data[pos + len(token):])[:MAX_LEN]


def truncate(data: bytes, rng: random.Random, dictionary=()) -> bytes:
    """Cut the input at a random point (keeps at least 1 byte if non-empty)."""
    if len(data) <= 1:
        return data
    return data[: rng.randint(1, len(data) - 1)]


def extend(data: bytes, rng: random.Random, dictionary=()) -> bytes:
    """Append 1..16 random bytes (or a dictionary token)."""
    if dictionary and rng.random() < 0.5:
        return (data + rng.choice(list(dictionary)))[:MAX_LEN]
    extra = bytes(rng.randrange(256) for _ in range(rng.randint(1, 16)))
    return (data + extra)[:MAX_LEN]


def splice(
    data: bytes,
    rng: random.Random,
    dictionary=(),
    other: bytes = b"",
) -> bytes:
    """Crossover: head of ``data`` + tail of ``other`` (or of a dict token)."""
    partner = other or (rng.choice(list(dictionary)) if dictionary else b"")
    if not data:
        return partner[:MAX_LEN]
    if not partner:
        return data
    cut_a = rng.randrange(len(data) + 1)
    cut_b = rng.randrange(len(partner) + 1)
    return (data[:cut_a] + partner[cut_b:])[:MAX_LEN]


# Weighted registry: dictionary mutators get extra weight because both lab
# targets gate their bugs behind magic values, exactly like real parsers
# gate interesting code behind magic numbers / keywords.
MUTATORS: List[Mutator] = [
    bit_flip,
    byte_flip,
    byte_set,
    arithmetic,
    arithmetic,
    dictionary_insert,
    dictionary_insert,
    dictionary_overwrite,
    dictionary_overwrite,
    dictionary_overwrite,
    truncate,
    extend,
    splice,
]


def mutate(
    data: bytes,
    rng: random.Random,
    dictionary: Sequence[bytes] = (),
    other: bytes = b"",
    rounds: int | None = None,
) -> bytes:
    """Apply 1..4 stacked mutations (AFL's "havoc" stage, miniature)."""
    if rounds is None:
        rounds = rng.randint(1, 4)
    result = data
    for _ in range(rounds):
        mutator = rng.choice(MUTATORS)
        if mutator is splice:
            result = splice(result, rng, dictionary, other=other)
        else:
            result = mutator(result, rng, dictionary)
        if len(result) > MAX_LEN:
            result = result[:MAX_LEN]
    return result
