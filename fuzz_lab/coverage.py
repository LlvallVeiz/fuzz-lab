"""Edge/branch coverage tracking, AFL-style bitmap edition.

Targets call :func:`hit` at branch points with a stable edge id (a string
such as ``"tlv:type_ff"``).  Hits are counted in a bitmap-like dict whose
counts saturate at 255, mirroring AFL's 8-bit counters.  The set of edge
ids seen during one execution is what the fuzzer uses to decide whether an
input is "interesting" (it reached code no earlier input reached).
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Dict, FrozenSet, Iterator, Set

MAX_COUNT = 255  # AFL bitmap counters are one byte and saturate.


class Coverage:
    """Collect edge hits for a single execution (or accumulate over many)."""

    def __init__(self) -> None:
        self.bitmap: Dict[str, int] = {}

    def hit(self, edge_id: str) -> None:
        """Record one traversal of ``edge_id`` (saturating counter)."""
        current = self.bitmap.get(edge_id, 0)
        if current < MAX_COUNT:
            self.bitmap[edge_id] = current + 1

    def reset(self) -> None:
        self.bitmap.clear()

    @property
    def edges(self) -> FrozenSet[str]:
        """The set of distinct edges hit at least once."""
        return frozenset(self.bitmap)

    def count(self, edge_id: str) -> int:
        return self.bitmap.get(edge_id, 0)

    def __len__(self) -> int:
        return len(self.bitmap)

    def merge(self, other: "Coverage") -> Set[str]:
        """Merge ``other`` into self; return edges that were new to self."""
        new = set(other.bitmap) - set(self.bitmap)
        for edge, n in other.bitmap.items():
            self.bitmap[edge] = min(MAX_COUNT, self.bitmap.get(edge, 0) + n)
        return new

    def snapshot(self) -> Dict[str, int]:
        return dict(self.bitmap)


# --- module-level "current execution" coverage -----------------------------
# Targets import ``hit`` and call it unconditionally; outside a
# ``collect()`` block hits land in a throwaway Coverage so direct calls to a
# parser (e.g. in a REPL) never crash.

_current = Coverage()


def hit(edge_id: str) -> None:
    """Record an edge hit in the currently-collected execution."""
    _current.hit(edge_id)


@contextmanager
def collect() -> Iterator[Coverage]:
    """Run a block with a fresh Coverage and yield it afterwards.

    Usage::

        with collect() as cov:
            parse(data)
        edges = cov.edges
    """
    global _current
    previous = _current
    _current = Coverage()
    try:
        yield _current
    finally:
        _current = previous
