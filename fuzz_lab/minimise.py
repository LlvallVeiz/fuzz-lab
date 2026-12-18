"""Corpus minimisation (greedy set cover) and crash minimisation (ddmin).

* :func:`minimise_corpus` keeps the smallest subset of corpus entries that
  still covers every edge the full corpus covered -- the same idea as
  ``afl-cmin`` / libFuzzer's ``-merge=1``.
* :func:`minimise_crash` shrinks one crashing input with delta debugging:
  repeatedly try deleting chunks (halves, quarters, ..., single bytes),
  keeping a deletion only if the same bug id still triggers.  A final
  byte-simplification pass tries zeroing bytes.  Same idea as
  ``afl-tmin`` / ``creduce`` in miniature.
"""

from __future__ import annotations

from typing import Callable, FrozenSet, List, Sequence, Set, Tuple

from .engine import CorpusEntry, run_one


def minimise_corpus(
    entries: Sequence[CorpusEntry],
) -> List[CorpusEntry]:
    """Greedy set cover: fewest entries preserving total edge coverage.

    At each step pick the entry covering the most still-uncovered edges;
    ties break toward the shorter input (cheaper to mutate/minimise).
    """
    universe: Set[str] = set()
    for entry in entries:
        universe |= set(entry.edges)
    uncovered = set(universe)
    chosen: List[CorpusEntry] = []
    remaining = list(entries)
    while uncovered and remaining:
        best = max(
            remaining,
            key=lambda e: (len(set(e.edges) & uncovered), -len(e.data)),
        )
        gain = set(best.edges) & uncovered
        if not gain:
            break
        chosen.append(best)
        remaining.remove(best)
        uncovered -= gain
    return chosen


def corpus_coverage(entries: Sequence[CorpusEntry]) -> FrozenSet[str]:
    edges: Set[str] = set()
    for entry in entries:
        edges |= set(entry.edges)
    return frozenset(edges)



def _ddmin(data: bytes, interesting: Callable[[bytes], bool]) -> bytes:
    """Delta-debugging chunk removal, coarse to fine.

    Chunk sizes walk every value from len//2 down to 1 (for the small
    inputs a lab fuzzer produces) rather than only powers of two --
    otherwise a 4-byte prefix record in a 10-byte input can never be
    removed in one step and the minimiser stalls in a local minimum.
    For large inputs only power-of-two chunk sizes are tried, keeping
    the number of predicate calls O(n log n)-ish.
    """
    current = data
    while len(current) >= 2:
        if len(current) <= 256:
            sizes = range(max(1, len(current) // 2), 0, -1)
        else:
            sizes = []
            size = len(current) // 2
            while size >= 1:
                sizes.append(size)
                size //= 2
        reduced = False
        for chunk in sizes:
            pos = 0
            while pos < len(current):
                candidate = current[:pos] + current[pos + chunk:]
                if candidate and interesting(candidate):
                    current = candidate
                    reduced = True
                    # stay at same pos: new bytes shifted into window
                else:
                    pos += chunk
            if reduced:
                break  # restart coarse on the smaller input
        if not reduced:
            break
    return current

def _crashes_with(target: str, data: bytes, bug_id: str) -> bool:
    outcome, _edges, found = run_one(target, data)
    return outcome == "crash" and found == bug_id


def minimise_crash(
    target: str,
    data: bytes,
    bug_id: str | None = None,
) -> Tuple[bytes, str]:
    """Shrink ``data`` while it keeps triggering the same bug.

    Returns ``(minimised_bytes, bug_id)``.  Raises ValueError if the input
    does not crash (or crashes with a different bug than ``bug_id``).
    """
    outcome, _edges, found = run_one(target, data)
    if outcome != "crash" or found is None:
        raise ValueError("input does not crash; nothing to minimise")
    if bug_id is not None and found != bug_id:
        raise ValueError(f"input triggers {found}, not {bug_id}")
    bug_id = found

    def interesting(candidate: bytes) -> bool:
        return bool(candidate) and _crashes_with(target, candidate, bug_id)

    current = _ddmin(data, interesting)

    # Byte simplification: zeroing a byte that does not matter makes the
    # repro easier to read (and sometimes enables further deletion).
    for i in range(len(current)):
        if current[i] != 0:
            candidate = current[:i] + b"\x00" + current[i + 1:]
            if interesting(candidate):
                current = candidate
    # One last single-byte deletion sweep after simplification.
    i = 0
    while i < len(current):
        candidate = current[:i] + current[i + 1:]
        if candidate and interesting(candidate):
            current = candidate
        else:
            i += 1
    return current, bug_id


# Generic predicate version, handy for tests / other targets.
def minimise_bytes(
    data: bytes, predicate: Callable[[bytes], bool]
) -> bytes:
    """ddmin against an arbitrary predicate (must hold for ``data``)."""
    if not predicate(data):
        raise ValueError("predicate does not hold for the input")
    return _ddmin(data, lambda c: bool(c) and predicate(c))
