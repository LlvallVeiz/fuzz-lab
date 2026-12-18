"""Coverage-guided fuzzing engine.

Loop (the standard one, as in AFL/libFuzzer):

1. Pick a corpus entry, weighted by a power schedule that favours inputs
   covering more edges and penalises long inputs (they mutate slower and
   minimise worse).
2. Mutate it (stacked mutators; sometimes splice with another entry).
3. Run the target under coverage collection.
4. Classify: ok / rejected (ParseError) / crash (CrashError, deduped by
   bug id).  Unexpected exception types are also recorded as crashes,
   keyed by exception type -- in a real target those are the interesting
   ones; here the parsers only raise the two documented types.
5. If the input hit any edge never seen before, keep it in the corpus.
6. Stop at the exec budget or the wall-clock budget, whichever comes first.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Sequence, Tuple

from .coverage import Coverage, collect
from .mutators import mutate
from .targets import DICTIONARIES, SEEDS, TARGETS, CrashError, ParseError


@dataclass
class CorpusEntry:
    data: bytes
    edges: FrozenSet[str]
    exec_found: int  # exec number at which this entry entered the corpus


@dataclass
class Crash:
    bug_id: str
    data: bytes
    exec_found: int
    detail: str = ""


@dataclass
class CampaignStats:
    target: str
    seed: int
    execs: int = 0
    elapsed_sec: float = 0.0
    corpus_size: int = 0
    coverage_edges: int = 0
    seed_coverage_edges: int = 0
    crashes: Dict[str, Crash] = field(default_factory=dict)
    rejected: int = 0
    accepted: int = 0
    # (execs, coverage_edges, unique_crashes) samples for plotting
    history: List[Tuple[int, int, int]] = field(default_factory=list)

    @property
    def execs_per_sec(self) -> float:
        return self.execs / self.elapsed_sec if self.elapsed_sec > 0 else 0.0

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "seed": self.seed,
            "execs": self.execs,
            "elapsed_sec": round(self.elapsed_sec, 4),
            "execs_per_sec": round(self.execs_per_sec, 1),
            "corpus_size": self.corpus_size,
            "coverage_edges": self.coverage_edges,
            "seed_coverage_edges": self.seed_coverage_edges,
            "rejected": self.rejected,
            "accepted": self.accepted,
            "crashes": {
                bug_id: {
                    "input_hex": crash.data.hex(),
                    "exec_found": crash.exec_found,
                    "detail": crash.detail,
                }
                for bug_id, crash in sorted(self.crashes.items())
            },
            "history": [list(h) for h in self.history],
        }


def run_one(target: str, data: bytes) -> Tuple[str, FrozenSet[str], Optional[str]]:
    """Run one input. Returns (outcome, edges, bug_id).

    outcome is "ok", "rejected" (graceful ParseError) or "crash".
    """
    fn = TARGETS[target]
    with collect() as cov:
        try:
            fn(data)
        except CrashError as exc:
            return "crash", cov.edges, exc.bug_id
        except ParseError:
            return "rejected", cov.edges, None
        except Exception as exc:  # unexpected: treat as a crash, keyed by type
            return "crash", cov.edges, f"UNEXPECTED-{type(exc).__name__}"
    return "ok", cov.edges, None


class Fuzzer:
    """One coverage-guided campaign against one target."""

    def __init__(
        self,
        target: str,
        seed: int = 0,
        seeds: Optional[Sequence[bytes]] = None,
        dictionary: Optional[Sequence[bytes]] = None,
    ) -> None:
        if target not in TARGETS:
            raise ValueError(
                f"unknown target {target!r}; known: {sorted(TARGETS)}"
            )
        self.target = target
        self.rng = random.Random(seed)
        self.seed = seed
        self.initial_seeds = list(seeds) if seeds is not None else list(SEEDS[target])
        self.dictionary = (
            list(dictionary) if dictionary is not None else list(DICTIONARIES[target])
        )
        self.corpus: List[CorpusEntry] = []
        self.global_coverage = Coverage()
        self.stats = CampaignStats(target=target, seed=seed)

    # -- power schedule ------------------------------------------------------
    def _weight(self, entry: CorpusEntry) -> float:
        """Energy: more edges and shorter inputs get mutated more often."""
        return (1.0 + len(entry.edges)) / (1.0 + len(entry.data) / 16.0)

    def _pick_parent(self) -> CorpusEntry:
        weights = [self._weight(e) for e in self.corpus]
        return self.rng.choices(self.corpus, weights=weights, k=1)[0]

    # -- main loop -----------------------------------------------------------
    def run(
        self,
        max_execs: int = 5000,
        time_budget_sec: Optional[float] = None,
    ) -> CampaignStats:
        start = time.monotonic()
        stats = self.stats

        # Seed phase: run every seed once; all seeds enter the corpus if
        # they add coverage (a crashing seed is recorded, not kept).
        for seed_data in self.initial_seeds:
            outcome, edges, bug_id = run_one(self.target, seed_data)
            stats.execs += 1
            self._record(outcome, edges, bug_id, seed_data, keep_seed=True)
        stats.seed_coverage_edges = len(self.global_coverage)
        self._sample()

        while stats.execs < max_execs:
            if time_budget_sec is not None and (
                time.monotonic() - start >= time_budget_sec
            ):
                break
            if not self.corpus:  # degenerate: reseed from scratch
                parent_data = self.rng.choice(self.initial_seeds or [b""])
            else:
                parent_data = self._pick_parent().data
            partner = b""
            if len(self.corpus) > 1 and self.rng.random() < 0.25:
                partner = self._pick_parent().data
            candidate = mutate(
                parent_data, self.rng, self.dictionary, other=partner
            )
            outcome, edges, bug_id = run_one(self.target, candidate)
            stats.execs += 1
            self._record(outcome, edges, bug_id, candidate)
            if stats.execs % 100 == 0:
                self._sample()

        stats.elapsed_sec = time.monotonic() - start
        stats.corpus_size = len(self.corpus)
        stats.coverage_edges = len(self.global_coverage)
        self._sample()
        return stats

    def _record(
        self,
        outcome: str,
        edges: FrozenSet[str],
        bug_id: Optional[str],
        data: bytes,
        keep_seed: bool = False,
    ) -> None:
        stats = self.stats
        if outcome == "ok":
            stats.accepted += 1
        elif outcome == "rejected":
            stats.rejected += 1
        elif outcome == "crash" and bug_id is not None:
            # Dedup: keep only the first input per bug id.
            if bug_id not in stats.crashes:
                stats.crashes[bug_id] = Crash(
                    bug_id=bug_id, data=data, exec_found=stats.execs
                )
            # A crashing input still contributes its coverage below, but is
            # not added to the mutation corpus (AFL keeps crashes aside).

        new_edges = set(edges) - set(self.global_coverage.edges)
        for edge in edges:
            self.global_coverage.hit(edge)
        if new_edges and outcome != "crash":
            self.corpus.append(
                CorpusEntry(data=data, edges=edges, exec_found=stats.execs)
            )
        elif keep_seed and outcome != "crash" and not self.corpus:
            self.corpus.append(
                CorpusEntry(data=data, edges=edges, exec_found=stats.execs)
            )

    def _sample(self) -> None:
        point = (
            self.stats.execs,
            len(self.global_coverage),
            len(self.stats.crashes),
        )
        if not self.stats.history or self.stats.history[-1] != point:
            self.stats.history.append(point)
