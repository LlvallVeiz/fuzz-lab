"""Command-line interface: campaign / repro / minimise / plot / list-targets.

Examples::

    python3 -m fuzz_lab list-targets
    python3 -m fuzz_lab campaign --target tlv --seed 42 --execs 5000 --out /tmp/run1
    python3 -m fuzz_lab repro --target tlv --hex ff0442554721
    python3 -m fuzz_lab minimise --target tlv --hex 01026869ff0442554721
    python3 -m fuzz_lab plot --stats /tmp/run1/stats.json --out /tmp/cov.png
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from .engine import Fuzzer, run_one
from .minimise import minimise_corpus, minimise_crash
from .targets import PLANTED_BUGS, SEEDS, TARGETS


def _read_input(args: argparse.Namespace) -> bytes:
    if getattr(args, "hex", None):
        return bytes.fromhex(args.hex)
    if getattr(args, "file", None):
        with open(args.file, "rb") as fh:
            return fh.read()
    raise SystemExit("provide --hex HEX or --file PATH")


def cmd_list_targets(_args: argparse.Namespace) -> int:
    for name in sorted(TARGETS):
        print(f"{name}: {len(SEEDS[name])} seeds")
        for bug in PLANTED_BUGS[name]:
            print(f"  planted {bug}")
    return 0


def cmd_campaign(args: argparse.Namespace) -> int:
    fuzzer = Fuzzer(args.target, seed=args.seed)
    stats = fuzzer.run(max_execs=args.execs, time_budget_sec=args.time_budget)

    os.makedirs(args.out, exist_ok=True)
    corpus_dir = os.path.join(args.out, "corpus")
    crash_dir = os.path.join(args.out, "crashes")
    os.makedirs(corpus_dir, exist_ok=True)
    os.makedirs(crash_dir, exist_ok=True)
    for i, entry in enumerate(fuzzer.corpus):
        with open(os.path.join(corpus_dir, f"id_{i:04d}"), "wb") as fh:
            fh.write(entry.data)
    minimised = minimise_corpus(fuzzer.corpus)
    for bug_id, crash in sorted(stats.crashes.items()):
        path = os.path.join(crash_dir, f"{bug_id}.bin")
        with open(path, "wb") as fh:
            fh.write(crash.data)
    payload = stats.to_dict()
    payload["minimised_corpus_size"] = len(minimised)
    with open(os.path.join(args.out, "stats.json"), "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)

    print(f"target={stats.target} seed={stats.seed} execs={stats.execs} "
          f"({stats.execs_per_sec:.0f} execs/sec)")
    print(f"coverage: {stats.seed_coverage_edges} seed edges -> "
          f"{stats.coverage_edges} edges")
    print(f"corpus: {stats.corpus_size} entries "
          f"(minimised: {len(minimised)}), "
          f"accepted={stats.accepted} rejected={stats.rejected}")
    if stats.crashes:
        for bug_id, crash in sorted(stats.crashes.items()):
            print(f"CRASH {bug_id} at exec {crash.exec_found}: "
                  f"{crash.data.hex()}")
    else:
        print("no crashes found")
    print(f"output written to {args.out}")
    return 0


def cmd_repro(args: argparse.Namespace) -> int:
    data = _read_input(args)
    outcome, edges, bug_id = run_one(args.target, data)
    print(f"input: {data.hex()} ({len(data)} bytes)")
    print(f"outcome: {outcome}")
    print(f"edges hit: {len(edges)} {sorted(edges)}")
    if bug_id:
        print(f"bug: {bug_id}")
    return 0 if outcome != "crash" else 1


def cmd_minimise(args: argparse.Namespace) -> int:
    data = _read_input(args)
    try:
        minimised, bug_id = minimise_crash(args.target, data)
    except ValueError as exc:
        print(f"cannot minimise: {exc}", file=sys.stderr)
        return 2
    print(f"bug: {bug_id}")
    print(f"original:  {len(data)} bytes  {data.hex()}")
    print(f"minimised: {len(minimised)} bytes  {minimised.hex()}")
    if args.out:
        with open(args.out, "wb") as fh:
            fh.write(minimised)
        print(f"written to {args.out}")
    return 0


def cmd_plot(args: argparse.Namespace) -> int:
    with open(args.stats, encoding="utf-8") as fh:
        payload = json.load(fh)
    history = payload.get("history") or []
    if not history:
        print("stats file has no history to plot", file=sys.stderr)
        return 2
    import matplotlib

    matplotlib.use("Agg")  # headless: write a PNG, never open a window
    import matplotlib.pyplot as plt

    execs = [h[0] for h in history]
    coverage = [h[1] for h in history]
    crashes = [h[2] for h in history]
    fig, ax1 = plt.subplots(figsize=(8, 4.5))
    ax1.plot(execs, coverage, color="#2563eb", linewidth=2,
             label="coverage edges")
    ax1.set_xlabel("executions")
    ax1.set_ylabel("coverage edges", color="#2563eb")
    ax1.tick_params(axis="y", labelcolor="#2563eb")
    ax1.grid(True, alpha=0.3)
    ax2 = ax1.twinx()
    ax2.step(execs, crashes, color="#dc2626", linewidth=2, where="post",
             label="unique crashes")
    ax2.set_ylabel("unique crashes", color="#dc2626")
    ax2.tick_params(axis="y", labelcolor="#dc2626")
    ax1.set_title(
        f"fuzz-lab campaign: {payload.get('target')} "
        f"(seed {payload.get('seed')})"
    )
    fig.tight_layout()
    fig.savefig(args.out, dpi=120)
    plt.close(fig)
    print(f"plot written to {args.out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fuzz_lab",
        description="Coverage-guided fuzzing lab (own synthetic parsers only).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("list-targets", help="list targets and planted bugs")
    p.set_defaults(func=cmd_list_targets)

    p = sub.add_parser("campaign", help="run a fuzzing campaign")
    p.add_argument("--target", choices=sorted(TARGETS), default="tlv")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--execs", type=int, default=5000)
    p.add_argument("--time-budget", type=float, default=None,
                   help="wall-clock budget in seconds")
    p.add_argument("--out", default="fuzz-out", help="output directory")
    p.set_defaults(func=cmd_campaign)

    for name, func, helptext in [
        ("repro", cmd_repro, "reproduce one input"),
        ("minimise", cmd_minimise, "minimise a crashing input"),
    ]:
        p = sub.add_parser(name, help=helptext)
        p.add_argument("--target", choices=sorted(TARGETS), default="tlv")
        p.add_argument("--hex", default=None, help="input as hex string")
        p.add_argument("--file", default=None, help="input file path")
        if name == "minimise":
            p.add_argument("--out", default=None,
                           help="write minimised input here")
        p.set_defaults(func=func)

    p = sub.add_parser("plot", help="plot coverage over time from stats.json")
    p.add_argument("--stats", required=True)
    p.add_argument("--out", default="coverage.png")
    p.set_defaults(func=cmd_plot)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
