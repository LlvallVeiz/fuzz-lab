# fuzz-lab

A **coverage-guided fuzzing lab built from scratch** in pure Python
(stdlib + matplotlib for plotting). It re-implements, in miniature, the
core loop of AFL / libFuzzer:

> mutate a corpus input → run the target under coverage instrumentation →
> keep the input only if it reached new code → record crashes, deduped by
> bug id.

The targets are two synthetic parsers written for this lab, with
**intentionally planted bugs** so the fuzzer has something real to find.

## Safety note

This is a defensive/testing tool. The only targets are the parsers in
`fuzz_lab/targets.py` — in-memory byte-string parsers with no file,
network, or subprocess access; a "crash" is just a Python exception.
**Only ever fuzz software you own or have explicit permission to test.**
The techniques here (coverage guidance, dictionary mutation, corpus and
crash minimisation) are the standard ones used to harden parsers before
release.

## Quick start

No dependencies beyond Python 3.10+ and matplotlib (plot command only).

```bash
cd fuzz-lab

# What targets exist, and what bugs are planted in them?
python3 -m fuzz_lab list-targets

# Run a campaign: 5000 executions against the TLV parser, seed 42.
python3 -m fuzz_lab campaign --target tlv --seed 42 --execs 5000 --out /tmp/run1

# Reproduce a crash (exit code 1 = crashed, 0 = clean/rejected):
python3 -m fuzz_lab repro --target tlv --hex ff0442554721

# Shrink a crashing input to its minimal trigger:
python3 -m fuzz_lab minimise --target tlv --hex 01026869ff0442554721

# Plot coverage + crashes over the campaign:
python3 -m fuzz_lab plot --stats /tmp/run1/stats.json --out /tmp/coverage.png
```

A campaign writes to `--out`:

```
run1/
  stats.json        execs, execs/sec, coverage, crashes (hex), history
  corpus/id_0000…   every coverage-increasing input kept
  crashes/BUG-TLV-1.bin   first input found per bug id (deduped)
```

Campaigns are **fully reproducible**: all randomness flows through one
`random.Random(seed)`, so the same `--seed` replays the exact same
campaign, crash inputs, and exec numbers.

## Targets and planted bugs

### `tlv` — type-length-value record parser

Wire format: repeated records of `type (1B) · length (1B) · value`.
Known types: `0x01` UTF-8 text, `0x02` big-endian unsigned int,
`0x03` nested TLV, `0x7F`/`0xFF` vendor extensions. Malformed input
(truncated header/value, unknown type, bad UTF-8, empty int) is rejected
gracefully with `ParseError`.

Planted bugs:

| Bug id | Trigger |
|---|---|
| `BUG-TLV-1` | record type `0xFF`, length ≥ 4, value starts with magic `BUG!` |
| `BUG-TLV-2` | record type `0x7F`, length exactly `0x10`, value framed `0xAA … 0xBB` |

Seeds include near-misses (`\xff\x04BUG?`, a `0x7F` record ending in
`0xBC` instead of `0xBB`) — coverage guidance keeps the inputs that get
*close*, and dictionary mutation supplies the magic bytes to finish.

### `expr` — arithmetic expression parser

Recursive-descent parser for `+ - * / % ^`, parentheses, unary minus
(`^` is right-associative). Division/modulo by zero, trailing garbage,
non-ASCII, and oversized exponents are graceful rejections.

Planted bugs:

| Bug id | Trigger |
|---|---|
| `BUG-EXPR-1` | literal `1337` as the base of `^`, e.g. `1337^2` |
| `BUG-EXPR-2` | a division inside 6+ nested parentheses, e.g. `((((((1/2))))))` |

Seeds again include near-misses (`1336^2`, five-deep division).

## How it works

```
fuzz_lab/
  coverage.py   edge-hit tracking: hit("tlv:type_ff") at branch points,
                AFL-style saturating bitmap counters (cap 255)
  targets.py    the two instrumented parsers + seeds + dictionaries
  mutators.py   bit/byte flip, byte set, arithmetic ±1..35, dictionary
                insert/overwrite, truncate, extend, splice (crossover);
                stacked 1–4 at a time ("havoc"), all seeded & bounds-safe
  engine.py     campaign loop: power schedule, corpus management,
                crash classification + dedup, stats/history
  minimise.py   greedy set-cover corpus minimisation; delta-debugging
                crash minimiser (chunk removal + byte simplification)
  cli.py        campaign / repro / minimise / plot / list-targets
```

Key design points, mirroring real fuzzers:

- **Coverage feedback.** Each parser calls `hit(edge_id)` at branch
  points. An input joins the corpus only if it hit an edge no previous
  input hit — this is what lets the fuzzer "climb" toward the planted
  bugs instead of guessing blindly.
- **Power schedule.** Corpus entries are picked with probability
  proportional to `(1 + edges covered) / (1 + length/16)`: inputs that
  reach more code and are shorter get mutated more often.
- **Dictionary mutation.** Magic values (`BUG!`, `1337`, …) are supplied
  as dictionary tokens and inserted/overwritten into inputs — the
  standard way past magic-byte comparisons. Dictionary mutators are
  weighted higher because both targets gate bugs behind magic values.
- **Crash classification & dedup.** `CrashError` (planted bug) vs
  `ParseError` (graceful rejection) vs unexpected exception types.
  Only the first input per bug id is kept.
- **Budgets.** `--execs` and/or `--time-budget` (seconds) bound a
  campaign. Stats record execs, execs/sec, seed vs final coverage,
  corpus size, accepted/rejected counts, and a
  `(execs, coverage, crashes)` history for plotting.
- **Minimisation.** `minimise_corpus` is greedy set cover (fewest corpus
  entries preserving total coverage, like `afl-cmin`); `minimise_crash`
  is delta debugging (like `afl-tmin`): delete chunks coarse-to-fine,
  keeping a deletion only if the same bug id still triggers, then try
  zeroing bytes. E.g. `01026869ff0442554721` shrinks to the minimal
  6-byte trigger `ff0442554721`.

## Typical results

With the default seeds, a 3 000-exec campaign reliably finds at least
one planted bug per target (usually both), growing coverage from
11–12 seed edges to ~19–22 edges. Exact numbers depend on `--seed`; try a
few and compare `stats.json`, then plot one.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The suite covers: coverage counting/saturation/merge, both parsers
(valid input, planted bugs, graceful rejections, seeds don't crash),
mutator determinism and bounds-safety (empty/tiny/no-dictionary inputs,
length cap), campaigns with fixed seeds finding planted bugs and growing
coverage, campaign reproducibility, crash dedup, time budget, corpus
minimisation preserving coverage, crash minimisation shrinking while
preserving the bug id, and CLI smoke tests (campaign + repro + minimise
+ plot, verifying the PNG header).

## License

MIT — see `LICENSE`.
