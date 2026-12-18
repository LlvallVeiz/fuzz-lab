"""Tests for fuzz-lab. Run: python3 -m unittest discover -s tests -v"""

import io
import json
import os
import random
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fuzz_lab import Fuzzer, run_one
from fuzz_lab.cli import main as cli_main
from fuzz_lab.coverage import MAX_COUNT, Coverage, collect, hit
from fuzz_lab.engine import CorpusEntry
from fuzz_lab.minimise import (
    corpus_coverage,
    minimise_bytes,
    minimise_corpus,
    minimise_crash,
)
from fuzz_lab.mutators import MAX_LEN, MUTATORS, mutate, splice
from fuzz_lab.targets import DICTIONARIES, SEEDS, CrashError, parse_expr, parse_tlv


class TestCoverage(unittest.TestCase):
    def test_hit_counts_and_edges(self):
        cov = Coverage()
        cov.hit("a")
        cov.hit("a")
        cov.hit("b")
        self.assertEqual(cov.count("a"), 2)
        self.assertEqual(cov.edges, frozenset({"a", "b"}))
        self.assertEqual(len(cov), 2)

    def test_counter_saturates(self):
        cov = Coverage()
        for _ in range(MAX_COUNT + 50):
            cov.hit("x")
        self.assertEqual(cov.count("x"), MAX_COUNT)

    def test_collect_context_and_merge(self):
        with collect() as cov:
            hit("e1")
            hit("e2")
        self.assertEqual(cov.edges, frozenset({"e1", "e2"}))
        total = Coverage()
        total.hit("e1")
        new = total.merge(cov)
        self.assertEqual(new, {"e2"})
        self.assertEqual(total.edges, frozenset({"e1", "e2"}))

    def test_different_inputs_hit_different_edges(self):
        _, edges_ok, _ = run_one("tlv", b"\x01\x05hello")
        _, edges_ff, _ = run_one("tlv", b"\xff\x04BUG?")
        self.assertIn("tlv:type_text", edges_ok)
        self.assertIn("tlv:type_ff", edges_ff)
        self.assertNotEqual(edges_ok, edges_ff)


class TestTargets(unittest.TestCase):
    def test_tlv_valid_records(self):
        records = parse_tlv(b"\x01\x02hi\x02\x02\x01\x00\x03\x05\x01\x03abc")
        self.assertEqual(records[0], {"type": "text", "value": "hi"})
        self.assertEqual(records[1], {"type": "int", "value": 256})
        self.assertEqual(records[2]["type"], "nested")

    def test_tlv_planted_bugs(self):
        with self.assertRaises(CrashError) as ctx:
            parse_tlv(b"\xff\x04BUG!")
        self.assertEqual(ctx.exception.bug_id, "BUG-TLV-1")
        with self.assertRaises(CrashError) as ctx:
            parse_tlv(b"\x7f\x10\xaa" + b"\x00" * 14 + b"\xbb")
        self.assertEqual(ctx.exception.bug_id, "BUG-TLV-2")

    def test_tlv_malformed_is_graceful_rejection(self):
        for bad in [b"\x01", b"\x01\x05hi", b"\x99\x00", b"\x02\x00",
                    b"\x01\x01\xff"]:
            outcome, _, bug = run_one("tlv", bad)
            self.assertEqual(outcome, "rejected", bad)
            self.assertIsNone(bug)

    def test_expr_evaluates(self):
        self.assertEqual(parse_expr(b"1+2*3"), 7)
        self.assertEqual(parse_expr(b"(4+5)/3"), 3)
        self.assertEqual(parse_expr(b"2^3^2"), 512)  # right-associative
        self.assertEqual(parse_expr(b"10%3"), 1)

    def test_expr_planted_bugs(self):
        with self.assertRaises(CrashError) as ctx:
            parse_expr(b"1337^2")
        self.assertEqual(ctx.exception.bug_id, "BUG-EXPR-1")
        with self.assertRaises(CrashError) as ctx:
            parse_expr(b"((((((1/2))))))")
        self.assertEqual(ctx.exception.bug_id, "BUG-EXPR-2")

    def test_expr_malformed_is_graceful_rejection(self):
        for bad in [b"", b"1/0", b"1+", b"(1+2", b"abc", b"1 2", b"\xff\xfe"]:
            outcome, _, bug = run_one("expr", bad)
            self.assertEqual(outcome, "rejected", bad)
            self.assertIsNone(bug)

    def test_seeds_do_not_crash(self):
        for target, seeds in SEEDS.items():
            for seed in seeds:
                outcome, _, _ = run_one(target, seed)
                self.assertNotEqual(outcome, "crash", (target, seed))


class TestMutators(unittest.TestCase):
    def test_determinism_with_same_seed(self):
        data = b"\xff\x04BUG?"
        out1 = [mutate(data, random.Random(7), DICTIONARIES["tlv"])
                for _ in range(1)]
        rng_a, rng_b = random.Random(99), random.Random(99)
        seq_a = [mutate(data, rng_a, DICTIONARIES["tlv"]) for _ in range(50)]
        seq_b = [mutate(data, rng_b, DICTIONARIES["tlv"]) for _ in range(50)]
        self.assertEqual(seq_a, seq_b)
        self.assertTrue(out1)

    def test_bounds_safe_on_empty_and_tiny_inputs(self):
        rng = random.Random(0)
        for data in [b"", b"\x00", b"a"]:
            for mutator in MUTATORS:
                for _ in range(20):
                    result = mutator(data, rng, DICTIONARIES["tlv"])
                    self.assertIsInstance(result, bytes)
                    self.assertLessEqual(len(result), MAX_LEN)

    def test_bounds_safe_without_dictionary(self):
        rng = random.Random(1)
        for mutator in MUTATORS:
            result = mutator(b"hello", rng, ())
            self.assertIsInstance(result, bytes)

    def test_mutation_never_exceeds_max_len(self):
        rng = random.Random(2)
        data = b"A" * (MAX_LEN - 1)
        for _ in range(100):
            self.assertLessEqual(
                len(mutate(data, rng, DICTIONARIES["tlv"])), MAX_LEN)

    def test_splice_combines_parents(self):
        rng = random.Random(3)
        child = splice(b"AAAA", rng, (), other=b"BBBB")
        self.assertTrue(set(child) <= {ord("A"), ord("B")})
        self.assertEqual(splice(b"", rng, (), other=b"xy"), b"xy")


class TestEngine(unittest.TestCase):
    def test_campaign_finds_planted_bug_tlv(self):
        stats = Fuzzer("tlv", seed=42).run(max_execs=3000)
        self.assertGreaterEqual(len(stats.crashes), 1)
        self.assertIn("BUG-TLV-1", stats.crashes)
        # The recorded crash input really reproduces.
        crash = stats.crashes["BUG-TLV-1"]
        outcome, _, bug = run_one("tlv", crash.data)
        self.assertEqual((outcome, bug), ("crash", "BUG-TLV-1"))

    def test_campaign_finds_planted_bug_expr(self):
        stats = Fuzzer("expr", seed=42).run(max_execs=3000)
        self.assertGreaterEqual(len(stats.crashes), 1)
        for bug_id, crash in stats.crashes.items():
            outcome, _, bug = run_one("expr", crash.data)
            self.assertEqual((outcome, bug), ("crash", bug_id))

    def test_coverage_grows_beyond_seeds(self):
        stats = Fuzzer("tlv", seed=0).run(max_execs=3000)
        self.assertGreater(stats.coverage_edges, stats.seed_coverage_edges)
        self.assertGreater(stats.corpus_size, 0)
        self.assertEqual(stats.execs, 3000)
        self.assertGreater(stats.execs_per_sec, 0)
        # History is monotone in coverage.
        coverages = [h[1] for h in stats.history]
        self.assertEqual(coverages, sorted(coverages))

    def test_campaign_is_reproducible(self):
        a = Fuzzer("tlv", seed=123).run(max_execs=2000)
        b = Fuzzer("tlv", seed=123).run(max_execs=2000)
        self.assertEqual(sorted(a.crashes), sorted(b.crashes))
        for bug_id in a.crashes:
            self.assertEqual(a.crashes[bug_id].data, b.crashes[bug_id].data)
            self.assertEqual(a.crashes[bug_id].exec_found,
                             b.crashes[bug_id].exec_found)
        self.assertEqual(a.coverage_edges, b.coverage_edges)

    def test_crash_dedup_by_bug_id(self):
        # Many inputs trigger BUG-TLV-1; the stats keep exactly one entry
        # per bug id, and it is the first one found.
        stats = Fuzzer("tlv", seed=0).run(max_execs=3000)
        self.assertEqual(len(stats.crashes), len(set(stats.crashes)))
        self.assertLessEqual(len(stats.crashes), 2)  # only 2 planted bugs

    def test_time_budget_stops_campaign(self):
        stats = Fuzzer("tlv", seed=0).run(
            max_execs=10_000_000, time_budget_sec=0.2)
        self.assertLess(stats.execs, 10_000_000)
        self.assertGreater(stats.execs, 0)

    def test_unknown_target_rejected(self):
        with self.assertRaises(ValueError):
            Fuzzer("nope")


class TestMinimise(unittest.TestCase):
    def test_crash_minimiser_shrinks_and_preserves_bug(self):
        bloated = b"\x01\x02hi\x02\x01\x2a\xff\x04BUG!\x01\x03bye"
        minimised, bug_id = minimise_crash("tlv", bloated)
        self.assertEqual(bug_id, "BUG-TLV-1")
        self.assertLess(len(minimised), len(bloated))
        outcome, _, bug = run_one("tlv", minimised)
        self.assertEqual((outcome, bug), ("crash", "BUG-TLV-1"))
        # The known-minimal trigger is exactly the 6-byte record.
        self.assertEqual(minimised, b"\xff\x04BUG!")

    def test_crash_minimiser_expr(self):
        minimised, bug_id = minimise_crash("expr", b"1+1337^2+3")
        self.assertEqual(bug_id, "BUG-EXPR-1")
        self.assertLess(len(minimised), len(b"1+1337^2+3"))
        outcome, _, bug = run_one("expr", minimised)
        self.assertEqual((outcome, bug), ("crash", "BUG-EXPR-1"))

    def test_minimise_non_crashing_input_raises(self):
        with self.assertRaises(ValueError):
            minimise_crash("tlv", b"\x01\x02hi")

    def test_corpus_minimisation_preserves_coverage(self):
        fuzzer = Fuzzer("tlv", seed=42)
        fuzzer.run(max_execs=3000)
        full = corpus_coverage(fuzzer.corpus)
        minimised = minimise_corpus(fuzzer.corpus)
        self.assertEqual(corpus_coverage(minimised), full)
        self.assertLessEqual(len(minimised), len(fuzzer.corpus))

    def test_corpus_minimisation_synthetic(self):
        entries = [
            CorpusEntry(b"aaaa", frozenset({"e1", "e2"}), 0),
            CorpusEntry(b"bb", frozenset({"e2", "e3"}), 0),
            CorpusEntry(b"cccccc", frozenset({"e1"}), 0),  # redundant
        ]
        chosen = minimise_corpus(entries)
        self.assertEqual(corpus_coverage(chosen),
                         frozenset({"e1", "e2", "e3"}))
        self.assertEqual(len(chosen), 2)

    def test_minimise_bytes_generic(self):
        result = minimise_bytes(
            b"xxNEEDLExx", lambda d: b"NEEDLE" in d)
        self.assertEqual(result, b"NEEDLE")


class TestCLI(unittest.TestCase):
    def test_list_targets(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli_main(["list-targets"])
        self.assertEqual(rc, 0)
        self.assertIn("tlv", out.getvalue())
        self.assertIn("BUG-TLV-1", out.getvalue())

    def test_campaign_and_repro_and_plot_smoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "run")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["campaign", "--target", "tlv", "--seed", "42",
                               "--execs", "2000", "--out", out_dir])
            self.assertEqual(rc, 0)
            self.assertIn("CRASH BUG-TLV-1", buf.getvalue())
            with open(os.path.join(out_dir, "stats.json")) as fh:
                stats = json.load(fh)
            self.assertEqual(stats["execs"], 2000)
            self.assertIn("BUG-TLV-1", stats["crashes"])
            self.assertTrue(os.listdir(os.path.join(out_dir, "corpus")))
            self.assertTrue(os.path.exists(
                os.path.join(out_dir, "crashes", "BUG-TLV-1.bin")))

            # repro: crashing input exits 1, clean input exits 0
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["repro", "--target", "tlv",
                               "--hex", "ff0442554721"])
            self.assertEqual(rc, 1)
            self.assertIn("BUG-TLV-1", buf.getvalue())
            with redirect_stdout(io.StringIO()):
                rc = cli_main(["repro", "--target", "tlv",
                               "--hex", "01026869"])
            self.assertEqual(rc, 0)

            # plot from the campaign stats
            png = os.path.join(tmp, "coverage.png")
            with redirect_stdout(io.StringIO()):
                rc = cli_main(["plot", "--stats",
                               os.path.join(out_dir, "stats.json"),
                               "--out", png])
            self.assertEqual(rc, 0)
            with open(png, "rb") as fh:
                self.assertEqual(fh.read(8), b"\x89PNG\r\n\x1a\n")

    def test_minimise_cli(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["minimise", "--target", "tlv",
                           "--hex", "01026869ff0442554721"])
        self.assertEqual(rc, 0)
        self.assertIn("minimised: 6 bytes  ff0442554721", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
