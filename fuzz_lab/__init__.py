"""fuzz-lab: a coverage-guided fuzzing lab built from scratch.

Defensive/testing tool.  The only targets are the synthetic parsers in
:mod:`fuzz_lab.targets`, written for this lab with intentionally planted
bugs.  Only ever fuzz software you own or have permission to test.
"""

from .engine import CampaignStats, Crash, Fuzzer, run_one
from .targets import DICTIONARIES, PLANTED_BUGS, SEEDS, TARGETS, CrashError, ParseError

__version__ = "0.1.0"
__all__ = [
    "CampaignStats",
    "Crash",
    "CrashError",
    "DICTIONARIES",
    "Fuzzer",
    "PLANTED_BUGS",
    "ParseError",
    "SEEDS",
    "TARGETS",
    "run_one",
    "__version__",
]
