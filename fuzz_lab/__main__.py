"""Entry point for ``python3 -m fuzz_lab``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
