"""Module execution entrypoint for `python -m memgate`."""

from __future__ import annotations

from memgate.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
