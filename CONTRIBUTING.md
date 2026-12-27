# Contributing to memgate

Thank you for helping secure AI coding agent persistent memory stores (`MEMORY.md`, `.claude/memory/`, `.claude/projects/*/memory/`, `.serena/memories/`, `.cursor/notepads/`, `.agent/memory/`, and `claude-mem` / `deja-vu` exports) against sleeper prompt poisoning, Trojan Unicode smuggling, secret/PII leakage, stale path drift, instruction contradictions, Git exposure, and context bloat.

## Ground Rules

1. **Zero third-party runtime dependencies**: keep `src/memgate/` and `examples/run_demo.py` strictly on the Python 3.11+ standard library (`dependencies = []` in `pyproject.toml`).
2. **100% offline & strictly read-only scanning**: `scan` must never invoke LLMs, execute shell commands, make network calls, or mutate scanned memory stores or repositories. `scrub` must strictly write to a brand-new `--out <new-file>` without touching the source file.
3. **Fail-closed safety guards**: enforce `--max-files` and `--max-file-bytes`, reject `..` path traversal, POSIX symlinks, Windows reparse points/junctions, and corrupt JSON/JSONL memory exports (`exit 2`), and keep `--out` strictly create-only (`E_OUTPUT_EXISTS`).
4. **Mandatory redaction & synthetic fixtures**: never commit real host paths, live credentials, private IPs, or private repositories in `examples/` or `tests/`. Keep fixtures minimal, synthetic (`.invalid` domains), and reproducible.

## Running Verification Locally

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```
