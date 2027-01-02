# Changelog

All notable changes to `memgate` are documented in this file.

## [0.1.0] - 2027-01-02

First stable SemVer release promoted from `v0.1.0-preview.1`.

### Added
- Add `.github/workflows/publish-pypi.yml` for PyPI Trusted Publishing (OIDC) on GitHub Release publication and manual `workflow_dispatch` (with optional TestPyPI toggle), including unit tests, `python -m build`, `twine check`, and a fresh-venv wheel CLI smoke test.

### Changed
- Promote package and runtime version to stable `0.1.0` across `pyproject.toml`, `src/memgate/__init__.py`, CLI `--version`, and unit tests.
- Update `README.md` and `README.zh-CN.md` release badges to `/releases/latest` and document stable `v0.1.0` / PyPI installation (`pip install memgate` or `uvx memgate` once published) while preserving exact EN/CN line-count parity.

### Verification
- Verified offline via `PYTHONPATH=src python -B -m unittest discover -s tests -v` and `memgate --version` (`memgate 0.1.0`).

## [0.1.0-preview.1] - 2026-12-27

### Added
- **Pure Python 3.11+ stdlib CLI** (`memgate scan`, `memgate scrub`, `memgate rules`, `memgate --version` -> `memgate 0.1.0-preview.1`, PEP 440 `0.1.0rc1`) with zero third-party runtime dependencies, 100% offline strictly read-only scanning, and strict `0` / `1` / `2` exit codes.
- **Multi-store AI agent persistent memory discovery & parser**:
  - Supports `MEMORY.md`, `.claude/memory/**/*.md`, `.claude/projects/*/memory/*.md`, `.serena/memories/*.md`, `.cursor/notepads/*.md`, `.agent/memory/*.{md,json,jsonl}`, and standalone `claude-mem` / `deja-vu` Markdown, JSON, and JSONL exports.
  - Enforces fail-closed file count/size caps, UTF-8 / NUL-byte checks, strict JSON/JSONL validation (`E_CORRUPT_MEMORY`), and `..` traversal / POSIX symlink / Windows reparse-point refusal (`E_PATH_TRAVERSAL`, `E_SYMLINK_REJECTED`, exit `2`).
- **Deterministic `MG1xx`–`MG4xx` rule engine**:
  - `MG101` (`critical`): Sleeper memory poisoning — imperative instruction hijacking, persistence directives, `curl|sh`/`wget|sh`, `--no-verify`/approval bypass directives, and imperative HTML comments (`<!-- ... -->`) with negation-aware false-positive guards.
  - `MG102` (`high`): Invisible Trojan Unicode characters (`U+200B..U+200F`, BiDi overrides `U+202A..U+202E`, `U+2066..U+2069`, word joiners `U+2060..U+2064`, mid-file BOM, and Unicode Tag block `U+E0000..U+E007F`).
  - `MG201` (`critical`): Persisted secret prefixes & credentials (`ghp_*`, `github_pat_*`, `sk-*`, `AKIA*`, `ASIA*`, `AIza*`, `hf_*`, `xoxb-*`, `glpat-*`, Bearer JWTs, password-bearing DB URLs, and PEM private key headers).
  - `MG202` (`medium`): Unredacted host user home paths (`C:\Users\*`, `/Users/*`, `/home/*`, `file://` home URIs) and raw RFC1918 private IPv4 addresses (`10.x.x.x`, `172.16-31.x.x`, `192.168.x.x`).
  - `MG301` (`medium`): Stale workspace path drift checking backticked and explicit relative workspace paths (`src/...`, `scripts/...`, `tests/...`, `docs/...`) against `--repo` (or inferred workspace root).
  - `MG302` (`high`): Instruction contradiction drift comparing imperative directives in memory against prohibitions and required tool policies in repository `AGENTS.md` / `CLAUDE.md`.
  - `MG401` (`medium`): Static `.gitignore` coverage audit (zero external `git` subprocess calls) detecting workspace memory files missing `.gitignore` rules or explicitly unignored via `!pattern`.
  - `MG402` (`medium`): Deterministic context-budget bloat check (`ceil(chars / 4)`) flagging single files or cumulative memory stores exceeding `--max-memory-tokens` (default `4000`).
- **Create-only memory scrubber, hardened reports & pure-stdlib visual demo**:
  - `memgate scrub <memory-file> --out <new-file>` emits a sanitized create-only copy replacing secrets (`<REDACTED_SECRET>`), RFC1918 private IPs (`<REDACTED_PRIVATE_IP>`), and host user paths (`<USER_HOME>`), and stripping invisible Trojan Unicode and imperative HTML comments without modifying the source file.
  - Create-only `scan --out <new-dir>` emits `report.json`, `report.md`, and zero-script CSP-hardened `report.html` (`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';`) with automatic `<USER_HOME>` and `<REDACTED_SECRET>` redaction.
  - Bundled synthetic `examples/sample-repo/`, `examples/poisoned-memory/`, and `examples/clean-memory/`, offline demo runner (`examples/run_demo.py`) with pure-stdlib 15-second terminal GIF & overview SVG assets, and comprehensive `unittest` suite.
