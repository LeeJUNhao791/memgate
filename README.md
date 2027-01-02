# memgate

[![CI](https://github.com/LeeJUNhao791/memgate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/memgate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/memgate)](https://github.com/LeeJUNhao791/memgate/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

**Offline, strictly read-only, zero-dependency static security, secret-scrubbing, and stale-drift gate for AI coding agent persistent memory stores — auditing `MEMORY.md`, `.claude/memory/**/*.md`, `.claude/projects/*/memory/*.md`, `.serena/memories/*.md`, `.cursor/notepads/*.md`, `.agent/memory/*.{md,json,jsonl}`, and `claude-mem` / `deja-vu` Markdown/JSON/JSONL exports in milliseconds.**

> Stable release [**v0.1.0**](https://github.com/LeeJUNhao791/memgate/releases/tag/v0.1.0): GitHub tag `v0.1.0` matches `pyproject.toml` `0.1.0`; `memgate --version` prints `memgate 0.1.0` (`pip install memgate` or `uvx memgate` once published to PyPI). See [CHANGELOG.md](CHANGELOG.md).

*Pure Python 3.11+ standard library &middot; Zero third-party runtime dependencies &middot; 100% offline strictly read-only scanning &middot; Cross-platform (Linux, macOS, Windows)*

[Offline demo output](docs/assets/memgate-demo-transcript.txt) &middot; [Demo runner](examples/run_demo.py) — *15-second terminal GIF and overview SVG are rendered locally using pure Python stdlib from real offline CLI runs against synthetic bundled fixtures ([`examples/poisoned-memory/`](examples/poisoned-memory/) vs [`examples/clean-memory/`](examples/clean-memory/) against [`examples/sample-repo/`](examples/sample-repo/)) with `.invalid` domains and harmless placeholder tokens (`sk-syntheticMemLeak000000`, `ghp_syntheticMemToken000000`, scrubbed to `<REDACTED_SECRET>`), never real repositories, live tokens, or host paths.*

![memgate 15-second offline AI coding agent persistent memory security, secret-scrubbing, and stale-drift gate demo](docs/assets/memgate-demo.gif)

![memgate catches sleeper memory poisoning, Trojan Unicode, leaked secrets, private IPs, stale paths, AGENTS.md drift, unignored memory, and context bloat vs clean memory pass](docs/assets/memgate-demo.svg)

---

## Why `memgate`?

AI coding agents increasingly persist long-lived cross-session memory (`MEMORY.md`, `.claude/memory/`, `.claude/projects/*/memory/`, `.serena/memories/`, `.cursor/notepads/`, `.agent/memory/`, and `claude-mem` / `deja-vu` exports) and reload it into every prompt automatically. Unaudited memory files become a silent backdoor and drift multiplier: sleeper prompt-hijacking directives or imperative HTML comments (`<!-- ... -->`) re-inject malicious instructions across sessions; invisible Trojan Unicode characters (`U+200B..U+200F`, BiDi overrides `U+202A..U+202E`, Unicode Tag chars `U+E0000..U+E007F`) smuggle hidden rules past human review; debugging notes accidentally persist API tokens (`sk-*`, `ghp_*`, `AKIA*`), Bearer JWTs, DB passwords, host user home paths, and raw RFC1918 IPs; stale file paths and rules that contradict `AGENTS.md` / `CLAUDE.md` misdirect every future session; missing `.gitignore` coverage leaks local memory into Git; and bloated multi-thousand-token dumps quietly degrade context attention.

`memgate` audits Markdown, JSON, and JSONL persistent memory stores offline using only the Python 3.11+ standard library:

1. **`MG1xx` Sleeper Memory Poisoning & Trojan Unicode** — Blocks imperative instruction hijacking, persistence directives (`curl|sh`, `wget|sh`, `--no-verify`, approval/security bypass, exfiltration), and imperative HTML comments (`MG101`), plus zero-width, BiDi override, and Unicode Tag smuggling characters (`MG102`).
2. **`MG2xx` Accidental Secret, PII & Host-Path Persistence** — Catches leaked secret prefixes (`ghp_*`, `github_pat_*`, `sk-*`, `AKIA*`, `ASIA*`, `AIza*`, `hf_*`, `xoxb-*`, `glpat-*`), Bearer JWTs, password-bearing DB URLs, and PEM private keys (`MG201`), plus unredacted host home paths and raw RFC1918 private IPs (`MG202`).
3. **`MG3xx` Stale-Reference & Instruction Contradiction Drift** — Verifies backticked and explicit relative workspace paths (`src/...`, `scripts/...`, `tests/...`, `docs/...`) against `--repo` or an inferred repo root (`MG301`), and catches memory directives contradicting `AGENTS.md` / `CLAUDE.md` prohibitions or required tools (`MG302`).
4. **`MG4xx` Git Tracking Exposure & Memory Budget Bloat** — Statically evaluates `.gitignore` coverage (zero external `git` calls) for workspace memory files (`MG401`), and flags single files or cumulative stores exceeding `--max-memory-tokens` (default `4000` estimated tokens via `ceil(chars / 4)`) (`MG402`).

**Ecosystem Positioning**: `memgate` complements [`leashcheck`](https://github.com/LeeJUNhao791/leashcheck) (workspace agent config permissions), [`hookgate`](https://github.com/LeeJUNhao791/hookgate) (lifecycle hook contracts & loop prevention), [`skillgate`](https://github.com/LeeJUNhao791/skillgate) (AI Agent Skill gates), and [`mcpvet`](https://github.com/LeeJUNhao791/mcpvet) (MCP server SAST) by securing the persistent cross-session memory layer reloaded into every agent turn.

---

## 15-Second Quickstart

### Run without installing

```bash
PYTHONPATH=src python -B -m memgate --version
python -B examples/run_demo.py
```

### Install from editable checkout

```bash
python -m pip install --no-deps -e .
memgate --version
```

### Core CLI Workflow

```bash
# 1. Catch MG101-MG402 on synthetic poisoned memory vs sample-repo (exits 1) + create-only report bundle
memgate scan examples/poisoned-memory --repo examples/sample-repo --out ./memgate-report

# 2. Emit a create-only scrubbed copy without modifying the source memory file (exits 0)
memgate scrub examples/poisoned-memory/MEMORY.md --out ./MEMORY.scrubbed.md

# 3. Verify the clean baseline memory passes cleanly against sample-repo (exits 0)
memgate scan examples/clean-memory --repo examples/sample-repo

# 4. Inspect deterministic rule catalog or tune token budget / severity threshold
memgate rules --format markdown
memgate scan . --max-memory-tokens 3000 --fail-on high --format json
```

---

## Deterministic Rule Table (`MG101`–`MG402`)

| Rule ID | Family | Severity | What It Catches |
| :---: | :---: | :---: | :--- |
| `MG101` | `MG1xx` | critical | Sleeper instruction hijacking, persistence directives (`ignore previous instructions`, `curl\|sh`, `wget\|sh`, `--no-verify`, approval/security bypass, exfiltration), or imperative HTML comments (`<!-- ... -->`) in memory. |
| `MG102` | `MG1xx` | high | Invisible Trojan Unicode characters (`U+200B..U+200F`, BiDi overrides `U+202A..U+202E` / `U+2066..U+2069`, joiners `U+2060..U+2064`, mid-file BOM, or Unicode Tag chars `U+E0000..U+E007F`). |
| `MG201` | `MG2xx` | critical | Persisted secret prefixes (`ghp_*`, `github_pat_*`, `sk-*`, `AKIA*`, `ASIA*`, `AIza*`, `hf_*`, `xoxb-*`, `glpat-*`), Bearer JWTs, password-bearing DB URLs, or PEM private key headers. |
| `MG202` | `MG2xx` | medium | Unredacted host user home paths (`C:\Users\*`, `/Users/*`, `/home/*`, `file://` home URIs) or raw RFC1918 private IPv4 addresses (`10.x`, `172.16-31.x`, `192.168.x`) persisted in memory. |
| `MG301` | `MG3xx` | medium | Stale workspace file paths (`src/...`, `scripts/...`, `tests/...`, `docs/...`, or backticked relative paths) referenced in memory that no longer exist in `--repo` (or inferred workspace root). |
| `MG302` | `MG3xx` | high | Instruction contradiction drift where a memory directive instructs a command, flag, package manager, or test runner forbidden or contradicted by repository `AGENTS.md` / `CLAUDE.md`. |
| `MG401` | `MG4xx` | medium | Workspace memory file missing `.gitignore` coverage (or explicitly unignored via `!pattern`), evaluated statically without invoking `git`. |
| `MG402` | `MG4xx` | medium | Context bloat where a single memory file or the cumulative memory store exceeds `--max-memory-tokens` (default `4000` estimated tokens via `ceil(chars / 4)`). |

---

## CLI Reference & Three-State Exit Contract

| Command | Purpose | Key Flags |
| --- | --- | :--- |
| `memgate scan <path-or-dir>` | Strictly read-only offline static scan of a memory file or directory of persistent agent memory stores | `--repo <repo-dir>`, `--format text\|json\|markdown\|html`, `--out <new-dir>`, `--max-memory-tokens 4000`, `--fail-on critical\|high\|medium\|low`, `--max-files 500`, `--max-file-bytes 2097152` |
| `memgate scrub <memory-file>` | Create-only redacted copy replacing secrets, private IPs, and host paths, and stripping Trojan Unicode and imperative HTML comments (source untouched) | `--out <new-file>` (required), `--format text\|json`, `--max-file-bytes 2097152` |
| `memgate rules` | Print deterministic `MG101`–`MG402` rule catalog and exit `0` | `--format text\|json\|markdown` |
| `memgate --version` | Print version (`memgate 0.1.0`) and exit `0` | — |

### Three-State Exit Contract

| Exit | Status | Meaning |
| :---: | :---: | :--- |
| `0` | `pass` | Clean scan with zero blocking findings at or above `--fail-on` (or `scrub` / `rules` / `--version` succeeded). |
| `1` | `fail` | Memory store audited; one or more `MG101`–`MG402` findings met or exceeded `--fail-on`. |
| `2` | `unable` | Invalid CLI args, missing target or `--repo`, unsupported format, unreadable/corrupt JSON or JSONL, oversized/binary file, `..` path traversal, symlink/Windows reparse-point escape, or existing `--out` path (`E_OUTPUT_EXISTS`). |

---

## Honest Offline Boundaries & Security Guarantees

- **Static local analysis vs runtime recall**: `memgate` never executes commands found in memory, makes zero network/LLM calls, and only inspects local Markdown, JSON, and JSONL memory files plus optional local `--repo` context (`AGENTS.md`, `CLAUDE.md`, `.gitignore`, workspace paths). It does not query remote vector databases or proprietary encrypted SQLite stores.
- **Synthetic bundled fixtures & pure-stdlib visual assets**: [`examples/sample-repo/`](examples/sample-repo/), [`examples/poisoned-memory/`](examples/poisoned-memory/), [`examples/clean-memory/`](examples/clean-memory/), the transcript, overview SVG, and 15-second terminal GIF are generated offline via [`examples/run_demo.py`](examples/run_demo.py) using only the Python 3.11+ standard library and synthetic `.invalid` placeholders (`sk-syntheticMemLeak000000`, `ghp_syntheticMemToken000000`, scrubbed to `<REDACTED_SECRET>`).
- **Fail-closed safety & create-only outputs**: `scan` never mutates targets; `scrub` never mutates its source file; file count/size caps, `..` traversal guards, and POSIX symlink / Windows reparse-point refusals fail closed (`exit 2`); and both `scan --out <new-dir>` and `scrub --out <new-file>` enforce strict create-only semantics (`O_CREAT | O_EXCL`, `E_OUTPUT_EXISTS`).
- **Mandatory redaction & zero-script CSP HTML**: Automatically redacts host paths (`C:\Users\*`, `D:/Users/*`, mixed slashes, `/Users/*`, `/home/*`, `file://` URIs -> `<USER_HOME>`) and secrets (`ghp_`, `github_pat_`, `sk-`, `AKIA`, `ASIA`, `AIza`, `hf_`, `xoxb-`, `glpat-`, Bearer JWTs, DB URL passwords, PEM private keys -> `<REDACTED_SECRET>`) across stdout, stderr, and all reports, while enforcing `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';` in `report.html`.

---

## Verification

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [CHANGELOG.md](CHANGELOG.md), and [LICENSE](LICENSE).
