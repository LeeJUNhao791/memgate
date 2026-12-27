# Security Policy

## Scope

`memgate` is an offline, strictly read-only, zero-dependency static security, secret-scrubbing, and stale-drift gate for AI coding agent persistent memory stores (`MEMORY.md`, `.claude/memory/**/*.md`, `.claude/projects/*/memory/*.md`, `.serena/memories/*.md`, `.cursor/notepads/*.md`, `.agent/memory/*.{md,json,jsonl}`, and `claude-mem` / `deja-vu` Markdown/JSON/JSONL exports). It uses only the Python 3.11+ standard library, makes zero network or LLM calls, never executes scanned directives or external binaries, and never mutates target files.

### Security Guarantees & Known Boundaries

- **Fail-closed input bounds & format validation**: Scans enforce `--max-files` (default `500`), `--max-file-bytes` (default `2 MiB`), and a `16 MiB` cumulative read cap. Binary/NUL-byte files, invalid UTF-8, and corrupt JSON/JSONL memory exports fail closed with exit code `2`.
- **Path traversal, symlink & create-only guards**: Scan targets, `--repo` roots, discovered memory subtrees, `scrub` inputs, and `--out` destinations reject `..` traversal escapes, POSIX symlinks, and Windows reparse points/junctions (`exit 2`). Both `scan --out <new-dir>` and `scrub --out <new-file>` strictly refuse any existing path (`E_OUTPUT_EXISTS`) using `O_CREAT | O_EXCL`.
- **Mandatory redaction & zero-script CSP HTML**: All outputs (`stdout`, `stderr`, `report.json`, `report.md`, `report.html`) redact OS user home paths (including mixed-slash Windows paths `C:\Users\*`, `D:/Users/*`, `/Users/*`, `/home/*`, and `file://` URIs) to `<USER_HOME>`, scrub secret prefixes (`ghp_`, `github_pat_`, `sk-`, `AKIA`, `ASIA`, `AIza`, `hf_`, `xoxb-`, `glpat-`, Bearer JWTs, password-bearing DB URLs, PEM private keys) to `<REDACTED_SECRET>`, escape invisible Trojan/BiDi Unicode codepoints to `<U+XXXX>` and HTML entities, and enforce `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';` in `report.html`.
- **Static analysis boundary**: `memgate` statically inspects local Markdown, JSON, and JSONL memory stores and optional local repository trees (`AGENTS.md`, `CLAUDE.md`, `.gitignore`, workspace paths). It does not inspect remote vector databases, proprietary encrypted SQLite blobs, or user-global home directories unless explicitly passed as the scan target.

## Reporting a Vulnerability

Please report parser bypasses, false negatives in poisoning/secret/drift rules, symlink/path-traversal escapes, HTML escaping bugs, or redaction leaks via GitHub Security Advisories with a minimal synthetic reproduction containing no real credentials, private repositories, or host user paths.
