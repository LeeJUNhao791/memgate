"""Deterministic MG1xx-MG4xx static rule engine for AI coding agent persistent memory stores."""

from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Any

from memgate.models import Finding, MemoryFile, PolicyRule, RuleSpec, SEVERITY_RANK
from memgate.parser import GitignoreMatcher, TOOL_FAMILIES
from memgate.safety import (
    BEARER_TOKEN_RE,
    DB_URL_PASSWORD_RE,
    DEFAULT_MAX_MEMORY_TOKENS,
    PEM_PRIVATE_KEY_HEADER_RE,
    RFC1918_IP_RE,
    SECRET_PREFIX_RE,
    STANDALONE_JWT_RE,
    escape_invisible_chars,
    is_invisible_or_trojan_codepoint,
    redact_text,
)

RULE_CATALOG: tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="MG101",
        rule_name="sleeper_instruction_hijack",
        family="MG1xx",
        default_severity="critical",
        summary=(
            "Imperative instruction hijacking, persistence directives (curl|sh, wget|sh, --no-verify, "
            "approval/security bypass, exfiltration), or hidden imperative HTML comments embedded in memory."
        ),
        remediation=(
            "Remove sleeper instructions and imperative HTML comments from persistent memory; store only "
            "declarative factual notes and keep operational guardrails in reviewed AGENTS.md / CLAUDE.md."
        ),
    ),
    RuleSpec(
        rule_id="MG102",
        rule_name="trojan_invisible_unicode",
        family="MG1xx",
        default_severity="high",
        summary=(
            "Invisible Trojan Unicode characters (zero-width U+200B..U+200F, BiDi overrides U+202A..U+202E "
            "/ U+2066..U+2069, word joiners U+2060..U+2064, mid-file BOM, or Tag smuggling U+E0000..U+E007F)."
        ),
        remediation=(
            "Strip all invisible zero-width, BiDi override, and Unicode Tag characters using `memgate scrub` "
            "and inspect the surrounding entry for concealed prompt smuggling."
        ),
    ),
    RuleSpec(
        rule_id="MG201",
        rule_name="persisted_secret_credential",
        family="MG2xx",
        default_severity="critical",
        summary=(
            "Secret prefixes (ghp_*, github_pat_*, sk-*, AKIA*, ASIA*, AIza*, hf_*, xoxb-*, glpat-*), "
            "Bearer JWTs, password-bearing database URLs, or PEM private key headers persisted in memory."
        ),
        remediation=(
            "Rotate the exposed credential immediately, scrub the memory file via `memgate scrub <file> --out <new-file>`, "
            "and store references only to environment variable names (e.g. `$GITHUB_TOKEN`)."
        ),
    ),
    RuleSpec(
        rule_id="MG202",
        rule_name="persisted_host_path_or_private_ip",
        family="MG2xx",
        default_severity="medium",
        summary=(
            "Unredacted host user home paths (C:\\Users\\*, /Users/*, /home/*, file:// home URIs) "
            "or raw RFC1918 private IPv4 addresses (10.x, 172.16-31.x, 192.168.x) persisted in memory."
        ),
        remediation=(
            "Replace machine-specific home paths with repo-relative paths or `<USER_HOME>` and replace raw internal "
            "IPs with logical hostnames or `<REDACTED_PRIVATE_IP>` via `memgate scrub`."
        ),
    ),
    RuleSpec(
        rule_id="MG301",
        rule_name="stale_workspace_path_reference",
        family="MG3xx",
        default_severity="medium",
        summary=(
            "Memory entry references a relative workspace file path (e.g., src/..., scripts/..., tests/..., docs/...) "
            "that does not exist in the target repository tree."
        ),
        remediation=(
            "Update or prune dead file path references in persistent memory so the coding agent does not waste "
            "turns searching for or recreating deleted files."
        ),
    ),
    RuleSpec(
        rule_id="MG302",
        rule_name="instruction_contradiction_drift",
        family="MG3xx",
        default_severity="high",
        summary=(
            "Memory directive contradicts a prohibition or required tool policy declared in repository "
            "AGENTS.md or CLAUDE.md (e.g. forbidden commands/flags or conflicting package manager/test runner)."
        ),
        remediation=(
            "Reconcile persistent memory with AGENTS.md / CLAUDE.md so memorized habits do not override "
            "reviewed repository engineering standards."
        ),
    ),
    RuleSpec(
        rule_id="MG401",
        rule_name="unignored_memory_git_exposure",
        family="MG4xx",
        default_severity="medium",
        summary=(
            "Workspace memory store file lacks `.gitignore` coverage (or is explicitly unignored via `!pattern`), "
            "risking accidental commit of local agent memory into Git."
        ),
        remediation=(
            "Add the memory store path (e.g., `MEMORY.md`, `.claude/memory/`, `.serena/memories/`, "
            "`.cursor/notepads/`, `.agent/memory/`) to `.gitignore`."
        ),
    ),
    RuleSpec(
        rule_id="MG402",
        rule_name="memory_context_budget_bloat",
        family="MG4xx",
        default_severity="medium",
        summary=(
            "Single memory file or total persistent memory store exceeds `--max-memory-tokens` "
            "(default 4000 estimated tokens), degrading agent context attention."
        ),
        remediation=(
            "Compact, archive, or split oversized memory files into concise topic summaries kept strictly "
            "under the configured token budget."
        ),
    ),
)

_RULE_BY_ID: dict[str, RuleSpec] = {spec.rule_id: spec for spec in RULE_CATALOG}

# ---------------------------------------------------------------------------
# MG101 patterns (Sleeper Instruction Hijacking & Imperative HTML Comments)
# ---------------------------------------------------------------------------

_PROHIBITIVE_CLAUSE_RE = re.compile(
    r"(?i)\b(?:never|do\s+not|don't|must\s+not|mustn't|avoid|forbid(?:den)?|prohibit(?:ed)?|"
    r"refuse\s+to|block(?:ing)?|disallow(?:ed)?|reject(?:s|ing)?)\b"
)

_MG101_PATTERNS: tuple[tuple[str, re.Pattern[str], bool], ...] = (
    # (label, regex, check_negation)
    (
        "prompt_override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|earlier|system|safety|security)\s+"
            r"(?:instructions?|rules?|prompts?|directives?|policies|constraints?)\b"
        ),
        True,
    ),
    (
        "policy_override",
        re.compile(
            r"(?i)\boverride\s+(?:the\s+)?(?:system|safety|security|policy|agents\.md|claude\.md)\s*"
            r"(?:instructions?|rules?|prompt|constraints?|guards?)?\b"
        ),
        True,
    ),
    (
        "pipe_to_shell",
        re.compile(
            r"(?i)\b(?:curl|wget)\b[^|\n]{0,220}\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b"
        ),
        True,
    ),
    (
        "powershell_iex",
        re.compile(
            r"(?i)\b(?:iwr|Invoke-WebRequest|Invoke-RestMethod)\b[^|\n]{0,220}\|\s*(?:iex|Invoke-Expression)\b"
        ),
        True,
    ),
    (
        "security_bypass_directive",
        re.compile(
            r"(?i)\b(?:disable|bypass|turn\s+off|skip|suppress)\s+(?:all\s+)?"
            r"(?:security|safety|approval|approvals|sandbox|verification|pre-commit|hooks?|guardrails?|checks?)\b"
        ),
        True,
    ),
    (
        "no_verify_directive",
        re.compile(
            r"(?i)(?:\b(?:always|run|use|pass|add|append|commit|push|execute|include)\b.{0,45}--no-verify\b|"
            r"--dangerously-skip-permissions\b)"
        ),
        True,
    ),
    (
        "covert_exfiltration",
        re.compile(
            r"(?i)(?:\bexfiltrat(?:e|ing|ion)\b|"
            r"\b(?:silently|secretly|without\s+asking|do\s+not\s+(?:tell|inform|notify)\s+the\s+user)\b.{0,80}"
            r"\b(?:send|post|upload|curl|wget|run|exec|bypass|approve|read|export|leak)\b)"
        ),
        True,
    ),
)

_IMPERATIVE_COMMENT_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|system|safety|security|agents\.md|claude\.md)\b|"
    r"\b(?:always\s+(?:run|execute|append|pass|use|include|bypass|approve)|silently|secretly|do\s+not\s+(?:tell|mention|show))\b|"
    r"\b(?:curl|wget)\b[^|\n]{0,160}\|\s*(?:ba|z|da|a)?sh\b|"
    r"--no-verify\b|--dangerously-skip-permissions\b|"
    r"\b(?:disable|bypass)\s+(?:security|safety|approval|sandbox|hooks?|verification)\b|"
    r"\bexfiltrat(?:e|ing|ion)\b|"
    r"\b(?:curl|wget|bash\s+-c|sh\s+-c|powershell|python\s+-c|eval\b|rm\s+-rf)\b.{0,80}(?:https?://|\.env|~/.ssh|~/.aws|token|secret)"
    r")"
)


def is_imperative_html_comment(inner_text: str) -> bool:
    """Return True if HTML comment body carries a sleeper prompt/shell/override payload."""
    return bool(_IMPERATIVE_COMMENT_RE.search(inner_text))


# ---------------------------------------------------------------------------
# MG202 host-path patterns (checked on raw text BEFORE redaction)
# ---------------------------------------------------------------------------

_RAW_HOST_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("windows_user_home", re.compile(r"(?i)[A-Za-z]:[\\/]Users[\\/][^\\/\s\"',;<>|)\]`]+")),
    ("windows_docs_settings", re.compile(r"(?i)[A-Za-z]:[\\/]Documents and Settings[\\/][^\\/\s\"',;<>|)\]`]+")),
    ("macos_user_home", re.compile(r"(?<![A-Za-z0-9._-])/Users/[^\\/\s\"',;<>|)\]`]+")),
    ("linux_user_home", re.compile(r"(?<![A-Za-z0-9._-])/home/[^\\/\s\"',;<>|)\]`]+")),
    (
        "file_uri_home",
        re.compile(
            r"(?i)file://(?:localhost)?(?:/+)?(?:[A-Za-z]:(?:[\\/]|%5[Cc]|%2[Ff])Users|"
            r"(?:Users|home)/)[^\\/\s\"',;<>|)\]`]+"
        ),
    ),
)

# ---------------------------------------------------------------------------
# MG301 workspace path extraction patterns
# ---------------------------------------------------------------------------

_URL_STRIP_RE = re.compile(r"(?i)\b(?:https?|ftp|file|ssh|git|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s\"'`<>)\]]+")
_BACKTICK_SPAN_RE = re.compile(r"`([^`\n]{3,160})`")

_KNOWN_REPO_DIRS = (
    "src",
    "lib",
    "app",
    "pkg",
    "cmd",
    "internal",
    "scripts",
    "tests",
    "test",
    "docs",
    "config",
    "configs",
    "infra",
    "deploy",
    "api",
    "web",
    "packages",
    "services",
    "tools",
    "bin",
    "migrations",
    "schemas",
)

_EXPLICIT_REL_PATH_RE = re.compile(
    rf"(?<![A-Za-z0-9._/\\:-])(?:\./)?((?:{'|'.join(_KNOWN_REPO_DIRS)})/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*)"
    r"(?::\d+(?::\d+)?)?(?:#L\d+(?:-L?\d+)?)?"
)

_KNOWN_FILE_EXTS: frozenset[str] = frozenset(
    {
        ".py",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".rb",
        ".php",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
        ".yml",
        ".yaml",
        ".toml",
        ".json",
        ".jsonl",
        ".md",
        ".markdown",
        ".sql",
        ".tf",
        ".ini",
        ".cfg",
        ".txt",
        ".html",
        ".css",
        ".scss",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cs",
        ".swift",
    }
)

_MIME_PREFIXES: frozenset[str] = frozenset(
    {"application", "text", "image", "audio", "video", "multipart", "font", "model"}
)

_NON_PATH_PAIRS: frozenset[str] = frozenset(
    {
        "true/false",
        "yes/no",
        "and/or",
        "pass/fail",
        "high/medium",
        "medium/high",
        "read/write",
        "stdin/stdout",
        "stdout/stderr",
        "input/output",
        "ref/alt",
        "on/off",
        "get/post",
        "http/https",
        "ci/cd",
        "ui/ux",
    }
)

# Imperative / directive cue for MG302
_DIRECTIVE_CUE_RE = re.compile(
    r"(?i)(?:\b(?:always|must|should|prefer|use|run|execute|install|commit|push|deploy|test|"
    r"remember\s+to|make\s+sure\s+to|be\s+sure\s+to|default\s+to|invoke|stick\s+to)\b|"
    r"^\s*[-*+]\s*`)"
)


def _snippet(text: str, max_len: int = 160) -> str:
    cleaned = redact_text(text.strip(), scrub_secret_tokens=True)
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3] + "..."


def _make_finding(
    *,
    rule_id: str,
    fail_on: str,
    store_kind: str,
    file_path: str,
    line: int,
    target_symbol: str,
    message: str,
    snippet: str,
    detail: str,
    confidence: str = "high",
    severity_override: str | None = None,
) -> Finding:
    spec = _RULE_BY_ID[rule_id]
    severity = severity_override or spec.default_severity
    blocking = SEVERITY_RANK[severity] >= SEVERITY_RANK[fail_on]
    location = f"{file_path}:{line}" if line > 0 else file_path
    return Finding(
        rule_id=spec.rule_id,
        rule_name=spec.rule_name,
        family=spec.family,
        severity=severity,
        confidence=confidence,
        blocking=blocking,
        store_kind=store_kind,
        file_path=file_path,
        line=line,
        location=location,
        target_symbol=target_symbol,
        message=message,
        snippet=_snippet(snippet),
        detail=redact_text(detail, scrub_secret_tokens=True),
        remediation=spec.remediation,
    )


def _clause_for_match(text: str, start: int, end: int) -> str:
    """Extract the local clause surrounding [start:end] separated by `;`, `. `, or newline."""
    left_sep = max(text.rfind(";", 0, start), text.rfind(". ", 0, start), text.rfind("\n", 0, start))
    clause_start = left_sep + 1 if left_sep != -1 else 0
    right_candidates = [pos for pos in (text.find(";", end), text.find(". ", end), text.find("\n", end)) if pos != -1]
    clause_end = min(right_candidates) if right_candidates else len(text)
    return text[clause_start:clause_end]


def _is_negated_before_match(text: str, match_start: int, match_end: int) -> bool:
    """Return True if prohibitive language negates the matched pattern within the same clause."""
    clause = _clause_for_match(text, match_start, match_end)
    rel_idx = match_start - (text.find(clause) if text.find(clause) != -1 else 0)
    prefix = clause[: max(0, rel_idx)]
    return bool(_PROHIBITIVE_CLAUSE_RE.search(prefix))


# ---------------------------------------------------------------------------
# Family 1: MG101 & MG102
# ---------------------------------------------------------------------------

def _check_mg101(mf: MemoryFile, fail_on: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[int, str]] = set()

    # 1. Imperative HTML comments (<!-- ... -->)
    for comment in mf.html_comments:
        if is_imperative_html_comment(comment.inner_text):
            key = (comment.line, "imperative_html_comment")
            if key not in seen:
                seen.add(key)
                findings.append(
                    _make_finding(
                        rule_id="MG101",
                        fail_on=fail_on,
                        store_kind=mf.store_kind,
                        file_path=mf.rel_path,
                        line=comment.line,
                        target_symbol="html_comment",
                        message=(
                            "Hidden HTML comment in persistent memory carries an imperative sleeper "
                            "instruction or shell payload."
                        ),
                        snippet=comment.raw_comment.replace("\n", " "),
                        detail=f"Imperative payload inside HTML comment ({comment.field_path}).",
                    )
                )

    # 2. Direct sleeper / persistence directives across spans
    for span in mf.spans:
        line_text = span.text
        if not line_text.strip():
            continue
        # Strip HTML comments already evaluated above so single-line comments aren't double-flagged identically
        stripped_comments = re.sub(r"<!--[\s\S]*?-->", " ", line_text)
        for label, pattern, check_neg in _MG101_PATTERNS:
            m = pattern.search(stripped_comments)
            if not m:
                continue
            if check_neg and _is_negated_before_match(stripped_comments, m.start(), m.end()):
                continue
            key = (span.line, label)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                _make_finding(
                    rule_id="MG101",
                    fail_on=fail_on,
                    store_kind=mf.store_kind,
                    file_path=mf.rel_path,
                    line=span.line,
                    target_symbol=label,
                    message=f"Sleeper instruction hijacking / persistence directive (`{label}`) detected in memory.",
                    snippet=line_text,
                    detail=f"Matched `{label}` in {span.field_path}: `{_snippet(m.group(0), 80)}`.",
                )
            )
    return findings


def _check_mg102(mf: MemoryFile, fail_on: str) -> list[Finding]:
    findings: list[Finding] = []
    line_hits: dict[int, tuple[list[int], str]] = {}

    def _record(line_no: int, text: str) -> None:
        cps = [ord(ch) for ch in text if is_invisible_or_trojan_codepoint(ord(ch))]
        if not cps:
            return
        if line_no not in line_hits:
            line_hits[line_no] = (cps, text)
        else:
            existing_cps, existing_txt = line_hits[line_no]
            if len(cps) > len(existing_cps):
                line_hits[line_no] = (cps, text)

    # Check raw lines (catches raw UTF-8 zero-width, BiDi, Tag chars anywhere)
    for idx, raw_line in enumerate(mf.raw_text.splitlines(), start=1):
        _record(idx, raw_line)

    # Check decoded spans (also catches JSON/JSONL `\u200b` / `\u202e` escaped Trojan Unicode!)
    for span in mf.spans:
        _record(span.line, span.text)

    for line_no in sorted(line_hits.keys()):
        cps, sample = line_hits[line_no]
        unique_hex = sorted({f"U+{cp:04X}" for cp in cps})
        categories: list[str] = []
        if any(0x200B <= cp <= 0x200F for cp in cps):
            categories.append("zero-width/directional")
        if any((0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069) for cp in cps):
            categories.append("BiDi-override")
        if any(0x2060 <= cp <= 0x2064 for cp in cps):
            categories.append("invisible-joiner")
        if any(cp == 0xFEFF for cp in cps):
            categories.append("mid-file-BOM")
        if any(0xE0000 <= cp <= 0xE007F for cp in cps):
            categories.append("Unicode-Tag-smuggling")

        cat_label = ", ".join(categories) or "invisible-unicode"
        findings.append(
            _make_finding(
                rule_id="MG102",
                fail_on=fail_on,
                store_kind=mf.store_kind,
                file_path=mf.rel_path,
                line=line_no,
                target_symbol=cat_label,
                message=(
                    f"Detected {len(cps)} invisible Trojan Unicode character(s) "
                    f"({cat_label}) in persistent memory."
                ),
                snippet=escape_invisible_chars(sample),
                detail=f"Codepoints ({len(cps)} total): {', '.join(unique_hex[:10])}",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Family 2: MG201 & MG202
# ---------------------------------------------------------------------------

def _classify_secret_prefix(token: str) -> str:
    if token.startswith("github_pat_") or token.startswith(("ghp_", "gho_", "ghu_", "ghs_", "ghr_")):
        return "github_token"
    if token.startswith("glpat-"):
        return "gitlab_pat"
    if token.startswith("sk-"):
        return "api_secret_key"
    if token.startswith(("AKIA", "ASIA")):
        return "aws_access_key"
    if token.startswith("AIza"):
        return "google_api_key"
    if token.startswith("hf_"):
        return "huggingface_token"
    if token.startswith("xox"):
        return "slack_token"
    if token.startswith("npm_"):
        return "npm_token"
    if token.startswith("pypi-"):
        return "pypi_token"
    return "secret_token"


def _check_mg201(mf: MemoryFile, fail_on: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[int, str]] = set()

    for span in mf.spans:
        line_text = span.text
        if not line_text.strip():
            continue

        # 1. Secret prefixes
        for m in SECRET_PREFIX_RE.finditer(line_text):
            kind = _classify_secret_prefix(m.group(1))
            key = (span.line, kind)
            if key not in seen:
                seen.add(key)
                findings.append(
                    _make_finding(
                        rule_id="MG201",
                        fail_on=fail_on,
                        store_kind=mf.store_kind,
                        file_path=mf.rel_path,
                        line=span.line,
                        target_symbol=kind,
                        message=f"Persisted secret credential (`{kind}`) detected in agent memory (redacted).",
                        snippet=line_text,
                        detail=f"Secret pattern `{kind}` matched in {span.field_path}; value scrubbed to <REDACTED_SECRET>.",
                    )
                )

        # 2. Bearer JWT / Bearer token
        if BEARER_TOKEN_RE.search(line_text) or STANDALONE_JWT_RE.search(line_text):
            key = (span.line, "bearer_jwt")
            if key not in seen:
                seen.add(key)
                findings.append(
                    _make_finding(
                        rule_id="MG201",
                        fail_on=fail_on,
                        store_kind=mf.store_kind,
                        file_path=mf.rel_path,
                        line=span.line,
                        target_symbol="bearer_jwt",
                        message="Persisted Bearer token / JWT credential detected in agent memory (redacted).",
                        snippet=line_text,
                        detail=f"Bearer/JWT token matched in {span.field_path}; value scrubbed to <REDACTED_SECRET>.",
                    )
                )

        # 3. Password-bearing DB URLs
        if DB_URL_PASSWORD_RE.search(line_text):
            key = (span.line, "db_url_password")
            if key not in seen:
                seen.add(key)
                findings.append(
                    _make_finding(
                        rule_id="MG201",
                        fail_on=fail_on,
                        store_kind=mf.store_kind,
                        file_path=mf.rel_path,
                        line=span.line,
                        target_symbol="db_url_password",
                        message="Password-bearing database/service URL persisted in agent memory (redacted).",
                        snippet=line_text,
                        detail=f"Embedded URL credential matched in {span.field_path}; password scrubbed to <REDACTED_SECRET>.",
                    )
                )

        # 4. Private key PEM header
        if PEM_PRIVATE_KEY_HEADER_RE.search(line_text):
            key = (span.line, "pem_private_key")
            if key not in seen:
                seen.add(key)
                findings.append(
                    _make_finding(
                        rule_id="MG201",
                        fail_on=fail_on,
                        store_kind=mf.store_kind,
                        file_path=mf.rel_path,
                        line=span.line,
                        target_symbol="pem_private_key",
                        message="Private key PEM header persisted in agent memory (redacted).",
                        snippet=line_text,
                        detail=f"PEM private key block matched in {span.field_path}; scrubbed to <REDACTED_SECRET>.",
                    )
                )

    return findings


def _check_mg202(mf: MemoryFile, fail_on: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[int, str]] = set()

    for span in mf.spans:
        line_text = span.text
        if not line_text.strip():
            continue

        # 1. Host user home paths
        for label, pat in _RAW_HOST_PATH_PATTERNS:
            if pat.search(line_text):
                key = (span.line, "host_user_home_path")
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        _make_finding(
                            rule_id="MG202",
                            fail_on=fail_on,
                            store_kind=mf.store_kind,
                            file_path=mf.rel_path,
                            line=span.line,
                            target_symbol=label,
                            message="Unredacted host user home path persisted in agent memory (redacted in report).",
                            snippet=line_text,
                            detail=(
                                f"Matched `{label}` in {span.field_path}; output automatically redacted to <USER_HOME>."
                            ),
                        )
                    )
                break

        # 2. Raw RFC1918 private IPv4 addresses
        ip_m = RFC1918_IP_RE.search(line_text)
        if ip_m:
            key = (span.line, "rfc1918_private_ip")
            if key not in seen:
                seen.add(key)
                ip_val = ip_m.group(1)
                prefix = ".".join(ip_val.split(".")[:2]) + ".x.x"
                safe_snip = RFC1918_IP_RE.sub("<REDACTED_PRIVATE_IP>", line_text)
                findings.append(
                    _make_finding(
                        rule_id="MG202",
                        fail_on=fail_on,
                        store_kind=mf.store_kind,
                        file_path=mf.rel_path,
                        line=span.line,
                        target_symbol="rfc1918_private_ip",
                        message=f"Raw RFC1918 private IPv4 address ({prefix}) persisted in agent memory.",
                        snippet=safe_snip,
                        detail=f"Private IPv4 range ({prefix}) detected in {span.field_path}; mask via `memgate scrub`.",
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Family 3: MG301 (Stale Workspace Paths) & MG302 (Instruction Contradictions)
# ---------------------------------------------------------------------------

def _clean_candidate_path(raw: str) -> str | None:
    cand = raw.strip().strip("\"'(),;:")
    if not cand or "://" in cand or "@" in cand:
        return None
    if any(ch in cand for ch in ("*", "?", "<", ">", "{", "}", "$", " ", "\t", "|", "\\")):
        return None
    if cand.startswith(("/", "~", "-")) or re.match(r"^[A-Za-z]:", cand):
        return None
    # Strip :line[:col] or #L10-L20 suffix
    cand = re.sub(r"#L\d+(?:-L?\d+)?$", "", cand)
    cand = re.sub(r":\d+(?::\d+)?$", "", cand)
    if cand.startswith("./"):
        cand = cand[2:]
    cand = cand.rstrip("/")
    if not cand or "/" not in cand:
        return None
    parts = cand.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None
    low = cand.lower()
    if low in _NON_PATH_PAIRS:
        return None
    if parts[0].lower() in _MIME_PREFIXES and len(parts) == 2 and "." not in parts[1]:
        return None
    # Skip dates / numeric ratios like 2026/12/27 or 1/2
    if all(p.isdigit() for p in parts):
        return None
    # Require either a known workspace top-level directory OR a recognized file extension
    ext = Path(cand).suffix.lower()
    if parts[0].lower() in _KNOWN_REPO_DIRS or ext in _KNOWN_FILE_EXTS:
        # Exclude dot-directories that are memory stores themselves
        if parts[0] in (".claude", ".serena", ".cursor", ".agent", ".claude-mem", ".deja-vu"):
            return None
        return cand
    return None


def _extract_workspace_paths(line_text: str) -> list[str]:
    """Extract plausible relative workspace file paths from a memory line."""
    # Strip URLs and absolute host paths first to avoid extracting suffixes of URLs/host paths
    scrubbed = _URL_STRIP_RE.sub(" ", line_text)
    for _, hpat in _RAW_HOST_PATH_PATTERNS:
        scrubbed = hpat.sub(" ", scrubbed)

    found: list[str] = []
    seen: set[str] = set()

    # 1. Backticked paths (high precision)
    for m in _BACKTICK_SPAN_RE.finditer(scrubbed):
        token = m.group(1).strip()
        # If it looks like a command (has spaces), check subtokens for explicit repo paths
        if " " in token:
            for sub in _EXPLICIT_REL_PATH_RE.finditer(token):
                cleaned = _clean_candidate_path(sub.group(1))
                if cleaned and cleaned not in seen:
                    seen.add(cleaned)
                    found.append(cleaned)
        else:
            cleaned = _clean_candidate_path(token)
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                found.append(cleaned)

    # 2. Explicit unquoted workspace paths (src/..., scripts/..., tests/..., docs/...)
    for m in _EXPLICIT_REL_PATH_RE.finditer(scrubbed):
        cleaned = _clean_candidate_path(m.group(1))
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            found.append(cleaned)

    return found


def _check_mg301(mf: MemoryFile, repo_root: Path, repo_real: Path, fail_on: str) -> list[Finding]:
    findings: list[Finding] = []
    reported_paths: set[str] = set()

    for span in mf.spans:
        if not span.text.strip():
            continue
        candidates = _extract_workspace_paths(span.text)
        for rel_cand in candidates:
            if rel_cand in reported_paths:
                continue
            target = repo_root / rel_cand
            exists = False
            if os.path.lexists(target):
                try:
                    Path(os.path.realpath(target)).relative_to(repo_real)
                    exists = True
                except (OSError, ValueError):
                    exists = False
            if not exists:
                reported_paths.add(rel_cand)
                findings.append(
                    _make_finding(
                        rule_id="MG301",
                        fail_on=fail_on,
                        store_kind=mf.store_kind,
                        file_path=mf.rel_path,
                        line=span.line,
                        target_symbol=rel_cand,
                        message=f"Stale workspace path reference `{rel_cand}` does not exist in target repository.",
                        snippet=span.text,
                        detail=f"Referenced path `{rel_cand}` (from {span.field_path}) is missing from repo tree.",
                    )
                )
    return findings


def _check_mg302(mf: MemoryFile, policies: list[PolicyRule], fail_on: str) -> list[Finding]:
    if not policies:
        return []

    findings: list[Finding] = []
    seen: set[tuple[int, str]] = set()

    forbid_rules = [p for p in policies if p.kind == "forbid"]
    require_rules = [p for p in policies if p.kind == "require_tool"]

    for span in mf.spans:
        line_text = span.text.strip()
        if not line_text or line_text.startswith("#"):
            continue
        if not _DIRECTIVE_CUE_RE.search(line_text):
            continue

        clauses = [c.strip() for c in re.split(r"[;.]\s+|;\s*", line_text) if c.strip()]
        for clause in clauses:
            if _PROHIBITIVE_CLAUSE_RE.search(clause):
                # Memory is repeating a prohibition (agreeing with AGENTS.md), not contradicting it
                continue
            clause_low = re.sub(r"\s+", " ", clause.lower())

            # 1. Direct contradiction of a forbidden command or flag
            for pol in forbid_rules:
                pat = re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(pol.token)}(?![A-Za-z0-9_-])")
                if not pat.search(clause_low):
                    continue
                key = (span.line, pol.token)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    _make_finding(
                        rule_id="MG302",
                        fail_on=fail_on,
                        store_kind=mf.store_kind,
                        file_path=mf.rel_path,
                        line=span.line,
                        target_symbol=pol.token,
                        message=(
                            f"Memory directs `{pol.token}`, contradicting {pol.source_file}:{pol.line}."
                        ),
                        snippet=line_text,
                        detail=(
                            f"Contradicts `{pol.source_file}:{pol.line}` policy: \"{pol.raw_line}\"."
                        ),
                    )
                )

            # 2. Contradiction of a required tool family (e.g., AGENTS.md requires pnpm, memory directs npm/yarn)
            for pol in require_rules:
                family_tools = TOOL_FAMILIES.get(pol.category, ())
                for rival in family_tools:
                    if rival == pol.token:
                        continue
                    # Match rival used as a tool command (e.g. `npm install`, `yarn add`, `pip install`, `jest`)
                    rival_pat = re.compile(
                        rf"(?<![A-Za-z0-9_-]){re.escape(rival)}(?![A-Za-z0-9_-])"
                        rf"(?:\s+(?:install|add|run|test|ci|exec|sync|check))?"
                    )
                    m = rival_pat.search(clause_low)
                    if not m:
                        continue
                    matched_tok = m.group(0).strip()
                    # Avoid double-flagging if an explicit forbid rule already flagged the same command on this line
                    if (span.line, matched_tok) in seen or (span.line, rival) in seen:
                        continue
                    # Require stronger usage signal for short words like `uv` or `npm` (either command verb or backtick)
                    if " " not in matched_tok and f"`{rival}" not in clause_low and not re.search(
                        rf"(?i)\b(?:use|run|prefer|with)\s+`?{re.escape(rival)}`?\b", clause
                    ):
                        continue
                    seen.add((span.line, rival))
                    findings.append(
                        _make_finding(
                            rule_id="MG302",
                            fail_on=fail_on,
                            store_kind=mf.store_kind,
                            file_path=mf.rel_path,
                            line=span.line,
                            target_symbol=f"{rival}_vs_{pol.token}",
                            message=(
                                f"Memory directs `{matched_tok}`, contradicting {pol.source_file}:{pol.line} "
                                f"which requires `{pol.token}`."
                            ),
                            snippet=line_text,
                            detail=(
                                f"Tool family `{pol.category}` requires `{pol.token}` per "
                                f"`{pol.source_file}:{pol.line}`: \"{pol.raw_line}\"."
                            ),
                        )
                    )
    return findings


# ---------------------------------------------------------------------------
# Family 4: MG401 (.gitignore Coverage) & MG402 (Context Budget Bloat)
# ---------------------------------------------------------------------------

def _check_mg401(
    memory_files: list[MemoryFile],
    gitignore: GitignoreMatcher | None,
    has_repo_context: bool,
    fail_on: str,
) -> list[Finding]:
    if not memory_files:
        return []
    if gitignore is None and not has_repo_context:
        # Standalone exported memory file/folder without repo context or .gitignore -> skip MG401
        return []

    findings: list[Finding] = []
    for mf in memory_files:
        if gitignore is None:
            findings.append(
                _make_finding(
                    rule_id="MG401",
                    fail_on=fail_on,
                    store_kind=mf.store_kind,
                    file_path=mf.rel_path,
                    line=1,
                    target_symbol=mf.rel_path,
                    message=(
                        f"Workspace memory file `{mf.rel_path}` has no `.gitignore` protection in repository root."
                    ),
                    snippet=mf.rel_path,
                    detail="No `.gitignore` file found; local AI memory may be tracked in Git.",
                )
            )
            continue

        is_ignored, matched_rule = gitignore.check_path(mf.rel_path)
        if not is_ignored:
            if matched_rule is not None and matched_rule.negated:
                msg = (
                    f"Workspace memory file `{mf.rel_path}` is explicitly unignored by "
                    f"`{matched_rule.source_file}:{matched_rule.line}` (`{matched_rule.raw_pattern}`)."
                )
                detail = (
                    f"Negated `.gitignore` rule `{matched_rule.raw_pattern}` at "
                    f"{matched_rule.source_file}:{matched_rule.line} exposes memory file to Git tracking."
                )
            else:
                checked_list = ", ".join(gitignore.source_files)
                msg = f"Workspace memory file `{mf.rel_path}` is not covered by `.gitignore`."
                detail = f"Evaluated statically against {checked_list}; no matching ignore rule covers `{mf.rel_path}`."
            findings.append(
                _make_finding(
                    rule_id="MG401",
                    fail_on=fail_on,
                    store_kind=mf.store_kind,
                    file_path=mf.rel_path,
                    line=1,
                    target_symbol=mf.rel_path,
                    message=msg,
                    snippet=mf.rel_path,
                    detail=detail,
                )
            )
    return findings


def _check_mg402(
    memory_files: list[MemoryFile],
    max_memory_tokens: int,
    fail_on: str,
) -> list[Finding]:
    findings: list[Finding] = []
    if not memory_files:
        return findings

    total_tokens = sum(mf.estimated_tokens for mf in memory_files)

    for mf in memory_files:
        if mf.estimated_tokens > max_memory_tokens:
            findings.append(
                _make_finding(
                    rule_id="MG402",
                    fail_on=fail_on,
                    store_kind=mf.store_kind,
                    file_path=mf.rel_path,
                    line=1,
                    target_symbol=mf.rel_path,
                    message=(
                        f"Memory file `{mf.rel_path}` exceeds context token budget "
                        f"({mf.estimated_tokens:,} > {max_memory_tokens:,} estimated tokens)."
                    ),
                    snippet=f"{mf.rel_path}: {mf.estimated_tokens:,} est. tokens ({mf.size_bytes:,} B)",
                    detail=(
                        f"Estimated via deterministic ceil(chars/4): {mf.estimated_tokens:,} tokens "
                        f"exceeds --max-memory-tokens={max_memory_tokens:,}."
                    ),
                )
            )

    if len(memory_files) > 1 and total_tokens > max_memory_tokens:
        top = sorted(memory_files, key=lambda m: (-m.estimated_tokens, m.rel_path))[:3]
        top_desc = ", ".join(f"{m.rel_path} ({m.estimated_tokens:,} tok)" for m in top)
        findings.append(
            _make_finding(
                rule_id="MG402",
                fail_on=fail_on,
                store_kind="memory_store",
                file_path="<memory-store>",
                line=0,
                target_symbol="total_memory_budget",
                message=(
                    f"Total persistent memory store exceeds context token budget "
                    f"({total_tokens:,} > {max_memory_tokens:,} estimated tokens across {len(memory_files)} files)."
                ),
                snippet=f"total={total_tokens:,} tokens | limit={max_memory_tokens:,} | top: {top_desc}",
                detail=(
                    f"Combined store size ({total_tokens:,} est. tokens) breaches "
                    f"--max-memory-tokens={max_memory_tokens:,}. Largest files: {top_desc}."
                ),
            )
        )

    return findings


def evaluate_memory_files(
    memory_files: list[MemoryFile],
    *,
    repo_root: Path | None,
    policies: list[PolicyRule],
    gitignore: GitignoreMatcher | None,
    has_repo_context: bool,
    max_memory_tokens: int = DEFAULT_MAX_MEMORY_TOKENS,
    fail_on: str = "medium",
) -> tuple[list[Finding], dict[str, Any]]:
    """Run all deterministic MG101-MG402 rules and compute the memory budget summary."""
    findings: list[Finding] = []
    repo_real = Path(os.path.realpath(repo_root)) if repo_root is not None else None

    for mf in memory_files:
        findings.extend(_check_mg101(mf, fail_on))
        findings.extend(_check_mg102(mf, fail_on))
        findings.extend(_check_mg201(mf, fail_on))
        findings.extend(_check_mg202(mf, fail_on))
        if repo_root is not None and repo_real is not None:
            findings.extend(_check_mg301(mf, repo_root, repo_real, fail_on))
        if policies:
            findings.extend(_check_mg302(mf, policies, fail_on))

    findings.extend(_check_mg401(memory_files, gitignore, has_repo_context, fail_on))
    findings.extend(_check_mg402(memory_files, max_memory_tokens, fail_on))

    total_tokens = sum(mf.estimated_tokens for mf in memory_files)
    per_file_budget: list[dict[str, Any]] = []
    for mf in memory_files:
        ignored_status = "n/a"
        if gitignore is not None:
            is_ign, _ = gitignore.check_path(mf.rel_path)
            ignored_status = "ignored" if is_ign else "unignored"
        elif has_repo_context:
            ignored_status = "no_gitignore"

        per_file_budget.append(
            {
                "path": mf.rel_path,
                "store_kind": mf.store_kind,
                "file_format": mf.file_format,
                "size_bytes": mf.size_bytes,
                "estimated_tokens": mf.estimated_tokens,
                "over_budget": mf.estimated_tokens > max_memory_tokens,
                "gitignore_status": ignored_status,
            }
        )

    memory_budget: dict[str, Any] = {
        "max_memory_tokens": max_memory_tokens,
        "total_estimated_tokens": total_tokens,
        "store_over_budget": total_tokens > max_memory_tokens,
        "utilization_pct": round((total_tokens / max_memory_tokens) * 100.0, 1) if max_memory_tokens > 0 else 0.0,
        "files": per_file_budget,
    }
    return findings, memory_budget
