"""Shared data models for memgate static AI coding agent persistent memory analysis."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

SEVERITY_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class RuleSpec:
    """Catalog metadata for a deterministic MG1xx-MG4xx rule."""

    rule_id: str
    rule_name: str
    family: str
    default_severity: str
    summary: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class MemorySpan:
    """Logical text unit inside a Markdown, JSON, or JSONL memory file."""

    line: int
    field_path: str
    text: str
    in_code_fence: bool = False


@dataclass(frozen=True)
class HtmlCommentSpan:
    """HTML comment (`<!-- ... -->`) extracted from a memory entry."""

    line: int
    field_path: str
    raw_comment: str
    inner_text: str


@dataclass(frozen=True)
class MemoryFile:
    """Normalized parsed AI coding agent persistent memory file."""

    rel_path: str
    store_kind: str
    file_format: str  # markdown | json | jsonl | text
    sha256: str
    size_bytes: int
    line_count: int
    estimated_tokens: int
    raw_text: str
    spans: tuple[MemorySpan, ...] = ()
    html_comments: tuple[HtmlCommentSpan, ...] = ()


@dataclass(frozen=True)
class PolicyRule:
    """Normalized rule extracted from repository AGENTS.md or CLAUDE.md."""

    source_file: str
    line: int
    kind: str  # forbid | require_tool
    token: str
    category: str  # command | flag | js_pkg_manager | py_pkg_manager | test_runner
    raw_line: str


@dataclass(frozen=True)
class Finding:
    """Deterministic static finding emitted by MG1xx-MG4xx rules."""

    rule_id: str
    rule_name: str
    family: str
    severity: str  # critical | high | medium | low
    confidence: str  # high | medium
    blocking: bool
    store_kind: str
    file_path: str
    line: int
    location: str
    target_symbol: str
    message: str
    snippet: str
    detail: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScrubSummary:
    """Deterministic summary produced by `memgate scrub`."""

    source: str
    output: str
    file_format: str
    source_sha256: str
    output_sha256: str
    secrets_redacted: int
    private_ips_redacted: int
    host_paths_redacted: int
    invisible_unicode_stripped: int
    imperative_comments_stripped: int
    total_modifications: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
