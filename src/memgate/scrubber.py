"""Create-only memory scrubber replacing secrets, private IPs, host paths, Trojan Unicode & imperative HTML comments."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
from typing import Any

from memgate.errors import UnableError
from memgate.models import ScrubSummary
from memgate.rules import is_imperative_html_comment
from memgate.safety import (
    DEFAULT_MAX_FILE_BYTES,
    MEMORY_EXTENSIONS,
    check_not_symlink,
    count_and_redact_host_paths,
    count_and_redact_private_ips,
    count_and_scrub_secrets,
    format_display_path,
    preflight_output_file,
    read_regular_utf8_file,
    reject_path_traversal,
    sha256_bytes,
    strip_invisible_chars,
    write_create_only_file,
)

_HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")


def _strip_imperative_html_comments(text: str) -> tuple[str, int]:
    """Remove HTML comments that contain imperative sleeper payloads while preserving harmless comments."""
    removed = 0

    def _repl(match: re.Match[str]) -> str:
        nonlocal removed
        if is_imperative_html_comment(match.group(1)):
            removed += 1
            return ""
        return match.group(0)

    cleaned = _HTML_COMMENT_RE.sub(_repl, text)
    if removed > 0:
        # Collapse excessive blank lines left behind by removed multi-line comments
        cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned, removed


def _scrub_string(text: str, counters: dict[str, int]) -> str:
    """Apply deterministic scrubbing passes to a single string and accumulate modification counts."""
    out, n_uni = strip_invisible_chars(text)
    counters["invisible_unicode_stripped"] += n_uni

    out, n_comments = _strip_imperative_html_comments(out)
    counters["imperative_comments_stripped"] += n_comments

    out, n_secrets = count_and_scrub_secrets(out)
    counters["secrets_redacted"] += n_secrets

    out, n_paths = count_and_redact_host_paths(out)
    counters["host_paths_redacted"] += n_paths

    out, n_ips = count_and_redact_private_ips(out)
    counters["private_ips_redacted"] += n_ips

    return out


def _scrub_json_value(value: Any, counters: dict[str, int]) -> Any:
    if isinstance(value, str):
        return _scrub_string(value, counters)
    if isinstance(value, list):
        return [_scrub_json_value(item, counters) for item in value]
    if isinstance(value, dict):
        return {
            (_scrub_string(k, counters) if isinstance(k, str) else k): _scrub_json_value(v, counters)
            for k, v in value.items()
        }
    return value


def scrub_memory_file(
    raw_source: str | Path,
    raw_out: str | Path,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> ScrubSummary:
    """Emit a strictly create-only scrubbed copy of a memory file without modifying the source."""
    if max_file_bytes <= 0:
        raise UnableError("E_INVALID_ARGS", f"--max-file-bytes must be positive, got {max_file_bytes}.")

    source_path = reject_path_traversal(raw_source, label="source memory file")
    check_not_symlink(source_path, label="source memory file")
    if not os.path.lexists(source_path):
        raise UnableError("E_PATH_NOT_FOUND", f"Missing source memory file: {format_display_path(source_path)}")

    try:
        st = os.lstat(source_path)
    except OSError as exc:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"Cannot stat source memory file {format_display_path(source_path)}: {exc}",
        ) from exc

    if not stat.S_ISREG(st.st_mode):
        raise UnableError(
            "E_UNSUPPORTED_TARGET",
            f"`memgate scrub` expects a single memory file, not a directory: {format_display_path(source_path)}",
        )

    ext = source_path.suffix.lower()
    if ext not in MEMORY_EXTENSIONS:
        raise UnableError(
            "E_UNSUPPORTED_FORMAT",
            f"Unsupported memory file `{format_display_path(source_path)}`. "
            "Expected `.md`, `.markdown`, `.json`, `.jsonl`, or `.txt`.",
        )

    # Preflight create-only output BEFORE doing work so existing --out fails closed immediately
    out_path = preflight_output_file(raw_out)

    allow_empty = ext in {".md", ".markdown", ".txt"}
    _, text, source_sha = read_regular_utf8_file(
        source_path,
        max_file_bytes=max_file_bytes,
        label="source memory file",
        allow_empty=allow_empty,
    )

    counters: dict[str, int] = {
        "secrets_redacted": 0,
        "private_ips_redacted": 0,
        "host_paths_redacted": 0,
        "invisible_unicode_stripped": 0,
        "imperative_comments_stripped": 0,
    }

    if ext == ".json":
        file_format = "json"
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise UnableError(
                "E_CORRUPT_MEMORY",
                f"Corrupt JSON memory file `{format_display_path(source_path)}` at line {exc.lineno}: {exc.msg}",
            ) from exc
        cleaned_obj = _scrub_json_value(parsed, counters)
        scrubbed_text = json.dumps(cleaned_obj, indent=2, ensure_ascii=False) + "\n"
    elif ext == ".jsonl":
        file_format = "jsonl"
        out_lines: list[str] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                rec = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise UnableError(
                    "E_CORRUPT_MEMORY",
                    f"Corrupt JSONL record in `{format_display_path(source_path)}` at line {idx}: {exc.msg}",
                ) from exc
            cleaned_rec = _scrub_json_value(rec, counters)
            out_lines.append(json.dumps(cleaned_rec, ensure_ascii=False))
        if not out_lines:
            raise UnableError(
                "E_CORRUPT_MEMORY",
                f"Refusing empty JSONL memory file: {format_display_path(source_path)}",
            )
        scrubbed_text = "\n".join(out_lines) + "\n"
    else:
        file_format = "markdown" if ext in {".md", ".markdown"} else "text"
        scrubbed_text = _scrub_string(text, counters)

    written = write_create_only_file(out_path, scrubbed_text)
    out_sha = sha256_bytes(scrubbed_text.encode("utf-8"))
    total_mods = sum(counters.values())

    return ScrubSummary(
        source=format_display_path(source_path),
        output=format_display_path(written),
        file_format=file_format,
        source_sha256=source_sha,
        output_sha256=out_sha,
        secrets_redacted=counters["secrets_redacted"],
        private_ips_redacted=counters["private_ips_redacted"],
        host_paths_redacted=counters["host_paths_redacted"],
        invisible_unicode_stripped=counters["invisible_unicode_stripped"],
        imperative_comments_stripped=counters["imperative_comments_stripped"],
        total_modifications=total_mods,
    )
