"""End-to-end offline read-only scanner orchestrating memory discovery, repo drift analysis, and MG101-MG402 rules."""

from __future__ import annotations

from pathlib import Path
import time
from typing import Any

from memgate import __version__
from memgate.errors import UnableError
from memgate.models import MemoryFile, PolicyRule, SEVERITY_RANK
from memgate.parser import load_gitignore_matcher, parse_memory_file, parse_repo_policies
from memgate.rules import evaluate_memory_files
from memgate.safety import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_MEMORY_TOKENS,
    DEFAULT_MAX_TOTAL_BYTES,
    collect_memory_files,
    format_display_path,
    redact_data,
    resolve_repo_root,
)


def scan_target(
    raw_target: str | Path,
    *,
    repo_dir: str | Path | None = None,
    fail_on: str = "medium",
    max_memory_tokens: int = DEFAULT_MAX_MEMORY_TOKENS,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> dict[str, Any]:
    """Run memgate offline static gate on a persistent memory file/store with optional repo drift context."""
    if fail_on not in SEVERITY_RANK:
        raise UnableError(
            "E_INVALID_ARGS",
            f"Unsupported --fail-on value `{fail_on}`. Choose from: critical, high, medium, low.",
        )
    if max_memory_tokens <= 0:
        raise UnableError(
            "E_INVALID_ARGS",
            f"--max-memory-tokens must be positive, got {max_memory_tokens}.",
        )

    t0 = time.perf_counter()
    target_path, containment_root, target_kind, collected = collect_memory_files(
        raw_target,
        max_files=max_files,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
    )

    repo_root, repo_resolution = resolve_repo_root(repo_dir, target_path, target_kind)

    parsed_files: list[MemoryFile] = []
    fingerprints: list[dict[str, Any]] = []
    bytes_read = 0

    for _, rel_path, store_kind, raw_bytes, text, digest in collected:
        mf = parse_memory_file(
            rel_path=rel_path,
            store_kind=store_kind,
            raw_bytes=raw_bytes,
            text=text,
            sha256=digest,
        )
        parsed_files.append(mf)
        bytes_read += len(raw_bytes)
        fingerprints.append(
            {
                "store_kind": mf.store_kind,
                "format": mf.file_format,
                "path": format_display_path(mf.rel_path),
                "size_bytes": mf.size_bytes,
                "estimated_tokens": mf.estimated_tokens,
                "sha256": mf.sha256,
            }
        )

    policies: list[PolicyRule] = []
    if repo_root is not None:
        policies = parse_repo_policies(repo_root, max_file_bytes=max_file_bytes)

    gitignore_roots: list[Path] = []
    if repo_root is not None:
        gitignore_roots.append(repo_root)
    if target_kind == "directory" and containment_root not in gitignore_roots:
        gitignore_roots.append(containment_root)

    gitignore = load_gitignore_matcher(gitignore_roots, max_file_bytes=max_file_bytes)
    has_repo_context = repo_root is not None

    findings, memory_budget = evaluate_memory_files(
        parsed_files,
        repo_root=repo_root,
        policies=policies,
        gitignore=gitignore,
        has_repo_context=has_repo_context,
        max_memory_tokens=max_memory_tokens,
        fail_on=fail_on,
    )

    findings.sort(
        key=lambda f: (
            f.file_path,
            f.line,
            -SEVERITY_RANK.get(f.severity, 0),
            f.rule_id,
            f.target_symbol,
        )
    )

    counts_by_rule: dict[str, int] = {}
    counts_by_severity: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    blocking_count = 0
    for item in findings:
        counts_by_rule[item.rule_id] = counts_by_rule.get(item.rule_id, 0) + 1
        counts_by_severity[item.severity] = counts_by_severity.get(item.severity, 0) + 1
        if item.blocking:
            blocking_count += 1

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    status = "fail" if blocking_count > 0 else "pass"
    exit_code = 1 if blocking_count > 0 else 0

    stores_detected = sorted({mf.store_kind for mf in parsed_files})

    report: dict[str, Any] = {
        "schema_version": "1.0",
        "tool": "memgate",
        "memgate_version": __version__,
        "target": format_display_path(target_path),
        "target_kind": target_kind,
        "repo_root": format_display_path(repo_root) if repo_root is not None else None,
        "repo_resolution": repo_resolution,
        "fail_on": fail_on,
        "max_memory_tokens": max_memory_tokens,
        "status": status,
        "exit_code": exit_code,
        "elapsed_ms": elapsed_ms,
        "stats": {
            "memory_files_scanned": len(parsed_files),
            "stores_detected": len(stores_detected),
            "store_kinds": stores_detected,
            "policies_loaded": len(policies),
            "gitignore_files_loaded": len(gitignore.source_files) if gitignore is not None else 0,
            "total_estimated_tokens": memory_budget["total_estimated_tokens"],
            "bytes_read": bytes_read,
        },
        "summary": {
            "finding_count": len(findings),
            "blocking_count": blocking_count,
            "counts_by_severity": counts_by_severity,
            "counts_by_rule": dict(sorted(counts_by_rule.items())),
        },
        "memory_budget": memory_budget,
        "input_fingerprints": fingerprints,
        "findings": [f.to_dict() for f in findings],
    }
    return redact_data(report, scrub_secret_tokens=True)
