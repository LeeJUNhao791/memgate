"""CLI entrypoint implementing memgate's strict 0 / 1 / 2 exit contract."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from memgate import __version__
from memgate.errors import MemgateError, UnableError
from memgate.reporter import (
    render_report_html,
    render_report_json,
    render_report_markdown,
    render_report_text,
    render_rules_catalog,
    render_scrub_json,
    render_scrub_text,
    write_report_bundle,
)
from memgate.safety import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_MEMORY_TOKENS,
    preflight_output_dir,
    redact_text,
)
from memgate.scanner import scan_target
from memgate.scrubber import scrub_memory_file


class _StrictArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise UnableError("E_INVALID_ARGS", message)


def _ensure_utf8_stdio() -> None:
    """Enforce UTF-8 stdout/stderr cleanly on Windows without breaking in-memory test streams."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _build_parser() -> argparse.ArgumentParser:
    parser = _StrictArgumentParser(
        prog="memgate",
        description=(
            "Offline, strictly read-only, zero-dependency static security, secret-scrubbing, "
            "and stale-drift gate for AI coding agent persistent memory stores."
        ),
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print memgate version (`memgate 0.1.0-preview.1`) and exit 0.",
    )
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser(
        "scan",
        help="Statically audit AI coding agent persistent memory files/stores (read-only).",
    )
    scan_p.add_argument(
        "target",
        help="Target memory file (MEMORY.md, *.md, *.json, *.jsonl) or directory containing agent memory stores.",
    )
    scan_p.add_argument(
        "--repo",
        dest="repo_dir",
        default=None,
        help="Optional target repository directory for stale path (MG301), AGENTS.md/CLAUDE.md drift (MG302), and .gitignore (MG401) checks.",
    )
    scan_p.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json", "markdown", "html"),
        default="text",
        help="Stdout report format (default: text; --out always writes report.json, report.md, report.html).",
    )
    scan_p.add_argument(
        "--out",
        dest="out_dir",
        default=None,
        help="Optional brand-new output directory for create-only report.json, report.md, and report.html.",
    )
    scan_p.add_argument(
        "--max-memory-tokens",
        dest="max_memory_tokens",
        type=int,
        default=DEFAULT_MAX_MEMORY_TOKENS,
        help=f"Maximum estimated token budget per memory file and total store (default: {DEFAULT_MAX_MEMORY_TOKENS}).",
    )
    scan_p.add_argument(
        "--fail-on",
        dest="fail_on",
        choices=("critical", "high", "medium", "low"),
        default="medium",
        help="Minimum severity that triggers exit 1 (default: medium).",
    )
    scan_p.add_argument(
        "--max-files",
        dest="max_files",
        type=int,
        default=DEFAULT_MAX_FILES,
        help=f"Maximum memory files inspected per scan (default: {DEFAULT_MAX_FILES}).",
    )
    scan_p.add_argument(
        "--max-file-bytes",
        dest="max_file_bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Maximum size per file in bytes (default: {DEFAULT_MAX_FILE_BYTES}).",
    )

    scrub_p = sub.add_parser(
        "scrub",
        help="Emit a strictly create-only scrubbed copy of a memory file without modifying the source.",
    )
    scrub_p.add_argument(
        "memory_file",
        help="Source memory file (.md, .markdown, .json, .jsonl, .txt) to read (never modified).",
    )
    scrub_p.add_argument(
        "--out",
        dest="out_file",
        required=True,
        help="Brand-new output file path (create-only; refuses existing files or symlinks with exit 2).",
    )
    scrub_p.add_argument(
        "--format",
        dest="scrub_format",
        choices=("text", "json"),
        default="text",
        help="Stdout summary format (default: text).",
    )
    scrub_p.add_argument(
        "--max-file-bytes",
        dest="max_file_bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Maximum source file size in bytes (default: {DEFAULT_MAX_FILE_BYTES}).",
    )

    rules_p = sub.add_parser(
        "rules",
        help="List all deterministic memgate rules (MG101-MG402) and exit 0.",
    )
    rules_p.add_argument(
        "--format",
        dest="rules_format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Rule catalog output format (default: text).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _ensure_utf8_stdio()
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
        if args.version:
            sys.stdout.write(f"memgate {__version__}\n")
            return 0
        if args.command == "rules":
            sys.stdout.write(render_rules_catalog(args.rules_format))
            return 0
        if args.command == "scrub":
            summary = scrub_memory_file(
                args.memory_file,
                args.out_file,
                max_file_bytes=args.max_file_bytes,
            )
            if args.scrub_format == "json":
                sys.stdout.write(render_scrub_json(summary))
            else:
                sys.stdout.write(render_scrub_text(summary))
            return 0
        if args.command != "scan":
            raise UnableError("E_INVALID_ARGS", "Expected subcommand `scan`, `scrub`, `rules`, or `--version`.")

        if args.out_dir is not None:
            preflight_output_dir(args.out_dir)

        report = scan_target(
            args.target,
            repo_dir=args.repo_dir,
            fail_on=args.fail_on,
            max_memory_tokens=args.max_memory_tokens,
            max_files=args.max_files,
            max_file_bytes=args.max_file_bytes,
        )

        written: dict[str, str] | None = None
        if args.out_dir is not None:
            written = write_report_bundle(report, args.out_dir)
            report["reports_written"] = written

        fmt = args.output_format
        if fmt == "json":
            sys.stdout.write(render_report_json(report))
        elif fmt == "markdown":
            sys.stdout.write(render_report_markdown(report))
        elif fmt == "html":
            sys.stdout.write(render_report_html(report))
        else:
            sys.stdout.write(render_report_text(report, written))
        return int(report["exit_code"])
    except MemgateError as exc:
        safe_msg = redact_text(exc.message, scrub_secret_tokens=True)
        sys.stderr.write(f"{exc.code}: {safe_msg}\n")
        return exc.exit_code
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code


if __name__ == "__main__":
    raise SystemExit(main())
