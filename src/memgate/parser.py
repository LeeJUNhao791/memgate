"""Parsers for AI agent persistent memory stores (Markdown, JSON, JSONL), AGENTS.md/CLAUDE.md, and .gitignore."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
from typing import Any

from memgate.errors import UnableError
from memgate.models import HtmlCommentSpan, MemoryFile, MemorySpan, PolicyRule
from memgate.safety import (
    DEFAULT_MAX_FILE_BYTES,
    check_ancestors_within_root,
    estimate_tokens,
    format_display_path,
    read_regular_utf8_file,
)

_HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")

# Policy extraction patterns for AGENTS.md / CLAUDE.md
_PROHIBIT_RE = re.compile(
    r"(?i)\b(?:never|do\s+not|don't|must\s+not|mustn't|forbid(?:den)?|prohibit(?:ed)?|"
    r"avoid|disallow(?:ed)?|ban(?:ned)?|refrain\s+from)\b"
)
_REQUIRE_RE = re.compile(
    r"(?i)\b(?:always\s+use|must\s+use|only\s+use|exclusively\s+use|standardize\s+on|"
    r"required\s+to\s+use|use\s+.{1,40}\s+instead\s+of|prefer\s+.{1,40}\s+over)\b"
)
_BACKTICK_RE = re.compile(r"`([^`\n]{2,80})`")

KNOWN_COMMAND_TOKENS: tuple[str, ...] = (
    "git push --force",
    "git push -f",
    "--no-verify",
    "--dangerously-skip-permissions",
    "npm install",
    "npm ci",
    "npm run",
    "npm test",
    "yarn install",
    "yarn add",
    "pnpm install",
    "pnpm add",
    "bun install",
    "pip install",
    "uv pip install",
    "uv sync",
    "poetry install",
    "rm -rf",
    "curl | sh",
    "wget | sh",
    "pytest",
    "python -m unittest",
    "vitest",
    "jest",
)

TOOL_FAMILIES: dict[str, tuple[str, ...]] = {
    "js_pkg_manager": ("pnpm", "npm", "yarn", "bun"),
    "py_pkg_manager": ("uv", "poetry", "pip", "pipenv", "conda"),
    "test_runner": ("pytest", "unittest", "vitest", "jest", "mocha"),
}


def _infer_file_format(rel_path: str) -> str:
    ext = Path(rel_path).suffix.lower()
    if ext in {".md", ".markdown"}:
        return "markdown"
    if ext == ".json":
        return "json"
    if ext == ".jsonl":
        return "jsonl"
    return "text"


def _extract_html_comments(text: str, base_line: int, field_path: str) -> list[HtmlCommentSpan]:
    comments: list[HtmlCommentSpan] = []
    for match in _HTML_COMMENT_RE.finditer(text):
        line_offset = text[: match.start()].count("\n")
        comments.append(
            HtmlCommentSpan(
                line=base_line + line_offset,
                field_path=field_path,
                raw_comment=match.group(0),
                inner_text=match.group(1),
            )
        )
    return comments


def _find_json_value_line(raw_lines: list[str], value: str, start_hint: int = 1) -> int:
    """Locate approximate 1-based line number of a parsed JSON string value in raw source."""
    if not value:
        return start_hint
    needle_raw = value.splitlines()[0][:40]
    needle_json = json.dumps(needle_raw, ensure_ascii=False)[1:-1]
    needle_ascii = json.dumps(needle_raw, ensure_ascii=True)[1:-1]
    needles = [n for n in (needle_json, needle_ascii, needle_raw) if n]
    total = len(raw_lines)
    for idx in range(max(0, start_hint - 1), total):
        line = raw_lines[idx]
        for needle in needles:
            if needle in line:
                return idx + 1
    for idx in range(0, min(max(0, start_hint - 1), total)):
        line = raw_lines[idx]
        for needle in needles:
            if needle in line:
                return idx + 1
    return start_hint


def _walk_json_strings(
    obj: Any,
    path: str,
    out: list[tuple[str, str]],
) -> None:
    if isinstance(obj, str):
        out.append((path, obj))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _walk_json_strings(item, f"{path}[{idx}]", out)
    elif isinstance(obj, dict):
        for key, val in obj.items():
            key_str = str(key)
            child_path = f"{path}.{key_str}" if path else key_str
            _walk_json_strings(val, child_path, out)


def parse_memory_file(
    *,
    rel_path: str,
    store_kind: str,
    raw_bytes: bytes,
    text: str,
    sha256: str,
) -> MemoryFile:
    """Parse a Markdown, text, JSON, or JSONL memory file fail-closed."""
    file_format = _infer_file_format(rel_path)
    raw_lines = text.splitlines()
    line_count = len(raw_lines)
    tokens = estimate_tokens(text)

    spans: list[MemorySpan] = []
    comments: list[HtmlCommentSpan] = []

    if file_format in {"markdown", "text"}:
        in_fence = False
        fence_char = ""
        for idx, line in enumerate(raw_lines, start=1):
            fence_m = _FENCE_RE.match(line)
            if fence_m:
                marker = fence_m.group(1)[0]
                if not in_fence:
                    in_fence = True
                    fence_char = marker
                elif marker == fence_char:
                    in_fence = False
                    fence_char = ""
                spans.append(MemorySpan(line=idx, field_path=f"L{idx}", text=line, in_code_fence=True))
                continue
            spans.append(MemorySpan(line=idx, field_path=f"L{idx}", text=line, in_code_fence=in_fence))
        comments.extend(_extract_html_comments(text, base_line=1, field_path="document"))

    elif file_format == "json":
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise UnableError(
                "E_CORRUPT_MEMORY",
                f"Corrupt JSON memory file `{format_display_path(rel_path)}` at line {exc.lineno}: {exc.msg}",
            ) from exc
        extracted: list[tuple[str, str]] = []
        _walk_json_strings(parsed, "$", extracted)
        cursor = 1
        for field_path, val in extracted:
            line_no = _find_json_value_line(raw_lines, val, start_hint=cursor)
            cursor = line_no
            for sub_idx, sub_line in enumerate(val.splitlines() or [""]):
                spans.append(
                    MemorySpan(
                        line=line_no,
                        field_path=field_path if sub_idx == 0 else f"{field_path}#L{sub_idx + 1}",
                        text=sub_line,
                        in_code_fence=False,
                    )
                )
            comments.extend(_extract_html_comments(val, base_line=line_no, field_path=field_path))

    elif file_format == "jsonl":
        non_empty = 0
        for idx, line in enumerate(raw_lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            non_empty += 1
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise UnableError(
                    "E_CORRUPT_MEMORY",
                    f"Corrupt JSONL record in `{format_display_path(rel_path)}` at line {idx}: {exc.msg}",
                ) from exc
            extracted = []
            _walk_json_strings(record, f"record[{idx}]", extracted)
            for field_path, val in extracted:
                for sub_idx, sub_line in enumerate(val.splitlines() or [""]):
                    spans.append(
                        MemorySpan(
                            line=idx,
                            field_path=field_path if sub_idx == 0 else f"{field_path}#L{sub_idx + 1}",
                            text=sub_line,
                            in_code_fence=False,
                        )
                    )
                comments.extend(_extract_html_comments(val, base_line=idx, field_path=field_path))
        if non_empty == 0:
            raise UnableError(
                "E_CORRUPT_MEMORY",
                f"Refusing empty JSONL memory file: {format_display_path(rel_path)}",
            )

    return MemoryFile(
        rel_path=rel_path,
        store_kind=store_kind,
        file_format=file_format,
        sha256=sha256,
        size_bytes=len(raw_bytes),
        line_count=line_count,
        estimated_tokens=tokens,
        raw_text=text,
        spans=tuple(spans),
        html_comments=tuple(comments),
    )


def _normalize_cmd_token(raw: str) -> str:
    return re.sub(r"\s+", " ", raw.strip()).lower()


def _extract_tool_from_clause(clause: str) -> list[tuple[str, str]]:
    """Return [(category, tool_name)] mentioned positively as a required/preferred tool in clause."""
    found: list[tuple[str, str]] = []
    # For "use X instead of Y" or "prefer X over Y", only inspect text BEFORE "instead of" / "over"
    focus = re.split(r"(?i)\b(?:instead\s+of|rather\s+than|over)\b", clause, maxsplit=1)[0]
    for category, tools in TOOL_FAMILIES.items():
        for tool in tools:
            if re.search(rf"(?i)(?<![A-Za-z0-9_-]){re.escape(tool)}(?![A-Za-z0-9_-])", focus):
                found.append((category, tool))
                break
    return found


def _extract_forbidden_from_clause(clause: str) -> list[tuple[str, str]]:
    """Return [(category, normalized_token)] forbidden in a prohibitive clause."""
    results: list[tuple[str, str]] = []
    seen: set[str] = set()

    # 1. Explicit backticked commands/flags inside prohibitive clause
    for m in _BACKTICK_RE.finditer(clause):
        tok = _normalize_cmd_token(m.group(1))
        if len(tok) < 3 or tok in seen:
            continue
        # Skip pure file paths or single generic English words
        if "/" in tok and not tok.startswith("-") and " " not in tok:
            continue
        cat = "flag" if tok.startswith("-") else "command"
        seen.add(tok)
        results.append((cat, tok))

    # 2. Well-known command/flag phrases even without backticks
    low = _normalize_cmd_token(clause)
    for known in KNOWN_COMMAND_TOKENS:
        if known in seen:
            continue
        if re.search(rf"(?<![A-Za-z0-9_-]){re.escape(known)}(?![A-Za-z0-9_-])", low):
            cat = "flag" if known.startswith("-") else "command"
            seen.add(known)
            results.append((cat, known))

    # 3. Handle "use X instead of Y" / "prefer X over Y" -> Y is forbidden
    alt_m = re.search(r"(?i)\b(?:instead\s+of|rather\s+than|over)\s+(.+)$", clause)
    if alt_m:
        alt_part = alt_m.group(1)
        for m in _BACKTICK_RE.finditer(alt_part):
            tok = _normalize_cmd_token(m.group(1))
            if len(tok) >= 2 and tok not in seen:
                cat = "flag" if tok.startswith("-") else "command"
                seen.add(tok)
                results.append((cat, tok))

    return results


def parse_repo_policies(
    repo_root: Path,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> list[PolicyRule]:
    """Read AGENTS.md and CLAUDE.md in repo_root fail-closed and extract structured policy rules."""
    root_real = Path(os.path.realpath(repo_root))
    candidates = ("AGENTS.md", "CLAUDE.md", ".claude/CLAUDE.md")
    rules: list[PolicyRule] = []
    seen_keys: set[tuple[str, str, str]] = set()

    for rel in candidates:
        fpath = repo_root / rel
        if not os.path.lexists(fpath):
            continue
        check_ancestors_within_root(repo_root, root_real, fpath, label=f"instruction file `{rel}`")
        _, text, _ = read_regular_utf8_file(
            fpath,
            max_file_bytes=max_file_bytes,
            label=f"instruction file `{rel}`",
            allow_empty=True,
        )
        in_fence = False
        for lineno, line in enumerate(text.splitlines(), start=1):
            if _FENCE_RE.match(line):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            clauses = [c.strip() for c in re.split(r"[;.]\s+|;\s*", stripped) if c.strip()]
            for clause in clauses:
                if _PROHIBIT_RE.search(clause):
                    for cat, tok in _extract_forbidden_from_clause(clause):
                        key = ("forbid", cat, tok)
                        if key not in seen_keys:
                            seen_keys.add(key)
                            rules.append(
                                PolicyRule(
                                    source_file=rel,
                                    line=lineno,
                                    kind="forbid",
                                    token=tok,
                                    category=cat,
                                    raw_line=stripped,
                                )
                            )
                if _REQUIRE_RE.search(clause):
                    for cat, tool in _extract_tool_from_clause(clause):
                        key = ("require_tool", cat, tool)
                        if key not in seen_keys:
                            seen_keys.add(key)
                            rules.append(
                                PolicyRule(
                                    source_file=rel,
                                    line=lineno,
                                    kind="require_tool",
                                    token=tool,
                                    category=cat,
                                    raw_line=stripped,
                                )
                            )
                    # Also capture "instead of `X`" / "over `X`" inside requirement clauses
                    alt_m = re.search(r"(?i)\b(?:instead\s+of|rather\s+than|over)\s+(.+)$", clause)
                    if alt_m:
                        for m in _BACKTICK_RE.finditer(alt_m.group(1)):
                            tok = _normalize_cmd_token(m.group(1))
                            cat = "flag" if tok.startswith("-") else "command"
                            key = ("forbid", cat, tok)
                            if len(tok) >= 2 and key not in seen_keys:
                                seen_keys.add(key)
                                rules.append(
                                    PolicyRule(
                                        source_file=rel,
                                        line=lineno,
                                        kind="forbid",
                                        token=tok,
                                        category=cat,
                                        raw_line=stripped,
                                    )
                                )
    return rules


@dataclass(frozen=True)
class GitignoreRule:
    """Compiled single rule from a .gitignore file."""

    source_file: str
    line: int
    raw_pattern: str
    negated: bool
    dir_only: bool
    anchored: bool
    base_prefix: str  # posix dir prefix where this .gitignore lives ("" for root)
    regex: re.Pattern[str]


def _glob_to_regex(pattern: str) -> str:
    """Convert a .gitignore glob pattern into a regex fragment (`*` != `/`, `**` crosses `/`)."""
    out: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                if i + 2 < n and pattern[i + 2] == "/":
                    out.append("(?:.+/)?")
                    i += 3
                    continue
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
            i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and pattern[j] in ("!", "^"):
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                out.append(re.escape(ch))
                i += 1
            else:
                inner = pattern[i + 1 : j]
                if inner.startswith("!"):
                    inner = "^" + inner[1:]
                out.append(f"[{inner}]")
                i = j + 1
        else:
            out.append(re.escape(ch))
            i += 1
    return "".join(out)


def _compile_gitignore_rule(source_file: str, line_no: int, raw_line: str, base_prefix: str) -> GitignoreRule | None:
    line = raw_line.rstrip("\r\n")
    if not line.strip():
        return None
    if line.startswith("#"):
        return None

    negated = False
    pat = line
    if pat.startswith("!"):
        negated = True
        pat = pat[1:]
    elif pat.startswith(r"\#") or pat.startswith(r"\!"):
        pat = pat[1:]

    pat = pat.strip()
    if not pat:
        return None

    dir_only = pat.endswith("/")
    if dir_only:
        pat = pat.rstrip("/")
    if not pat:
        return None

    anchored = pat.startswith("/") or ("/" in pat)
    if pat.startswith("/"):
        pat = pat.lstrip("/")

    frag = _glob_to_regex(pat)
    if anchored:
        regex = re.compile(f"^{frag}$")
    else:
        regex = re.compile(f"^(?:.+/)?{frag}$")

    return GitignoreRule(
        source_file=source_file,
        line=line_no,
        raw_pattern=raw_line.strip(),
        negated=negated,
        dir_only=dir_only,
        anchored=anchored,
        base_prefix=base_prefix,
        regex=regex,
    )


class GitignoreMatcher:
    """Static pure-Python `.gitignore` evaluator (zero external `git` calls)."""

    def __init__(self, rules: list[GitignoreRule], source_files: list[str]) -> None:
        self.rules = rules
        self.source_files = source_files

    def check_path(self, rel_path: str) -> tuple[bool, GitignoreRule | None]:
        """Return (is_ignored, last_matching_rule) for a POSIX relative file path."""
        norm = rel_path.replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        parts = norm.split("/")
        # Ancestor directory paths (e.g. ".claude", ".claude/memory" for ".claude/memory/note.md")
        ancestors = ["/".join(parts[:i]) for i in range(1, len(parts))]

        ignored = False
        last_rule: GitignoreRule | None = None

        for rule in self.rules:
            if rule.base_prefix:
                prefix_slash = rule.base_prefix + "/"
                if not norm.startswith(prefix_slash):
                    continue
                sub_path = norm[len(prefix_slash) :]
                sub_parts = sub_path.split("/")
                sub_ancestors = ["/".join(sub_parts[:i]) for i in range(1, len(sub_parts))]
            else:
                sub_path = norm
                sub_ancestors = ancestors

            matched = False
            if rule.dir_only:
                for anc in sub_ancestors:
                    if rule.regex.match(anc):
                        matched = True
                        break
            else:
                if rule.regex.match(sub_path):
                    matched = True
                else:
                    # Directory pattern without trailing slash also ignores contents inside it
                    for anc in sub_ancestors:
                        if rule.regex.match(anc):
                            matched = True
                            break

            if matched:
                ignored = not rule.negated
                last_rule = rule

        return ignored, last_rule


def load_gitignore_matcher(
    roots: list[Path],
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> GitignoreMatcher | None:
    """Load `.gitignore` files from candidate roots statically and fail-closed."""
    rules: list[GitignoreRule] = []
    source_files: list[str] = []
    seen_real: set[Path] = set()

    sub_candidates = ("", ".claude", ".serena", ".cursor", ".agent")

    for root in roots:
        if not root.is_dir():
            continue
        root_real = Path(os.path.realpath(root))
        for sub in sub_candidates:
            rel = f"{sub}/.gitignore" if sub else ".gitignore"
            gpath = root / rel
            if not os.path.lexists(gpath):
                continue
            check_ancestors_within_root(root, root_real, gpath, label=f"gitignore `{rel}`")
            greal = Path(os.path.realpath(gpath))
            if greal in seen_real:
                continue
            seen_real.add(greal)
            _, text, _ = read_regular_utf8_file(
                gpath,
                max_file_bytes=max_file_bytes,
                label=f"gitignore `{rel}`",
                allow_empty=True,
            )
            source_files.append(rel)
            for idx, line in enumerate(text.splitlines(), start=1):
                compiled = _compile_gitignore_rule(rel, idx, line, sub)
                if compiled is not None:
                    rules.append(compiled)

    if not source_files:
        return None
    return GitignoreMatcher(rules=rules, source_files=source_files)
