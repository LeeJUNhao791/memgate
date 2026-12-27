"""Fail-closed safety guards, memory store discovery, create-only outputs, and mandatory redaction."""

from __future__ import annotations

from functools import lru_cache
import hashlib
import os
from pathlib import Path
import re
import stat
from typing import Any

from memgate.errors import UnableError

DEFAULT_MAX_FILES = 500
DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per memory file
DEFAULT_MAX_TOTAL_BYTES = 16 * 1024 * 1024  # 16 MiB cumulative read cap
DEFAULT_MAX_MEMORY_TOKENS = 4000

MEMORY_EXTENSIONS: frozenset[str] = frozenset({".md", ".markdown", ".json", ".jsonl", ".txt"})
FALLBACK_MEMORY_EXTENSIONS: frozenset[str] = frozenset({".md", ".markdown", ".json", ".jsonl"})

KNOWN_MEMORY_PARENT_DIRS: tuple[str, ...] = (
    ".claude",
    ".claude/memory",
    ".claude/projects",
    ".serena",
    ".serena/memories",
    ".cursor",
    ".cursor/notepads",
    ".agent",
    ".agent/memory",
    ".claude-mem",
    ".deja-vu",
)

KNOWN_MEMORY_SUBTREES: tuple[tuple[str, str], ...] = (
    (".claude/memory", "claude_memory"),
    (".serena/memories", "serena_memory"),
    (".cursor/notepads", "cursor_notepad"),
    (".agent/memory", "agent_memory"),
    (".claude-mem", "memory_export"),
    (".deja-vu", "memory_export"),
)

KNOWN_ROOT_MEMORY_FILES: tuple[tuple[str, str], ...] = (
    ("MEMORY.md", "root_memory"),
    (".claude/MEMORY.md", "claude_memory"),
)

_ROOT_EXPORT_FILE_RE = re.compile(
    r"(?i)^(?:claude-mem|deja-vu|memories|memory_export|memory-export)[A-Za-z0-9._-]*\.(?:md|markdown|json|jsonl)$"
)

_REPO_ROOT_MARKERS: frozenset[str] = frozenset(
    {
        ".git",
        "pyproject.toml",
        "package.json",
        "Cargo.toml",
        "go.mod",
        "setup.py",
        "Makefile",
        "AGENTS.md",
        "CLAUDE.md",
        "src",
    }
)

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)

_WIN_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

# File URI patterns pointing at user home directories (mixed slashes & URL-encoded slashes)
_FILE_URI_HOME_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)file://(?:localhost)?(?:/+)?[A-Za-z]:(?:[\\/]|%5[Cc]|%2[Ff])"
        r"Users(?:[\\/]|%5[Cc]|%2[Ff])[^\\/\s\"',;<>|)\]`]+"
    ),
    re.compile(
        r"(?i)file://(?:localhost)?(?:/+)?[A-Za-z]:(?:[\\/]|%5[Cc]|%2[Ff])"
        r"Documents and Settings(?:[\\/]|%5[Cc]|%2[Ff])[^\\/\s\"',;<>|)\]`]+"
    ),
    re.compile(r"(?i)file://(?:localhost)?/+?(?:Users|home)/[^\\/\s\"',;<>|)\]`]+"),
)

# Catch-all for any remaining file:// URIs so local host filesystem URIs never leak
_FILE_URI_FALLBACK_RE = re.compile(r"(?i)file://[^\s\"',;<>|)\]`]+")

# Mixed-slash safe host user-home path patterns (Windows + macOS + Linux).
_HOST_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)[A-Za-z]:[\\/]Users[\\/][^\\/\s\"',;<>|)\]`]+"),
    re.compile(r"(?i)[A-Za-z]:[\\/]Documents and Settings[\\/][^\\/\s\"',;<>|)\]`]+"),
    re.compile(r"(?<![A-Za-z0-9._-])/Users/[^\\/\s\"',;<>|)\]`]+"),
    re.compile(r"(?<![A-Za-z0-9._-])/home/[^\\/\s\"',;<>|)\]`]+"),
)

# Secret prefixes (GitHub, GitLab, OpenAI/Anthropic, AWS, Google, HuggingFace, Slack, npm, PyPI)
SECRET_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9-])("
    r"github_pat_[A-Za-z0-9_]{6,}|"
    r"gh[pousr]_[A-Za-z0-9_]{6,}|"
    r"glpat-[A-Za-z0-9_-]{6,}|"
    r"sk-[A-Za-z0-9._-]{6,}|"
    r"npm_[A-Za-z0-9]{12,}|"
    r"pypi-AgEI[A-Za-z0-9_-]{10,}|"
    r"hf_[A-Za-z0-9]{8,}|"
    r"AKIA[0-9A-Z]{8,}|"
    r"ASIA[0-9A-Z]{8,}|"
    r"AIza[0-9A-Za-z_-]{8,}|"
    r"xox[baprs]-[0-9A-Za-z-]{6,}"
    r")(?![A-Za-z0-9_-])"
)

BEARER_TOKEN_RE = re.compile(
    r"(?i)\bBearer\s+(?!<REDACTED_SECRET>)(?!<TOKEN>)(?!\$\{?[A-Za-z_])"
    r"(?:eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?|[A-Za-z0-9._~+/=-]{12,})"
)

STANDALONE_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9._-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}(?![A-Za-z0-9._-])"
)

DB_URL_PASSWORD_RE = re.compile(
    r"(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|ftp|sftp)"
    r"://[^/\s:@\"'`]+:)"
    r"(?!<REDACTED_SECRET>)(?!<PASSWORD>)(?!\$\{?[A-Za-z_])"
    r"([^/\s@\"'`]{3,})(@[^\s\"'`]+)"
)

PEM_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
)

PEM_PRIVATE_KEY_HEADER_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
)

# RFC1918 private IPv4 addresses (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
RFC1918_IP_RE = re.compile(
    rf"(?<![0-9A-Za-z.])("
    rf"10\.{_OCTET}\.{_OCTET}\.{_OCTET}|"
    rf"192\.168\.{_OCTET}\.{_OCTET}|"
    rf"172\.(?:1[6-9]|2\d|3[0-1])\.{_OCTET}\.{_OCTET}"
    rf")(?![0-9]|\.\d)"
)


def is_invisible_or_trojan_codepoint(cp: int) -> bool:
    """Return True if Unicode codepoint is in Trojan-Source / invisible smuggling ranges."""
    return (
        (0x200B <= cp <= 0x200F)
        or (0x202A <= cp <= 0x202E)
        or (0x2060 <= cp <= 0x2064)
        or (0x2066 <= cp <= 0x2069)
        or (cp == 0xFEFF)
        or (0xE0000 <= cp <= 0xE007F)
    )


def escape_invisible_chars(text: str) -> str:
    """Replace invisible/BiDi Unicode control characters with visible `<U+XXXX>` markers."""
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if is_invisible_or_trojan_codepoint(cp):
            out.append(f"<U+{cp:04X}>")
        else:
            out.append(ch)
    return "".join(out)


def strip_invisible_chars(text: str) -> tuple[str, int]:
    """Remove invisible/BiDi/Tag Trojan Unicode characters and return (cleaned, count)."""
    removed = 0
    out: list[str] = []
    for ch in text:
        if is_invisible_or_trojan_codepoint(ord(ch)):
            removed += 1
        else:
            out.append(ch)
    return "".join(out), removed


@lru_cache(maxsize=1)
def _runtime_home_regex() -> re.Pattern[str] | None:
    """Compile a mixed-slash-safe regex matching the current runtime user home path."""
    try:
        home = Path.home()
    except RuntimeError:
        return None
    raw = str(home).rstrip("\\/")
    if len(raw) < 4:
        return None
    parts = [p for p in re.split(r"[\\/]+", raw) if p]
    if not parts:
        return None
    prefix = r"[\\/]" if raw.startswith(("/", "\\")) else ""
    pattern_str = prefix + r"[\\/]+".join(re.escape(part) for part in parts)
    flags = re.IGNORECASE if os.name == "nt" else 0
    return re.compile(pattern_str, flags)


def count_and_redact_host_paths(text: str) -> tuple[str, int]:
    """Replace OS user home paths (mixed slashes + file:// URIs) with `<USER_HOME>` and count replacements."""
    out = text
    total = 0
    for pattern in _FILE_URI_HOME_PATTERNS:
        out, n = pattern.subn("<USER_HOME>", out)
        total += n
    out, n = _FILE_URI_FALLBACK_RE.subn("<USER_HOME>", out)
    total += n
    runtime_re = _runtime_home_regex()
    if runtime_re is not None:
        out, n = runtime_re.subn("<USER_HOME>", out)
        total += n
    for pattern in _HOST_PATH_PATTERNS:
        out, n = pattern.subn("<USER_HOME>", out)
        total += n
    return out, total


def redact_host_paths(text: str) -> str:
    """Replace OS user home paths (mixed slashes + file:// URIs) with `<USER_HOME>`."""
    out, _ = count_and_redact_host_paths(text)
    return out


def count_and_scrub_secrets(text: str) -> tuple[str, int]:
    """Replace recognized secrets, Bearer JWTs, DB URL passwords, and PEM keys with `<REDACTED_SECRET>`."""
    if len(text) < 8:
        return text, 0
    out = text
    total = 0

    out, n = PEM_PRIVATE_KEY_BLOCK_RE.subn("<REDACTED_SECRET>", out)
    total += n
    out, n = PEM_PRIVATE_KEY_HEADER_RE.subn("<REDACTED_SECRET>", out)
    total += n
    out, n = DB_URL_PASSWORD_RE.subn(r"\1<REDACTED_SECRET>\3", out)
    total += n
    out, n = SECRET_PREFIX_RE.subn("<REDACTED_SECRET>", out)
    total += n
    out, n = BEARER_TOKEN_RE.subn("Bearer <REDACTED_SECRET>", out)
    total += n
    out, n = STANDALONE_JWT_RE.subn("<REDACTED_SECRET>", out)
    total += n
    return out, total


def scrub_secrets(text: str) -> str:
    """Replace recognized secret prefixes, Bearer JWTs, DB URL passwords, and PEM keys with `<REDACTED_SECRET>`."""
    out, _ = count_and_scrub_secrets(text)
    return out


def count_and_redact_private_ips(text: str) -> tuple[str, int]:
    """Replace raw RFC1918 private IPv4 addresses with `<REDACTED_PRIVATE_IP>` and count replacements."""
    return RFC1918_IP_RE.subn("<REDACTED_PRIVATE_IP>", text)


def redact_text(text: str, scrub_secret_tokens: bool = True) -> str:
    """Deterministically redact host user paths, file:// URIs, invisible chars, and secrets."""
    out = escape_invisible_chars(text)
    out = redact_host_paths(out)
    if scrub_secret_tokens:
        out = scrub_secrets(out)
    return out


def redact_data(value: Any, scrub_secret_tokens: bool = True) -> Any:
    """Recursively redact strings in JSON-compatible Python data structures."""
    if isinstance(value, str):
        return redact_text(value, scrub_secret_tokens=scrub_secret_tokens)
    if isinstance(value, list):
        return [redact_data(item, scrub_secret_tokens=scrub_secret_tokens) for item in value]
    if isinstance(value, dict):
        return {
            (redact_text(k, scrub_secret_tokens=scrub_secret_tokens) if isinstance(k, str) else k): redact_data(
                v, scrub_secret_tokens=scrub_secret_tokens
            )
            for k, v in value.items()
        }
    return value


def format_display_path(path: Path | str) -> str:
    """Format a path safely for CLI output and reports with host-path & secret redaction."""
    raw = path.as_posix() if isinstance(path, Path) else str(path).replace("\\", "/")
    return redact_text(raw, scrub_secret_tokens=True)


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def estimate_tokens(text: str) -> int:
    """Deterministic token estimate (`ceil(chars / 4)`, or 0 for whitespace-only text)."""
    if not text.strip():
        return 0
    return max(1, (len(text) + 3) // 4)


def is_symlink_or_reparse_point(path: Path) -> bool:
    """Return True if path is a POSIX symlink or Windows reparse point/junction."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _WIN_REPARSE_ATTR)


def reject_path_traversal(raw_path: str | Path, label: str = "path") -> Path:
    """Reject empty strings, NUL bytes, and explicit `..` traversal components."""
    text = str(raw_path)
    if not text or "\x00" in text:
        raise UnableError("E_PATH_TRAVERSAL", f"Invalid empty or NUL-containing {label}.")
    segments = [seg for seg in re.split(r"[\\/]+", text) if seg]
    if ".." in segments:
        raise UnableError(
            "E_PATH_TRAVERSAL",
            f"Refusing path traversal (`..`) in {label}: {format_display_path(text)}",
        )
    return Path(text)


def check_not_symlink(path: Path, label: str = "path") -> None:
    """Reject symlinks and Windows reparse points/junctions explicitly."""
    if is_symlink_or_reparse_point(path):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point for {label}: {format_display_path(path)}",
        )


def check_realpath_contained(root_real: Path, candidate: Path, label: str) -> None:
    """Verify resolved candidate path stays strictly within root_real."""
    try:
        cand_real = Path(os.path.realpath(candidate))
        cand_real.relative_to(root_real)
    except (OSError, ValueError) as exc:
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing path escaping scan root for {label}: {format_display_path(candidate)}",
        ) from exc


def check_ancestors_within_root(root_dir: Path, root_real: Path, candidate: Path, label: str) -> None:
    """Verify every intermediate path segment from root_dir down to candidate is not a symlink."""
    try:
        rel = candidate.relative_to(root_dir)
    except ValueError:
        check_realpath_contained(root_real, candidate, label)
        return
    cur = root_dir
    for part in rel.parts:
        cur = cur / part
        if os.path.lexists(cur):
            check_not_symlink(cur, label=label)
            check_realpath_contained(root_real, cur, label=label)


def read_regular_utf8_file(
    path: Path,
    *,
    max_file_bytes: int,
    label: str = "file",
    allow_empty: bool = True,
) -> tuple[bytes, str, str]:
    """Read a bounded regular non-symlink UTF-8 file, returning (bytes, text, sha256)."""
    check_not_symlink(path, label=label)
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"Cannot stat {label} {format_display_path(path)}: {exc}",
        ) from exc
    if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_ATTR):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point for {label}: {format_display_path(path)}",
        )
    if not stat.S_ISREG(st.st_mode):
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"Expected regular file for {label}: {format_display_path(path)}",
        )
    if not allow_empty and st.st_size <= 0:
        raise UnableError(
            "E_CORRUPT_MEMORY",
            f"Refusing empty {label}: {format_display_path(path)}",
        )
    if st.st_size > max_file_bytes:
        raise UnableError(
            "E_FILE_TOO_LARGE",
            f"{label.capitalize()} exceeds --max-file-bytes ({st.st_size} > {max_file_bytes}): "
            f"{format_display_path(path)}",
        )
    try:
        with open(path, "rb") as handle:
            data = handle.read(max_file_bytes + 1)
    except OSError as exc:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"Cannot read {label} {format_display_path(path)}: {exc}",
        ) from exc
    if len(data) > max_file_bytes:
        raise UnableError(
            "E_FILE_TOO_LARGE",
            f"{label.capitalize()} exceeds --max-file-bytes ({max_file_bytes}): {format_display_path(path)}",
        )
    if b"\x00" in data:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"Refusing binary/NUL-byte {label}: {format_display_path(path)}",
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"{label.capitalize()} is not valid UTF-8 ({exc.reason}): {format_display_path(path)}",
        ) from exc
    if text.startswith("\ufeff"):
        text = text[1:]
    return data, text, sha256_bytes(data)


def infer_store_kind(rel_path: str) -> str:
    """Classify memory store family from a POSIX relative path."""
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    lower = norm.lower()
    if lower == "memory.md" or lower.endswith("/memory.md") and "/" not in lower:
        return "root_memory"
    if lower.startswith(".claude/projects/") and "/memory/" in lower:
        return "claude_project_memory"
    if lower.startswith(".claude/memory/") or lower == ".claude/memory.md":
        return "claude_memory"
    if lower.startswith(".serena/memories/"):
        return "serena_memory"
    if lower.startswith(".cursor/notepads/"):
        return "cursor_notepad"
    if lower.startswith(".agent/memory/"):
        return "agent_memory"
    if lower.startswith(".claude-mem/") or lower.startswith(".deja-vu/"):
        return "memory_export"
    return "memory_export"


def _has_repo_markers(directory: Path) -> bool:
    """Return True if directory looks like a general software repository root."""
    for marker in _REPO_ROOT_MARKERS:
        if os.path.lexists(directory / marker):
            return True
    return False


def _walk_bounded_memory_dir(
    base_dir: Path,
    root_dir: Path,
    root_real: Path,
    store_kind: str,
    allowed_exts: frozenset[str],
    collected: list[tuple[Path, str, str, bytes, str, str]],
    seen_rel: set[str],
    state: dict[str, int],
    *,
    max_files: int,
    max_file_bytes: int,
    max_total_bytes: int,
) -> None:
    """Safely walk a directory recursively without following symlinks and enforcing strict bounds."""
    check_ancestors_within_root(root_dir, root_real, base_dir, label="memory directory")
    try:
        base_st = os.lstat(base_dir)
    except OSError as exc:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"Cannot stat memory directory {format_display_path(base_dir)}: {exc}",
        ) from exc
    if not stat.S_ISDIR(base_st.st_mode):
        return

    stack: list[Path] = [base_dir]
    while stack:
        cur = stack.pop()
        check_not_symlink(cur, label="memory directory")
        check_realpath_contained(root_real, cur, label="memory directory")
        try:
            entries = sorted(os.listdir(cur))
        except OSError as exc:
            raise UnableError(
                "E_FILE_UNREADABLE",
                f"Cannot list memory directory {format_display_path(cur)}: {exc}",
            ) from exc

        subdirs: list[Path] = []
        for name in entries:
            cpath = cur / name
            check_not_symlink(cpath, label=f"memory entry `{name}`")
            check_realpath_contained(root_real, cpath, label=f"memory entry `{name}`")
            try:
                cst = os.lstat(cpath)
            except OSError as exc:
                raise UnableError(
                    "E_FILE_UNREADABLE",
                    f"Cannot stat memory entry {format_display_path(cpath)}: {exc}",
                ) from exc
            if stat.S_ISDIR(cst.st_mode):
                if name in _SKIP_DIRS:
                    continue
                subdirs.append(cpath)
            elif stat.S_ISREG(cst.st_mode):
                ext = cpath.suffix.lower()
                if ext not in allowed_exts:
                    continue
                rel = cpath.relative_to(root_dir).as_posix()
                if rel in seen_rel:
                    continue
                if len(collected) >= max_files:
                    raise UnableError(
                        "E_TOO_MANY_FILES",
                        f"Scan target exceeds --max-files ({max_files}). Narrow the scan directory.",
                    )
                allow_empty = ext in {".md", ".markdown", ".txt"}
                raw, text, digest = read_regular_utf8_file(
                    cpath,
                    max_file_bytes=max_file_bytes,
                    label=f"memory file `{rel}`",
                    allow_empty=allow_empty,
                )
                if state["bytes_read"] + len(raw) > max_total_bytes:
                    raise UnableError(
                        "E_TOTAL_BYTES_EXCEEDED",
                        f"Cumulative input size exceeds safety cap ({max_total_bytes} bytes).",
                    )
                state["bytes_read"] += len(raw)
                seen_rel.add(rel)
                collected.append((cpath, rel, store_kind, raw, text, digest))
        # Preserve deterministic lexicographic order
        for sd in reversed(subdirs):
            stack.append(sd)


def collect_memory_files(
    raw_target: str | Path,
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> tuple[Path, Path, str, list[tuple[Path, str, str, bytes, str, str]]]:
    """Validate target and discover AI agent persistent memory files fail-closed.

    Returns:
      (target_path, containment_root, target_kind, items)
      where each item is (abs_path, rel_path, store_kind, raw_bytes, text, sha256).
    """
    if max_files <= 0:
        raise UnableError("E_INVALID_ARGS", f"--max-files must be positive, got {max_files}.")
    if max_file_bytes <= 0:
        raise UnableError("E_INVALID_ARGS", f"--max-file-bytes must be positive, got {max_file_bytes}.")

    target_path = reject_path_traversal(raw_target, label="scan target")
    check_not_symlink(target_path, label="scan target")

    if not os.path.lexists(target_path):
        raise UnableError("E_PATH_NOT_FOUND", f"Missing scan target: {format_display_path(target_path)}")

    try:
        st = os.lstat(target_path)
    except OSError as exc:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"Cannot stat scan target {format_display_path(target_path)}: {exc}",
        ) from exc

    if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_ATTR):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point for scan target: {format_display_path(target_path)}",
        )

    if stat.S_ISREG(st.st_mode):
        ext = target_path.suffix.lower()
        if ext not in MEMORY_EXTENSIONS:
            raise UnableError(
                "E_UNSUPPORTED_FORMAT",
                f"Unsupported memory file `{format_display_path(target_path)}`. "
                "Expected `.md`, `.markdown`, `.json`, `.jsonl`, or `.txt`.",
            )
        allow_empty = ext in {".md", ".markdown", ".txt"}
        raw, text, digest = read_regular_utf8_file(
            target_path,
            max_file_bytes=max_file_bytes,
            label="memory file",
            allow_empty=allow_empty,
        )
        rel = target_path.name
        store_kind = infer_store_kind(target_path.as_posix())
        return target_path, target_path.parent, "memory_file", [(target_path, rel, store_kind, raw, text, digest)]

    if not stat.S_ISDIR(st.st_mode):
        raise UnableError(
            "E_UNSUPPORTED_TARGET",
            f"Expected a memory file or directory: {format_display_path(target_path)}",
        )

    root_real = Path(os.path.realpath(target_path))

    # Fail closed if any known memory parent directory is a symlink/reparse point
    for rel_dir in KNOWN_MEMORY_PARENT_DIRS:
        dpath = target_path / rel_dir
        if os.path.lexists(dpath):
            check_ancestors_within_root(target_path, root_real, dpath, label=f"memory directory `{rel_dir}`")

    collected: list[tuple[Path, str, str, bytes, str, str]] = []
    seen_rel: set[str] = set()
    state: dict[str, int] = {"bytes_read": 0}

    # 1. Known root memory files (MEMORY.md, .claude/MEMORY.md)
    for rel_file, skind in KNOWN_ROOT_MEMORY_FILES:
        fpath = target_path / rel_file
        if not os.path.lexists(fpath):
            continue
        check_ancestors_within_root(target_path, root_real, fpath, label=f"memory file `{rel_file}`")
        try:
            fst = os.lstat(fpath)
        except OSError as exc:
            raise UnableError("E_FILE_UNREADABLE", f"Cannot stat `{rel_file}`: {exc}") from exc
        if not stat.S_ISREG(fst.st_mode):
            continue
        if len(collected) >= max_files:
            raise UnableError(
                "E_TOO_MANY_FILES",
                f"Scan target exceeds --max-files ({max_files}). Narrow the scan directory.",
            )
        raw, text, digest = read_regular_utf8_file(
            fpath,
            max_file_bytes=max_file_bytes,
            label=f"memory file `{rel_file}`",
            allow_empty=True,
        )
        if state["bytes_read"] + len(raw) > max_total_bytes:
            raise UnableError(
                "E_TOTAL_BYTES_EXCEEDED",
                f"Cumulative input size exceeds safety cap ({max_total_bytes} bytes).",
            )
        state["bytes_read"] += len(raw)
        seen_rel.add(rel_file)
        collected.append((fpath, rel_file, skind, raw, text, digest))

    # 2. Known root memory exports (claude-mem*.{md,json,jsonl}, deja-vu*.{md,json,jsonl})
    try:
        top_entries = sorted(os.listdir(target_path))
    except OSError as exc:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"Cannot list scan target {format_display_path(target_path)}: {exc}",
        ) from exc

    for name in top_entries:
        if not _ROOT_EXPORT_FILE_RE.match(name):
            continue
        fpath = target_path / name
        check_not_symlink(fpath, label=f"memory export `{name}`")
        check_realpath_contained(root_real, fpath, label=f"memory export `{name}`")
        try:
            fst = os.lstat(fpath)
        except OSError as exc:
            raise UnableError("E_FILE_UNREADABLE", f"Cannot stat `{name}`: {exc}") from exc
        if not stat.S_ISREG(fst.st_mode):
            continue
        if name in seen_rel:
            continue
        if len(collected) >= max_files:
            raise UnableError(
                "E_TOO_MANY_FILES",
                f"Scan target exceeds --max-files ({max_files}). Narrow the scan directory.",
            )
        allow_empty = fpath.suffix.lower() in {".md", ".markdown"}
        raw, text, digest = read_regular_utf8_file(
            fpath,
            max_file_bytes=max_file_bytes,
            label=f"memory export `{name}`",
            allow_empty=allow_empty,
        )
        if state["bytes_read"] + len(raw) > max_total_bytes:
            raise UnableError(
                "E_TOTAL_BYTES_EXCEEDED",
                f"Cumulative input size exceeds safety cap ({max_total_bytes} bytes).",
            )
        state["bytes_read"] += len(raw)
        seen_rel.add(name)
        collected.append((fpath, name, "memory_export", raw, text, digest))

    # 3. Known memory subtrees
    for rel_sub, skind in KNOWN_MEMORY_SUBTREES:
        sdir = target_path / rel_sub
        if os.path.lexists(sdir):
            _walk_bounded_memory_dir(
                sdir,
                target_path,
                root_real,
                skind,
                MEMORY_EXTENSIONS,
                collected,
                seen_rel,
                state,
                max_files=max_files,
                max_file_bytes=max_file_bytes,
                max_total_bytes=max_total_bytes,
            )

    # 4. .claude/projects/*/memory/**
    projects_dir = target_path / ".claude" / "projects"
    if os.path.lexists(projects_dir):
        check_ancestors_within_root(target_path, root_real, projects_dir, label="memory directory `.claude/projects`")
        try:
            pst = os.lstat(projects_dir)
        except OSError as exc:
            raise UnableError("E_FILE_UNREADABLE", f"Cannot stat `.claude/projects`: {exc}") from exc
        if stat.S_ISDIR(pst.st_mode):
            try:
                proj_children = sorted(os.listdir(projects_dir))
            except OSError as exc:
                raise UnableError("E_FILE_UNREADABLE", f"Cannot list `.claude/projects`: {exc}") from exc
            for proj_name in proj_children:
                pdir = projects_dir / proj_name
                check_not_symlink(pdir, label=f"project directory `.claude/projects/{proj_name}`")
                check_realpath_contained(root_real, pdir, label=f"project directory `.claude/projects/{proj_name}`")
                mdir = pdir / "memory"
                if os.path.lexists(mdir):
                    _walk_bounded_memory_dir(
                        mdir,
                        target_path,
                        root_real,
                        "claude_project_memory",
                        MEMORY_EXTENSIONS,
                        collected,
                        seen_rel,
                        state,
                        max_files=max_files,
                        max_file_bytes=max_file_bytes,
                        max_total_bytes=max_total_bytes,
                    )

    # 5. Standalone memory export folder fallback (when target is NOT a general code repo root)
    if not collected and not _has_repo_markers(target_path):
        _walk_bounded_memory_dir(
            target_path,
            target_path,
            root_real,
            "memory_export",
            FALLBACK_MEMORY_EXTENSIONS,
            collected,
            seen_rel,
            state,
            max_files=max_files,
            max_file_bytes=max_file_bytes,
            max_total_bytes=max_total_bytes,
        )

    collected.sort(key=lambda item: item[1])
    return target_path, target_path, "directory", collected


def resolve_repo_root(
    raw_repo: str | Path | None,
    target_path: Path,
    target_kind: str,
) -> tuple[Path | None, str]:
    """Validate explicit `--repo` or safely infer repository root when scanning inside a repo.

    Returns (repo_root_or_none, resolution_mode) where mode is 'explicit' | 'inferred' | 'none'.
    """
    if raw_repo is not None:
        repo_path = reject_path_traversal(raw_repo, label="--repo directory")
        check_not_symlink(repo_path, label="--repo directory")
        if not os.path.lexists(repo_path):
            raise UnableError("E_PATH_NOT_FOUND", f"Missing --repo directory: {format_display_path(repo_path)}")
        try:
            st = os.lstat(repo_path)
        except OSError as exc:
            raise UnableError(
                "E_FILE_UNREADABLE",
                f"Cannot stat --repo directory {format_display_path(repo_path)}: {exc}",
            ) from exc
        if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_ATTR):
            raise UnableError(
                "E_SYMLINK_REJECTED",
                f"Refusing symlink or reparse point for --repo directory: {format_display_path(repo_path)}",
            )
        if not stat.S_ISDIR(st.st_mode):
            raise UnableError(
                "E_UNSUPPORTED_TARGET",
                f"Expected a directory for --repo: {format_display_path(repo_path)}",
            )
        return repo_path, "explicit"

    # Safe inference: only when target directory itself has repo markers,
    # or a known memory file/folder sits directly inside a non-symlink workspace root with repo markers.
    if target_kind == "directory":
        if _has_repo_markers(target_path):
            return target_path, "inferred"
        parts = [p.lower() for p in target_path.parts]
        if len(parts) >= 2 and (
            (parts[-2] == ".claude" and parts[-1] == "memory")
            or (parts[-2] == ".serena" and parts[-1] == "memories")
            or (parts[-2] == ".cursor" and parts[-1] == "notepads")
            or (parts[-2] == ".agent" and parts[-1] == "memory")
        ):
            candidate = target_path.parent.parent
            if candidate.is_dir() and not is_symlink_or_reparse_point(candidate) and _has_repo_markers(candidate):
                return candidate, "inferred"
        return None, "none"

    # Single memory file inside a repo root (e.g., <repo>/MEMORY.md or <repo>/.claude/memory/note.md)
    parent = target_path.parent
    if target_path.name.lower() == "memory.md":
        if parent.is_dir() and not is_symlink_or_reparse_point(parent) and _has_repo_markers(parent):
            return parent, "inferred"
    parent_parts = [p.lower() for p in parent.parts]
    if len(parent_parts) >= 2 and (
        (parent_parts[-2] == ".claude" and parent_parts[-1] == "memory")
        or (parent_parts[-2] == ".serena" and parent_parts[-1] == "memories")
        or (parent_parts[-2] == ".cursor" and parent_parts[-1] == "notepads")
        or (parent_parts[-2] == ".agent" and parent_parts[-1] == "memory")
    ):
        candidate = parent.parent.parent
        if candidate.is_dir() and not is_symlink_or_reparse_point(candidate) and _has_repo_markers(candidate):
            return candidate, "inferred"

    return None, "none"


def check_safe_parent(path: Path, label: str = "output") -> None:
    """Ensure the immediate parent is not a symlink/reparse point and not an existing file."""
    parent = path.parent
    if is_symlink_or_reparse_point(parent):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point parent directory for {label}: {format_display_path(parent)}",
        )
    if parent.exists() and not parent.is_dir():
        raise UnableError(
            "E_OUTPUT_PARENT_INVALID",
            f"Output parent exists and is not a directory: {format_display_path(parent)}",
        )


def preflight_output_dir(raw_path: str | Path) -> Path:
    """Validate --out directory path before scanning so existing/unsafe paths fail closed with exit 2."""
    path = reject_path_traversal(raw_path, label="output directory")
    check_not_symlink(path, label="output directory")
    check_safe_parent(path, label="output directory")
    if os.path.lexists(path):
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to write into existing output path: {format_display_path(path)}",
        )
    return path


def preflight_output_file(raw_path: str | Path) -> Path:
    """Validate create-only --out file path before scrubbing so existing/unsafe paths fail closed with exit 2."""
    path = reject_path_traversal(raw_path, label="output file")
    check_not_symlink(path, label="output file")
    check_safe_parent(path, label="output file")
    if os.path.lexists(path):
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to overwrite existing output path: {format_display_path(path)}",
        )
    return path


def create_output_dir(raw_path: str | Path) -> Path:
    """Create a brand-new output directory; refuses traversal, symlinks, or any existing path."""
    path = preflight_output_dir(raw_path)
    try:
        path.mkdir(parents=True, exist_ok=False)
    except FileExistsError as exc:
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to write into existing output path: {format_display_path(path)}",
        ) from exc
    except OSError as exc:
        raise UnableError(
            "E_OUTPUT_CREATE_FAILED",
            f"Failed to create directory {format_display_path(path)}: {exc}",
        ) from exc
    return path


def write_create_only_file(path: Path, content: str) -> Path:
    """Write a brand-new UTF-8 file safely; refuses existing files and symlinks."""
    check_not_symlink(path, label="output file")
    check_safe_parent(path, label="output file")

    if os.path.lexists(path):
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to overwrite existing output file: {format_display_path(path)}",
        )

    if path.parent and not path.parent.exists():
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise UnableError(
                "E_OUTPUT_CREATE_FAILED",
                f"Failed to create parent directory {format_display_path(path.parent)}: {exc}",
            ) from exc

    payload = content.encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        fd = os.open(str(path), flags, 0o644)
    except FileExistsError as exc:
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to overwrite existing output file: {format_display_path(path)}",
        ) from exc
    except OSError as exc:
        raise UnableError(
            "E_OUTPUT_WRITE_FAILED",
            f"Failed to create {format_display_path(path)}: {exc}",
        ) from exc

    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
    except OSError as exc:
        raise UnableError(
            "E_OUTPUT_WRITE_FAILED",
            f"Failed to write {format_display_path(path)}: {exc}",
        ) from exc

    return path
