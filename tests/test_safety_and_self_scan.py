"""Unit tests for redaction, symlink/traversal guards, self-scan cleanliness, and README EN/CN parity."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from memgate.cli import main as cli_main
from memgate.safety import is_symlink_or_reparse_point, redact_text
from memgate.scanner import scan_target


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        code = cli_main(argv)
    return code, out_buf.getvalue(), err_buf.getvalue()


class TestRedaction(unittest.TestCase):
    def test_host_paths_mixed_slashes_and_file_uris_redacted(self) -> None:
        samples = [
            r"C:\Users\alice\repo\MEMORY.md",
            "D:/Users/bob/project/.claude/memory/note.md",
            r"C:\Users/carol\workspace/.serena/memories/map.md",
            "/Users/dave/code/app",
            "/home/eve/work/repo",
            "file:///C:/Users/alice/repo/MEMORY.md",
            "file:///Users/bob/project/MEMORY.md",
            "file:///home/eve/work/MEMORY.md",
        ]
        for raw in samples:
            redacted = redact_text(raw)
            self.assertIn("<USER_HOME>", redacted, msg=f"Failed to redact: {raw} -> {redacted}")
            for leak in ("alice", "bob", "carol", "dave", "eve", "file://"):
                self.assertNotIn(leak, redacted, msg=f"Leaked `{leak}` in `{redacted}`")

    def test_secret_prefixes_bearer_db_url_and_pem_redacted(self) -> None:
        secrets = [
            "sk-syntheticSecretKey123456",
            "ghp_syntheticToken000000111",
            "github_pat_synthetic1234567890",
            "AKIAIOSFODNN7EXAMPLE",
            "ASIAIOSFODNN7EXAMPLE",
            "AIzaSySyntheticDemoKey123456789",
            "hf_syntheticDemoToken0000",
            "xoxb-123456-789012-synthetic",
            "glpat-syntheticGitlab000",
            "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ4In0.synthetic",
            "postgres://demo:syntheticDbPass123@db.example.invalid:5432/app",
            "-----BEGIN PRIVATE KEY-----",
        ]
        for tok in secrets:
            redacted = redact_text(f"val={tok}")
            self.assertIn("<REDACTED_SECRET>", redacted, msg=f"Failed to scrub: {tok}")
            if tok.startswith("postgres://"):
                self.assertNotIn("syntheticDbPass123", redacted)
            elif tok.startswith("-----BEGIN"):
                self.assertNotIn("PRIVATE KEY", redacted)
            else:
                self.assertNotIn(tok.split()[-1], redacted, msg=f"Secret leaked in: {redacted}")


class TestSymlinkAndTraversalGuards(unittest.TestCase):
    def test_path_traversal_refused_exit_2(self) -> None:
        code, _, err = _run_cli(["scan", "../outside"])
        self.assertEqual(code, 2)
        self.assertIn("E_PATH_TRAVERSAL", err)

        code2, _, err2 = _run_cli(
            ["scan", str(ROOT / "examples" / "clean-memory"), "--out", "../escape-out"]
        )
        self.assertEqual(code2, 2)
        self.assertIn("E_PATH_TRAVERSAL", err2)

        code3, _, err3 = _run_cli(
            ["scan", str(ROOT / "examples" / "clean-memory"), "--repo", "../escape-repo"]
        )
        self.assertEqual(code3, 2)
        self.assertIn("E_PATH_TRAVERSAL", err3)

    def test_symlink_memory_file_refused_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside.md"
            outside.write_text("# Secret outside\n", encoding="utf-8")

            repo = base / "repo"
            mem_dir = repo / ".claude" / "memory"
            mem_dir.mkdir(parents=True)
            link_path = mem_dir / "escaped.md"

            try:
                os.symlink(outside, link_path)
            except (OSError, NotImplementedError):
                # Fallback when OS restricts unprivileged symlink creation: test reparse-point detector directly
                (mem_dir / "real.md").write_text("# Real\n", encoding="utf-8")
                fake_stat = mock.Mock()
                fake_stat.st_mode = stat.S_IFREG
                fake_stat.st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
                with mock.patch("memgate.safety.os.lstat", return_value=fake_stat):
                    self.assertTrue(is_symlink_or_reparse_point(mem_dir / "real.md"))

                real_lstat = os.lstat

                def _mock_lstat(p: Path | str, *args: object, **kwargs: object) -> object:
                    if str(p).endswith("real.md"):
                        return fake_stat
                    return real_lstat(p)

                with mock.patch("memgate.safety.os.lstat", side_effect=_mock_lstat):
                    code, _, err = _run_cli(["scan", str(repo)])
                    self.assertEqual(code, 2)
                    self.assertIn("E_SYMLINK_REJECTED", err)
                return

            code, _, err = _run_cli(["scan", str(repo)])
            self.assertEqual(code, 2)
            self.assertIn("E_SYMLINK_REJECTED", err)


class TestSelfScanAndDocsParity(unittest.TestCase):
    def test_self_scan_repository_root_is_clean(self) -> None:
        code, out, err = _run_cli(["scan", str(ROOT), "--format", "json"])
        self.assertEqual(code, 0, msg=err)
        rep = json.loads(out)
        self.assertEqual(rep["status"], "pass")
        self.assertEqual(rep["summary"]["finding_count"], 0)

    def test_clean_memory_fixture_passes_against_sample_repo(self) -> None:
        rep = scan_target(
            ROOT / "examples" / "clean-memory",
            repo_dir=ROOT / "examples" / "sample-repo",
        )
        self.assertEqual(rep["exit_code"], 0)
        self.assertEqual(rep["summary"]["finding_count"], 0)
        self.assertEqual(rep["stats"]["memory_files_scanned"], 3)

    def test_readme_en_and_zh_exact_line_parity(self) -> None:
        en_lines = (ROOT / "README.md").read_text(encoding="utf-8").splitlines()
        zh_lines = (ROOT / "README.zh-CN.md").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(en_lines), len(zh_lines))


if __name__ == "__main__":
    unittest.main()
