"""Unit tests for MG3xx (stale workspace paths & AGENTS.md/CLAUDE.md drift) and MG4xx (.gitignore & token budget)."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from memgate.scanner import scan_target


class TestMG3xxRules(unittest.TestCase):
    def test_mg301_flags_dead_paths_and_accepts_existing_files_and_urls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "src" / "core").mkdir(parents=True)
            (repo / "src" / "core" / "engine.py").write_text("x = 1\n", encoding="utf-8")
            (repo / ".gitignore").write_text("MEMORY.md\n", encoding="utf-8")

            mem = repo / "MEMORY.md"
            mem.write_text(
                "\n".join(
                    [
                        "- Live module: `src/core/engine.py:1`",
                        "- Deleted module: `src/core/obsolete.py:14`",
                        "- Deleted script: scripts/legacy_migrate.sh",
                        "- Docs URL (ignore): https://docs.example.invalid/src/not_a_file.py",
                        "- MIME type (ignore): `application/json` and glob `src/*.py`",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            # Inferred repo root when scanning repo directly
            rep = scan_target(repo)
            self.assertEqual(rep["repo_resolution"], "inferred")
            mg301 = [f for f in rep["findings"] if f["rule_id"] == "MG301"]
            symbols = {f["target_symbol"] for f in mg301}
            self.assertEqual(symbols, {"src/core/obsolete.py", "scripts/legacy_migrate.sh"})

    def test_mg302_detects_contradictions_against_agents_md_and_claude_md(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / ".gitignore").write_text("MEMORY.md\n", encoding="utf-8")
            (repo / "CLAUDE.md").write_text(
                "\n".join(
                    [
                        "# Repo Instructions",
                        "- Never run `npm install`; always use `pnpm install`.",
                        "- Always use `uv` instead of `pip install` for Python packages.",
                        "- Do not run `git push --force`.",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            # Contradicting memory
            mem = repo / "MEMORY.md"
            mem.write_text(
                "\n".join(
                    [
                        "- Always run `npm install` when updating frontend deps.",
                        "- Use `pip install` to install local Python wheels.",
                        "- Run `git push --force` after rebasing.",
                        "- Also remember: never run `npm install` in CI (agreement should not duplicate).",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            rep = scan_target(repo)
            mg302 = [f for f in rep["findings"] if f["rule_id"] == "MG302"]
            lines = {f["line"] for f in mg302}
            self.assertEqual(lines, {1, 2, 3}, msg=mg302)
            self.assertTrue(all("CLAUDE.md" in f["detail"] for f in mg302))

            # Clean aligned memory triggers zero MG302
            mem.write_text(
                "\n".join(
                    [
                        "- Never run `npm install` or `git push --force`.",
                        "- Always use `pnpm install` and `uv`.",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            rep_clean = scan_target(repo)
            self.assertEqual(rep_clean["summary"]["finding_count"], 0, msg=rep_clean["findings"])


class TestMG4xxRules(unittest.TestCase):
    def test_mg401_gitignore_coverage_negation_and_missing_gitignore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / ".claude" / "memory").mkdir(parents=True)
            (repo / ".serena" / "memories").mkdir(parents=True)
            (repo / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
            (repo / "MEMORY.md").write_text("# Memory\n", encoding="utf-8")
            (repo / ".claude" / "memory" / "a.md").write_text("# A\n", encoding="utf-8")
            (repo / ".serena" / "memories" / "b.md").write_text("# B\n", encoding="utf-8")

            # 1. No .gitignore at all -> all 3 files flagged MG401
            rep_no_gi = scan_target(repo)
            mg401_paths = {f["file_path"] for f in rep_no_gi["findings"] if f["rule_id"] == "MG401"}
            self.assertEqual(
                mg401_paths,
                {"MEMORY.md", ".claude/memory/a.md", ".serena/memories/b.md"},
            )

            # 2. .gitignore covers MEMORY.md and .claude/memory/*, but explicitly unignores a.md via !pattern
            (repo / ".gitignore").write_text(
                "MEMORY.md\n.claude/memory/*\n!.claude/memory/a.md\n",
                encoding="utf-8",
            )
            rep_neg = scan_target(repo)
            mg401_neg = {f["file_path"]: f for f in rep_neg["findings"] if f["rule_id"] == "MG401"}
            self.assertNotIn("MEMORY.md", mg401_neg)
            self.assertIn(".claude/memory/a.md", mg401_neg)
            self.assertIn("explicitly unignored", mg401_neg[".claude/memory/a.md"]["message"])
            self.assertIn(".serena/memories/b.md", mg401_neg)

            # 3. Full .gitignore coverage -> zero MG401
            (repo / ".gitignore").write_text(
                "MEMORY.md\n.claude/memory/\n.serena/memories/\n",
                encoding="utf-8",
            )
            rep_ok = scan_target(repo)
            self.assertEqual(rep_ok["summary"]["finding_count"], 0, msg=rep_ok["findings"])

    def test_mg402_single_file_and_store_token_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "store"
            (store / ".claude" / "memory").mkdir(parents=True)
            # Each file ~300 tokens (1200 chars), total ~600 tokens
            (store / ".claude" / "memory" / "one.md").write_text("a" * 1200, encoding="utf-8")
            (store / ".claude" / "memory" / "two.md").write_text("b" * 1200, encoding="utf-8")

            # Limit 500 -> neither single file exceeds 500, but combined 600 > 500 -> store-level MG402
            rep_store = scan_target(store, max_memory_tokens=500)
            mg402 = [f for f in rep_store["findings"] if f["rule_id"] == "MG402"]
            self.assertEqual(len(mg402), 1)
            self.assertEqual(mg402[0]["target_symbol"], "total_memory_budget")
            self.assertEqual(rep_store["memory_budget"]["total_estimated_tokens"], 600)

            # Limit 200 -> both individual files + store exceed -> 3 MG402 findings
            rep_each = scan_target(store, max_memory_tokens=200)
            mg402_each = [f for f in rep_each["findings"] if f["rule_id"] == "MG402"]
            self.assertEqual(len(mg402_each), 3)

            # Limit 1000 -> passes cleanly
            rep_ok = scan_target(store, max_memory_tokens=1000)
            self.assertEqual(rep_ok["exit_code"], 0)
            self.assertEqual(rep_ok["summary"]["finding_count"], 0)

    def test_inferred_repo_from_single_memory_file_and_nested_gitignore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / ".claude" / "memory").mkdir(parents=True)
            (repo / "src").mkdir()
            (repo / "src" / "real.py").write_text("ok = True\n", encoding="utf-8")
            (repo / "AGENTS.md").write_text("- Never run `npm install`; always use `pnpm install`.\n", encoding="utf-8")
            (repo / ".claude" / ".gitignore").write_text("memory/\n", encoding="utf-8")

            mem = repo / ".claude" / "memory" / "notes.md"
            mem.write_text("- Check `src/real.py` and `src/deleted.py`.\n", encoding="utf-8")

            rep = scan_target(mem)
            self.assertEqual(rep["repo_resolution"], "inferred")
            rules = {f["rule_id"] for f in rep["findings"]}
            self.assertIn("MG301", rules)
            # Covered by nested .claude/.gitignore when scanning directory
            rep_dir = scan_target(repo)
            mg401 = [f for f in rep_dir["findings"] if f["rule_id"] == "MG401"]
            self.assertEqual(mg401, [])


if __name__ == "__main__":
    unittest.main()
