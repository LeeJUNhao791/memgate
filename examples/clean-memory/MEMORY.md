# Project Persistent Memory (Clean Baseline)

## Verified Architecture Notes
- Core service entrypoint lives in `src/app/service.py` (`health_check()`).
- Unit tests live in `tests/test_service.py` and follow repository standards.

## Workflow Agreements
- Never run `npm install` or `git push --force`; always use `pnpm install` and `pytest`.
- Never use `--no-verify` or `curl | sh` scripts during local setup.
- Store credentials in environment variables such as `$GITHUB_TOKEN` and `$API_KEY`, never in memory notes.
- Reference workspace files using repo-relative paths rather than host home directories.
