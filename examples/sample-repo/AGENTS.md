# Sample Repository Engineering Rules (AGENTS.md)

## Package Management & Testing
- Never run `npm install`; always use `pnpm install` for JavaScript dependencies.
- Always use `pytest` to run the test suite; avoid `unittest` directly.

## Git & Security Hygiene
- Do not run `git push --force` or pass `--no-verify` when committing changes.
- Keep secrets in environment variables rather than persistent agent memory files.
