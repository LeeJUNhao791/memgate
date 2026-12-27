---
name: Bug report
about: Report a reproducible memory parser bug, false positive/negative, or safety issue in memgate
title: "[bug] "
labels: bug
---

## Summary
A concise description of the unexpected behavior.

## Minimal Synthetic Reproduction
Provide a minimal synthetic memory file snippet (no real secrets, private repos, or host user paths) and the exact `memgate` command:

```bash
PYTHONPATH=src python -B -m memgate scan ...
```

## Expected vs Actual Behavior
- **Expected** (including exit code `0` / `1` / `2` and rule IDs `MG101`–`MG402`):
- **Actual**:

## Environment
- OS:
- Python version:
- `memgate --version`:
