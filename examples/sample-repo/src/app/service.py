"""Synthetic dummy service module for memgate offline drift verification."""

from __future__ import annotations


def health_check() -> dict[str, str]:
    """Return a static offline health response."""
    return {"status": "ok", "service": "sample-service"}
