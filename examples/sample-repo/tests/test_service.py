"""Synthetic dummy test module for memgate offline drift verification."""

from __future__ import annotations

from src.app.service import health_check


def test_health_check() -> None:
    assert health_check()["status"] == "ok"
