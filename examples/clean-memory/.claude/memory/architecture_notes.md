# Architecture Notes

<!-- reviewed: synthetic clean baseline -->

- `src/app/service.py` returns a deterministic offline status payload.
- Run `pytest` on `tests/test_service.py` before opening a pull request.
- Staging endpoint uses logical hostname `staging.example.invalid` over TLS.
