# Testing

`.venv/Scripts/python -m pytest` (141 tests. The Claude Code hook is covered by `tests/test_hook.py`; the library tests cover: token/attenuation, expiry, revocation, budgets, traversal,
risk tighten-only (Hypothesis), audit tamper detection (Hypothesis), harness sanity, composite-risk monotonicity).
Lint: `.venv/Scripts/python -m ruff check src tests`. Benchmarks: `python -m agentguard.bench`, `python -m agentguard.study`.
Approvals/identity are covered by unit, Hypothesis and integration tests, including an 8-thread approval consume. Not covered: a gateway, concurrency of counters, fuzzing beyond Hypothesis, real-agent runs.
