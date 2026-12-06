# Testing

`.venv/Scripts/python -m pytest` (15 tests: token/attenuation, expiry, revocation, budgets, traversal,
risk tighten-only (Hypothesis), audit tamper detection (Hypothesis), harness sanity, composite-risk monotonicity).
Lint: `.venv/Scripts/python -m ruff check src tests`. Benchmarks: `python -m agentguard.bench`, `python -m agentguard.study`.
Not covered: approval flow, gateway, concurrency of counters, fuzzing beyond Hypothesis, real-agent runs.
