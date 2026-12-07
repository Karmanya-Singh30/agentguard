# Testing

`.venv/Scripts/python -m pytest` (55 tests: token/attenuation, expiry, revocation, budgets, traversal,
risk tighten-only (Hypothesis), audit tamper detection (Hypothesis), harness sanity, composite-risk monotonicity).
Lint: `.venv/Scripts/python -m ruff check src tests`. Benchmarks: `python -m agentguard.bench`, `python -m agentguard.study`.
Approvals/identity covered by unit + Hypothesis tests (sequential only). Not covered: approval integration into decide(), gateway, concurrency of counters, fuzzing beyond Hypothesis, real-agent runs.
