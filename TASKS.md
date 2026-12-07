# Tasks

## M1 Core library (DONE 2026-12-07: 12 tests green; ruff clean)
- [x] decide(): single combine fn, tighten-only (ADR-008)
- [x] tokens: mint/attenuate/verify + tests
- [x] policy: ToolCall, Decision, evaluate (deterministic)
- [x] revocation set + latency test
- [x] audit: chain, checkpoint, verify, tamper test (Hypothesis)
- [x] property: no scope widening; risk tighten-only
- [x] pyproject, ruff, pytest green, commit

## M2 Benchmark harness (DONE 2026-12-07; see docs/BENCHMARKS.md)
## Stretch (ADR-013)
- [x] CI (ruff + tests on Ubuntu and Windows), report and launch drafts, static demo site
- [x] AgentDojo banking feasibility run (docs/AGENTDOJO.md)
- [ ] Dockerfile written but never built
- [ ] M3 gateway / MCP proxy; dashboard

Note: M1 'revocation latency test' deferred to M2 harness; no count of properties beyond tests/test_core.py claimed.

## M4 (DONE 2026-12-07 on synthetic traces; see docs/BENCHMARKS.md). Open: larger real-agent evaluation, learned scorer, approval-oracle model.
