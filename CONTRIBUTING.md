# Contributing

AgentGuard is early-stage research software. Small, well-tested changes are welcome.

## Dev setup (uv, Python 3.12)
```
uv venv .venv --python 3.12
uv pip install --python .venv/Scripts/python.exe -e ".[dev]"   # Linux/macOS: .venv/bin/python
.venv/Scripts/python -m pytest
.venv/Scripts/python -m ruff check src tests
```
Benchmarks (`python -m agentguard.bench`, `python -m agentguard.study`) are slower; run them only if you touch
`bench.py`, `study.py` or `risk.py`, and do not hand-edit `benchmarks/results/*.json`.

## Invariants (a PR that breaks one will not be merged)
1. **Risk only tightens** (ADR-002). Final decision = most restrictive layer (DENY > APPROVE > ALLOW),
   merged in one place (`policy.combine`). Nothing may turn deny/approve into allow.
2. **No LLM in the decision core** (ADR-004). The decision path is deterministic and local. LLMs may appear
   only in benchmark agents, clearly labelled.
3. **No secrets in the repo.** No keys, tokens or `.env` files; `keys/` and `*.pem` are git-ignored.
4. **Fail closed.** Any parse, token or argument error must produce DENY.
5. **Honest claims.** No production-readiness or novelty claims; numbers in docs must come from
   `benchmarks/results/*.json` and be labelled synthetic where they are.

## Process
- Add or update a test with every behaviour change; security-relevant logic should have a negative test.
- Architectural decisions are recorded in `DECISIONS.md` (append-only; maintainers write it).
- Licence: contributions are accepted under the MIT licence (`LICENSE`).
