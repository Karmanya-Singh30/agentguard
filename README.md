# AgentGuard

Local-first authorization layer for autonomous LLM agents: signed, attenuable
capability tokens, a deterministic policy decision point, revocation, human approval and
a tamper-evident audit log.

**Status: early development (M1 core library). Not production-ready; no benchmark
results yet.** See [PROJECT.md](PROJECT.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[docs/RESEARCH.md](docs/RESEARCH.md).

## Dev setup
```
uv venv .venv --python 3.12
uv pip install --python .venv/Scripts/python.exe -e ".[dev]"
.venv/Scripts/python -m pytest
```
