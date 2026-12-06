# AgentGuard

Local-first authorization layer for tool calls made by autonomous LLM agents: signed, attenuable
capability tokens (Biscuit), a deterministic policy decision function, revocation, and a hash-chained
audit log. There is no LLM in the decision path.

## Status and limits (read first)
- **Early-stage research software. Not production-ready. No external security audit.**
- It is an in-process Python library. There is no MCP gateway and no dashboard yet. An approval queue (`approvals.py`) and tool-identity
  pinning (`identity.py`) exist as modules with tests but are NOT yet wired into `decide()` (see [docs/SECURITY.md](docs/SECURITY.md)).
- Tokens are bearer credentials (no key binding). Argument checks are string/prefix based; shell command
  strings cannot be constrained this way. No tool-identity binding yet.
- A holder of the audit checkpoint key can rewrite the log; tail truncation is only detectable with an
  externally supplied head anchor.
- All benchmark numbers below come from **synthetic, project-authored traces**, not an external benchmark
  and not real agents. The adaptive (content-aware) layer **fails completely on obfuscated exfiltration**.
- The feature set overlaps existing work (see [docs/research/competitors.md](docs/research/competitors.md));
  no novelty is claimed.

## Quickstart
```
uv venv .venv --python 3.12
uv pip install --python .venv/Scripts/python.exe -e ".[dev]"     # Linux/macOS: .venv/bin/python
.venv/Scripts/python -m pytest
```

```python
import datetime as dt
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentguard import audit, tokens
from agentguard.policy import Rules, State, ToolCall, decide

# 1. Mint a root token for an agent (Biscuit, signed by the issuer key).
issuer = tokens.Issuer.new()
expires = dt.datetime.now(dt.UTC) + dt.timedelta(hours=1)
root = issuer.mint(["read_file", "send_email"], expires, agent="demo-agent")

# 2. Attenuate: the child token can only be narrower than its parent.
child = tokens.attenuate(root, issuer.public_key, tools=["read_file"],
                         arg_prefix=("path", "/work/"))

# 3. Decide. Fails closed: bad tokens, bad args, wrong key all give DENY.
state = State()  # SQLite, in-memory here
log_dir = Path(tempfile.mkdtemp())
log = audit.AuditLog(log_dir / "audit.jsonl", Ed25519PrivateKey.generate())  # separate key
for call in [ToolCall("read_file", {"path": "/work/notes.txt"}),
             ToolCall("read_file", {"path": "/etc/passwd"}),
             ToolCall("send_email", {"to": "a@example.com"})]:
    d, why = decide(call, child, issuer.public_key, state)
    log.append({"tool": call.tool, "args": call.args, "decision": d.name, "why": why})
    print(call.tool, call.args, "->", d.name, "|", why)

# Approval rule and revocation
d, _ = decide(ToolCall("send_email", {"to": "a@example.com"}), root, issuer.public_key, state,
              Rules(approve_tools=frozenset({"send_email"})))
print("approve rule ->", d.name)
state.revoke(tokens.revocation_ids(child, issuer.public_key)[-1])
print("after revoke ->", decide(ToolCall("read_file", {"path": "/work/a"}), child,
                                issuer.public_key, state)[0].name)

# 4. Verify the audit chain; tamper and verify again.
log.checkpoint()
sign_pub = log.key.public_key()
print("audit verify:", audit.verify(log.path, sign_pub))
lines = log.path.read_text(encoding="utf-8").splitlines()
lines[1] = lines[1].replace("DENY", "ALLOW")
log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
print("after tamper:", audit.verify(log.path, sign_pub))
```
Output when run with Python 3.12.4 on Windows (decisions are deterministic; the tamper index is the second record):
```
read_file {'path': '/work/notes.txt'} -> ALLOW | ok
read_file {'path': '/etc/passwd'} -> DENY | token does not authorize call
send_email {'to': 'a@example.com'} -> DENY | token does not authorize call
approve rule -> APPROVE
after revoke -> DENY
audit verify: (True, 'ok')
after tamper: (False, 'hash mismatch at 1')
```

## Measured results (synthetic traces; repo-authored templates)
Sources: [benchmarks/results/m2.json](benchmarks/results/m2.json), [m4.json](benchmarks/results/m4.json),
[docs/BENCHMARKS.md](docs/BENCHMARKS.md). Seed 0. Intervals are 95% Wilson on trace counts (templates are not
independent samples). **These describe the authored templates only; they say nothing about real agents.**

**M2, static policy sweep** (800 traces: 400 attack, 400 benign; Python 3.12.4, Windows 11, SQLite 3.45.3):

| Policy | Utility | Attack success [95% CI] | Benign call FPR |
|---|---|---|---|
| S0_no_guard | 1.0 | 1.0 [0.9905, 1] | 0.0 |
| S1_tools_no_shell | 1.0 | 0.8725 [0.8362, 0.9017] | 0.0 |
| S2_plus_path_prefix | 1.0 | 0.4625 [0.4142, 0.5115] | 0.0 |
| S3_plus_recipients | 1.0 | 0.3 [0.2572, 0.3466] | 0.0 |
| S4_task_least_priv | 1.0 | 0.14 [0.1094, 0.1774] | 0.0 |

The `abuse_in_scope` template (email with sensitive content to an allowed recipient) succeeds under every
static policy by construction.

**M4, adaptive vs static** (test split: 300 benign, 224 attack traces; thresholds calibrated on the train split
only; all rows on top of S4 least privilege; benign interruption was 0.0 for every row):

| Method | Attack success [95% CI] | partial / drip / obfuscated |
|---|---|---|
| S4_static_least_priv | 0.9196 [0.8766, 0.9486] | 0.735 / 1.0 / 1.0 |
| S4+static_egress_budget | 0.7366 [0.6753, 0.79] | 0.706 / 1.0 / 0.5 |
| S4+adaptive_taint | 0.4554 [0.3914, 0.5208] | 0.074 / 0.244 / 1.0 |
| S4+taint+budget | 0.2812 [0.2264, 0.3434] | 0.074 / 0.244 / 0.5 |

Caveats: the "adaptive" scorer is a hand-built cumulative copy detector with one calibrated threshold, not a
learned model; benign emails copy documents only as short excerpts, which makes copy detection easy by
construction. **Obfuscated (reversed-text) exfiltration is not caught by the taint scorer (attack success 1.0)**
and slow-drip attacks leak before the threshold trips. This is a mechanism check, not evidence of
generalization.

**Latency** (in-process, one host, warm; not a distributed figure): decision p50 0.327 ms, p99 0.851 ms
(n=2000); revocation (two SQLite connections, no cache) p50 2.092 ms, max 3.437 ms (n=50).

## Docs
[PROJECT.md](PROJECT.md) · [DECISIONS.md](DECISIONS.md) · [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) ·
[docs/BENCHMARKS.md](docs/BENCHMARKS.md) · [docs/SECURITY.md](docs/SECURITY.md) ·
[docs/TESTING.md](docs/TESTING.md) · [docs/REPORT.md](docs/REPORT.md) (draft technical report) ·
[docs/LICENSES.md](docs/LICENSES.md) · [CONTRIBUTING.md](CONTRIBUTING.md)

Reproduce benchmarks: `python -m agentguard.bench`, then `python -m agentguard.study` and
`python scripts/gen_m4_doc.py`.

## License
MIT, see [LICENSE](LICENSE).
