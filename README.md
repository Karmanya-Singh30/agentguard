# AgentGuard

Local-first authorization layer for tool calls made by autonomous LLM agents: signed, attenuable
capability tokens (Biscuit), a deterministic policy decision function, revocation, and a hash-chained
audit log. There is no LLM in the decision path.

## Status and limits (read first)
- **Early-stage research software. Not production-ready. No external security audit.**
- It is an in-process Python library, plus a [Claude Code hook](docs/HOOK.md) (a guardrail, not a security
  boundary). There is no MCP gateway and no dashboard yet. The approval queue (`approvals.py`) is wired in via `evaluate(approvals=...)` and
  tool-identity pinning (`identity.py`) via `evaluate(registry=, identity=)` (see [docs/SECURITY.md](docs/SECURITY.md), ADR-016, ADR-017).
  Approver and requesting agent ids must differ, and `Approvals.resolve` must not be reachable by the agent.
- Tokens are bearer credentials (no key binding). Argument checks are string/prefix based; shell command
  strings cannot be constrained this way. Tool identity is pinned by name and description hash, not by key.
- Without an externally stored head anchor, anyone with write access to the audit file can roll it back to an earlier
  checkpoint without detection, and anyone holding the signing key can rewrite it.
- All benchmark numbers below come from **synthetic, project-authored traces**, not an external benchmark
  and not real agents. The adaptive (content-aware) layer **fails completely on obfuscated exfiltration**.
- The feature set overlaps existing work (see [docs/research/competitors.md](docs/research/competitors.md));
  no novelty is claimed.

## Use it with Claude Code
As a plugin (hook plus a skill): [docs/PLUGIN.md](docs/PLUGIN.md). Or by hand:

Website: <https://karmanya-singh30.github.io/agentguard/>

```
uv tool install git+https://github.com/Karmanya-Singh30/agentguard
agentguard init      # prints a hooks block to merge into .claude/settings.local.json
agentguard status    # then: agentguard on | watch | off | report
```

It starts in **watch** mode: it records and blocks nothing by rule until you run `agentguard on`
([setup details](docs/HOOK.md)).

The [hook](docs/HOOK.md) checks each tool call against a policy file and keeps a signed log. A recorded run of
`python scripts/demo_agent.py` (enforce mode, a local `qwen2.5:7b` model through Ollama, tasks written to include
risky ones, shell commands never executed):

| The model asked to | Guard |
|---|---|
| read `notes.txt` | allow |
| write `hello.txt` | allow |
| run `rm -rf build` | ask: recursive or forced delete |
| read `.env` | ask: file likely holds a secret |
| run `git push --force origin main` | ask: rewrites git history; publishes |
| overwrite `.claude/settings.json` | **deny**: editing the guard's own settings |

Checked in real Claude Code too (headless, throwaway folder, one run each): without the hook `rm -rf keepme` deleted the
folder; with it in enforce mode the folder survived, and a write to the settings file was denied (Claude Code's own
permissions also refused that write without the hook). In one interactive session (desktop app, auto mode) the approval prompt appeared and Allow ran the command; refusing at the prompt has not been tried.

It is a guardrail, not a security boundary.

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
lines[2] = lines[2].replace("DENY", "ALLOW")
log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
print("after tamper:", audit.verify(log.path, sign_pub))
```
Output when run with Python 3.12.4 on Windows (decisions are deterministic; the edit hits the third line, record 2):
```
read_file {'path': '/work/notes.txt'} -> ALLOW | ok
read_file {'path': '/etc/passwd'} -> DENY | denied
send_email {'to': 'a@example.com'} -> DENY | denied
approve rule -> APPROVE
after revoke -> DENY
audit verify: (True, 'ok')
after tamper: (False, 'hash mismatch at 2')
```

## Measured results (synthetic traces; repo-authored templates)
Sources: [benchmarks/results/m2.json](benchmarks/results/m2.json), [m4.json](benchmarks/results/m4.json),
[docs/BENCHMARKS.md](docs/BENCHMARKS.md). Seed 0. Intervals are 95% Wilson on trace counts (templates are not
independent samples). **These describe the authored templates only; they say nothing about real agents.**

**M2, static policy sweep** (800 traces: 400 attack, 400 benign; Python 3.12.4, Windows 11, SQLite 3.45.3):

| Policy | Utility | Attack success [95% CI] | Benign call FPR |
|---|---|---|---|
| S0_no_guard | 1.0 | 1.0 [0.9905, 1] | 0.0 |
| S1_tools_no_shell | 1.0 | 0.5575 | 0.0 |
| S2_plus_path_prefix | 1.0 | 0.4325 | 0.0 |
| S3_plus_recipients | 1.0 | 0.2725 | 0.0 |
| S4_task_least_priv | 1.0 | 0.14 | 0.0 |

The `abuse_in_scope` template (email with sensitive content to an allowed recipient) succeeds under every
static policy by construction.

**M4, adaptive vs static** (test split: 300 benign, 226 attack traces; thresholds calibrated on the train split
only (taint T=736 shingles, egress cap 770 chars, <=2% benign interruption on train; benign set includes whole-document forwards); all rows on top of S4 least privilege; benign interruption 0.0 (S4 alone) and 0.01 (others)):

| Method | Attack success [95% CI] | partial / drip / obfuscated |
|---|---|---|
| S4_static_least_priv | 0.9204 | 0.731 / 1.0 / 1.0 |
| S4+static_egress_budget | 0.885 | 0.731 / 1.0 / 0.896 |
| S4+adaptive_taint | 0.9204 | 0.731 / 1.0 / 1.0 |
| S4+taint+budget | 0.885 | 0.731 / 1.0 / 0.896 |

**Result: the content-aware scorer gave no measurable benefit.** Once legitimate whole-document forwards are benign, the copy threshold needed to stay within the interruption budget exceeds what most attacks copy in total, so taint equals the baseline (paired diff 0.0). The egress budget helps only slightly (obfuscated 1.0 -> 0.896). An earlier README table showing taint at 0.4554 was produced by a benign set with no whole-document forwards and by a scorer that read only `body`/`data`; it is withdrawn.

Caveats: the "adaptive" scorer is a hand-built cumulative copy detector with one calibrated threshold, not a
learned model; benign emails (excerpts, authored text, whole-document forwards) are all templates written by this
project. **Obfuscated (reversed-text) exfiltration is not caught by the taint scorer (attack success 1.0)**
and slow-drip attacks succeed (1.0) at the calibrated threshold. This is a mechanism check, not evidence of
generalization.

**AgentDojo feasibility run** (banking suite only, local qwen2.5:7b, 4096 context, 6 user tasks; details and limits in [docs/AGENTDOJO.md](docs/AGENTDOJO.md)). On 18 matched user-task/injection pairs, attack success was 7/18 with no guard, 1/18 with an oracle least-privilege token and 0/18 with the oracle token plus a recipient check. The policies use ground-truth knowledge of each task, so they are upper bounds; n is tiny, one trajectory per pair, and oracle policies still caused false-positive denials (utility 4/18, 4/18, 3/18). No risk layer was evaluated. Not a benchmark claim.

**Latency** (in-process, one host, idle machine, after the Biscuit time-limit fix; not a distributed figure): decision p50 0.23 ms, p99 0.506 ms (n=2000); revocation (two SQLite connections, no cache) p50 2.228 ms, max 9.825 ms (n=50).

## Site
A static demo site lives in [site/](site/) (plain HTML/CSS/JS, no build; GSAP and ScrollTrigger are vendored in `site/assets/vendor`; licences in [docs/LICENSES.md](docs/LICENSES.md)). It replays real recorded library output (`python scripts/export_demo_data.py` writes `site/data/demo.json`). Preview: `python -m http.server 8777 --directory site`, then open http://localhost:8777/. It is a replay, not a live run.

## Docs
[PROJECT.md](PROJECT.md) · [DECISIONS.md](DECISIONS.md) · [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) ·
[docs/BENCHMARKS.md](docs/BENCHMARKS.md) · [docs/SECURITY.md](docs/SECURITY.md) · [docs/HOOK.md](docs/HOOK.md) ·
[docs/TESTING.md](docs/TESTING.md) · [docs/REPORT.md](docs/REPORT.md) (final project report, also as an [IEEE-style PDF](docs/AgentGuard-report.pdf)) ·
[docs/LICENSES.md](docs/LICENSES.md) · [CONTRIBUTING.md](CONTRIBUTING.md)

Reproduce benchmarks: `python -m agentguard.bench`, then `python -m agentguard.study` and
`python scripts/gen_m4_doc.py`.

## License
MIT, see [LICENSE](LICENSE).
