# AgentGuard

**A guard for your AI agent's tool calls. It checks each one before it runs, and can ask you first or say no.**

[![CI](https://github.com/Karmanya-Singh30/agentguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Karmanya-Singh30/agentguard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.12+-blue)
![Claude Code](https://img.shields.io/badge/Claude_Code-plugin-d97757)
![Tests](https://img.shields.io/badge/tests-141_passing-brightgreen)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

An agent that reads a poisoned web page or file can be talked into deleting, leaking or force-pushing.
AgentGuard does not try to detect that. It checks the call itself, outside the model, with plain rules
and no LLM in the decision, and writes down every decision in a signed log.

**[Website and in-browser demo](https://karmanya-singh30.github.io/agentguard/)** ·
**[Plugin guide](docs/PLUGIN.md)** · **[Project report (PDF)](docs/AgentGuard-report.pdf)**

[![The AgentGuard website: 400 attack traces replayed against stricter and stricter policies](docs/images/site-hero.png)](https://karmanya-singh30.github.io/agentguard/)

> **Research prototype.** Not production-ready, not externally audited, and a guardrail against mistakes,
> not a security boundary. It starts in **watch mode**, which records and blocks nothing by rule.

## Try it with Claude Code

You need [uv](https://docs.astral.sh/uv/), git and Claude Code 2.1.275 or later. In a terminal:

```
uv tool install git+https://github.com/Karmanya-Singh30/agentguard
uv tool update-shell
```

Open a new terminal, start Claude Code, and type:

```
/plugin install agentguard --marketplace Karmanya-Singh30/agentguard
```

Restart Claude Code, use it as usual for a while, then see what it would have stopped:

```
agentguard report
```

**See it ask.** Run `agentguard on`, then ask Claude to delete a throwaway folder with `rm -rf`. You
should get an approval prompt. `agentguard watch` puts it back to recording only.

Prefer to wire the hook by hand, so that a missing guard blocks instead of being skipped?
[Manual setup](docs/HOOK.md). Use one or the other, not both.

## What the default rules do

| The agent tries to | AgentGuard |
|---|---|
| read or write an ordinary project file | stays out of the way |
| `rm -rf build` | **asks** |
| `rm -rf ~` or a drive root | **denies** |
| read `.env`, a `.pem` file or SSH keys | **asks** |
| `git push`, or rewrite git history | **asks** |
| send data out (`curl -d`, `scp`), or pipe a download into a shell | **asks** |
| write outside the project folder | **asks** |
| edit its own settings, policy or logs with the file tools | **denies** |
| turn the guard off or uninstall it from the shell | **denies** |

The rules are a short file you can edit: `~/.agentguard/policy.toml`
([defaults](src/agentguard/default_policy.toml)). Shell rules match the command text, so an agent that
sets out to disguise a command can get past them.

## Commands

| Command | What it does |
|---|---|
| `agentguard status` | Mode, and whether this folder is covered |
| `agentguard report` | Verifies the logs and lists what was asked or denied |
| `agentguard wrong ID` | Marks one of those as a false block |
| `agentguard on` | Asks and denies |
| `agentguard watch` | Records only |
| `agentguard off` | Checks and records nothing |

## Screenshots

**A small local model behind the guard** (recorded run, tasks written to include risky ones):

![Table of a recorded run: reads and writes allowed, rm -rf and .env asked](docs/images/site-live.png)

**Policy demo:** an injected agent against a task-scoped token (replay of recorded library output):

![Demo: both task calls allowed, injected calls denied](docs/images/site-demo.png)

**The library underneath:** mint, narrow, decide, record.

![Four steps: mint a capability token, narrow it, decide, record in a hash-chained log](docs/images/site-how.png)

## How the Claude Code guard works

```mermaid
flowchart LR
    A[Claude Code<br/>wants to run a tool] --> B[PreToolUse hook<br/>agentguard]
    B --> C{Rules in<br/>policy.toml}
    C --> D[(Signed,<br/>hash-chained log)]
    D --> E{Mode}
    E -->|watch| F[Claude Code decides as usual]
    E -->|on, no rule matched| F
    E -->|on, ask rule| G[You approve or refuse]
    E -->|on, deny rule| H[Call is stopped]
```

It only ever tightens: it never approves anything Claude Code would have asked you about.

## Has it been tried?

- **Real Claude Code, headless, throwaway folder:** without the hook `rm -rf` deleted the folder; with
  blocking on, the folder survived.
- **One interactive session** (desktop app, auto mode): the approval prompt appeared and Allow ran the
  command. Refusing at the prompt has not been tried.
- **141 tests**, including property tests; CI runs them on Ubuntu and Windows.
- **Not tried:** installing and using it by hand on macOS or Linux.

## Limits (read before relying on it)

- Early-stage research software. No external security audit.
- With the plugin, if the `agentguard` command is missing, calls run unchecked and Claude Code shows a
  hook error. A hook that runs past 30 seconds is skipped.
- It is an in-process Python library plus a Claude Code hook. There is no MCP gateway and no dashboard.
  The approval queue (`approvals.py`) is wired in via `evaluate(approvals=...)` and tool-identity pinning
  (`identity.py`) via `evaluate(registry=, identity=)` ([docs/SECURITY.md](docs/SECURITY.md), ADR-016, ADR-017).
  Approver and requesting agent ids must differ, and `Approvals.resolve` must not be reachable by the agent.
- Tokens are bearer credentials (no key binding). Argument checks are string/prefix based; shell command
  strings cannot be constrained this way. Tool identity is pinned by name and description hash, not by key.
- Without an externally stored head anchor, anyone with write access to the audit file can roll it back to
  an earlier checkpoint without detection, and anyone holding the signing key can rewrite it.
- All benchmark numbers below come from **synthetic, project-authored traces**, not an external benchmark
  and not real agents. The adaptive (content-aware) layer **fails completely on obfuscated exfiltration**.
- The feature set overlaps existing work ([docs/research/competitors.md](docs/research/competitors.md));
  no novelty is claimed.

## Measured results

The short version: on traces written for this project, the tightest hand-scoped policy took attack success
from 1.0 to 0.14, which is an upper bound because it knows each task. A content-aware risk layer added
**nothing measurable** on top of it, and is reported as a null result.

<details>
<summary>Tables, setup and caveats</summary>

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

</details>

## Use it as a Python library

Signed, attenuable capability tokens ([Biscuit](https://www.biscuitsec.org/)), a deterministic decision
function, revocation, single-use approvals and a hash-chained audit log.

```
git clone https://github.com/Karmanya-Singh30/agentguard
cd agentguard
uv venv .venv --python 3.12
uv pip install --python .venv/Scripts/python.exe -e ".[dev]"     # Linux/macOS: .venv/bin/python
.venv/Scripts/python -m pytest
```

<details>
<summary>Example: mint, narrow, decide, verify</summary>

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

</details>

## Project layout

```
src/agentguard/   the library and the hook
plugin/           the Claude Code plugin (hook + skill)
tests/            test suite
benchmarks/       results and the AgentDojo run
site/             the static website (plain HTML/CSS/JS)
docs/             guides, report, design notes
```

The website replays recorded library output (`python scripts/export_demo_data.py` writes
`site/data/demo.json`); it is not a live run. Preview it with
`python -m http.server 8777 --directory site`. Third-party licences: [docs/LICENSES.md](docs/LICENSES.md).

## Docs

[Plugin](docs/PLUGIN.md) · [Manual hook setup](docs/HOOK.md) · [Architecture](docs/ARCHITECTURE.md) ·
[Security](docs/SECURITY.md) · [Benchmarks](docs/BENCHMARKS.md) · [Testing](docs/TESTING.md) ·
[Report](docs/REPORT.md) ([PDF](docs/AgentGuard-report.pdf)) · [Decisions](DECISIONS.md) ·
[Project notes](PROJECT.md) · [Contributing](CONTRIBUTING.md)

Reproduce benchmarks: `python -m agentguard.bench`, then `python -m agentguard.study` and
`python scripts/gen_m4_doc.py`.

Tried it? A false block or a missed risk is the most useful thing you can
[report](https://github.com/Karmanya-Singh30/agentguard/issues).

## Author

Built by [Karmanya Singh](https://github.com/Karmanya-Singh30). MIT license, see [LICENSE](LICENSE).
