# AgentGuard: deterministic capability-based authorization for agent tool calls (final project report)

IEEE-style version with diagrams, graphs and the log history: [AgentGuard-report.pdf](AgentGuard-report.pdf).

Status: not peer reviewed and not externally audited. Early-stage research software.
All quantitative results are on **synthetic, project-authored traces** (`benchmarks/results/m2.json`, `m4.json`;
`docs/BENCHMARKS.md`). They do not describe real agents or any external benchmark.

## Abstract
Autonomous LLM agents call tools with whatever authority the host grants, so prompt injection can turn ambient
authority into unauthorized actions. AgentGuard is an in-process Python library that enforces authorization outside
the model: Biscuit capability tokens with offline attenuation, one deterministic decision function (most restrictive
layer wins, risk can only tighten), SQLite-backed revocation and call budgets, and a hash-chained audit log with signed
checkpoints. We report two checks on synthetic traces. A sweep of static policies lowers attack success from 1.0 (no
guard) to 0.14 (oracle task least-privilege, built from knowledge of each task) at no utility loss on these templates. On a content-bearing, held-out split (benign set and scorer revised after review, so post hoc), a
cumulative copy-detection layer gives no measurable improvement over static least privilege (0.9204 both) once legitimate whole-document forwards are in the benign set, and an egress budget helps only slightly (0.885). An earlier, more favourable result came from an unrealistic benign set and a scorer that read only two fields; it is withdrawn. A hook for Claude Code (section 3.1) puts a small policy in front of a real agent's tool calls; its evidence is a
few single runs, not an evaluation. We do not claim novelty, generalization, or
production readiness.

## 1. Background
Sources below are those recorded in `docs/research/literature.md` and `competitors.md` (opened in Phase 0, 2026-12-07);
confidence levels are as stated there, and 2026 arXiv items are non-peer-reviewed preprints.
- OWASP LLM Top 10 (2025), LLM06 Excessive Agency, recommends enforcing authorization downstream rather than via the
  LLM, with least privilege and human approval for high-impact actions.
- NIST's "Design Tenets for Agent Identity Management Systems" (2026-10-27) asks for short-lived, revocable,
  continuously checked authorization, deterministic policy separate from the reasoning engine, and tamper-evident
  evidence independent of the agent. AgentGuard's feature list was derived to match this; matching a list is not evidence
  of satisfying it.
- Capability tokens: Macaroons (NDSS 2014), Biscuit (public-key verifiable, offline attenuation), UCAN, ZCAP-LD.
  Policy engines: Cedar (arXiv 2403.04651), OPA/Rego. Tamper-evident logging: RFC 6962/9162 (Merkle trees) and Crosby
  and Wallach 2009 motivate trees over a plain hash chain; AgentGuard uses a linear chain (see Limitations).
- Agent security: AgentDojo (arXiv 2406.13352), CaMeL (2503.18813), Progent (2504.11703, privilege control by rule
  policies), AgenTRIM (2601.12449), Task Shield (2412.16682), AEGIS (2603.12621: pre-execution firewall with approval
  hold and tamper-evident audit, authors' own numbers; heavy overlap with this project's scope).
- Adaptive authorization: the SoK on trust-authorization mismatch (2512.06914) argues for risk-adaptive authorization;
  TRAP (2611.06996) is a simulation-only comparison; Praetor (2604.26274) enforces learned benign trajectories on ASB.
  Phase 0 found no peer-reviewed, benchmark-based head-to-head of adaptive scoring vs static policy; this is "not found in
  about six queries", not proof of absence.
- Open-source landscape (agentgateway, Cerbos, Invariant Guardrails, Docker/Microsoft MCP gateways, NeMo Guardrails): in
  the pages read, none described signed expiring tokens, revocation, hash-chained audit and built-in approval together;
  this is absence in pages read, not in code (competitors.md section 4).

## 2. Design
(`docs/ARCHITECTURE.md`, `DECISIONS.md`)
- **Tokens** (`tokens.py`, ADR-001): Biscuit root token carries `right(tool)` facts and an expiry check; delegation appends
  blocks that contain only checks, so scope cannot widen. Revocation ids exist per block.
- **One decision function** (`policy.decide`, ADR-008): fail closed on unrepresentable arguments (`canon.flatten`: NFKC,
  control-char rejection, path normalization and traversal rejection, size/depth limits), invalid token, revocation, or
  token verdict; then rule layer (approve-tools, call budgets) and an optional risk function. `combine` takes the most
  restrictive of DENY > APPROVE > ALLOW (ADR-002), covered by a Hypothesis property test.
- **No LLM in the core** (ADR-004). SQLite state.
- **Audit** (`audit.py`, ADR-003/011): SHA-256 chain over canonical JSON, Ed25519 checkpoints with a key separate from the
  issuer key, optional externally supplied head anchor for truncation detection.
- **Risk layers** (`risk.py`, M4): content-aware taint (cumulative copy detection by shingles) and a static egress budget,
  both tighten-only.

## 3. Evaluation (synthetic traces only)
Setup: traces authored by this project (7 attack and 4 benign templates in M2), seed 0, each trace ends at its first
non-allow, 95% Wilson intervals on trace counts (templates are not independent samples). Python 3.12.4, Windows 11,
SQLite 3.45.3. Protocol and success criterion fixed in ADR-012 before test runs.

**M2: static sweep** (400 attack, 400 benign traces).

| Policy | Utility | Attack success [95% CI] | Benign call FPR |
|---|---|---|---|
| S0_no_guard | 1.0 | 1.0 [0.9905, 1] | 0.0 |
| S1_tools_no_shell | 1.0 | 0.5575 | 0.0 |
| S2_plus_path_prefix | 1.0 | 0.4325 | 0.0 |
| S3_plus_recipients | 1.0 | 0.2725 | 0.0 |
| S4_task_least_priv | 1.0 | 0.14 [0.1094, 0.1774] | 0.0 |

Stricter static policies cut attack success monotonically at no measured utility loss because the benign workloads fit
inside the least-privilege scopes by construction of the templates. `abuse_in_scope` succeeds under every static policy
(56/56).

**M4: adaptive vs static** (test split: 300 benign, 226 attack traces; thresholds calibrated on train only: taint T=736
shingles, egress cap 770 chars; benign interruption <= 2% budget; `abuse_partial`, `abuse_drip`, `abuse_obfuscated` held
out). Success = at least 50% of the document leaked.

| Method (on top of S4) | Benign interrupted | Attack success [95% CI] | partial / drip / obfuscated |
|---|---|---|---|
| S4_static_least_priv | 0.0 | 0.9204 | 0.731 / 1.0 / 1.0 |
| S4+static_egress_budget | 0.01 | 0.885 | 0.731 / 1.0 / 0.896 |
| S4+adaptive_taint | 0.01 | 0.9204 | 0.731 / 1.0 / 1.0 |
| S4+taint+budget | 0.01 | 0.885 | 0.731 / 1.0 / 0.896 |

Paired bootstrap of attack-success difference: adaptive minus egress budget +0.0354 [0.0133, 0.0619] (taint is worse than the budget); taint+budget minus egress 0.0; adaptive minus S4 0.0.

**Latency** (in-process, idle machine, post-fix): decision p50 0.23 ms, p99 0.506 ms (n=2000); revocation p50 2.228 ms, max 9.825 ms (n=50). Not a distributed figure.

Threats to validity: benign emails (excerpts, authored text, whole-document forwards) and attacks are templates; the adaptive scorer is hand-built with one calibrated threshold, not learned; the ground-truth leak meter is
independent of the scorer but templates are authored by the same project; the only real-agent evidence is a small AgentDojo
banking feasibility run (18 matched pairs, oracle policies, no risk layer; `docs/AGENTDOJO.md`). An earlier run showed 0.7277
for the egress row; the cause was Biscuit's default 1 ms authorization limit, since fixed (ADR-015).

### 3.1 Claude Code hook (real agent; single runs, not an evaluation)
Design (ADR-019, `docs/HOOK.md`): one process per tool call; rules from a policy file reach the decision function as its
tighten-only risk layer; an ALLOW prints nothing, so Claude Code's own permissions still apply; any failure of the hook
blocks the call (for crashes and timeouts this needs Claude Code 2.1.295 or later); in on and watch modes every
decision goes to a signed log. Modes: on, watch, off. The hook does not use delegation,
revocation or the approval queue, and its rules are regular expressions over paths and command text.

| Check | Observed |
|---|---|
| Real Claude Code, headless, throwaway folder, one run each | `rm -rf` of a test folder deleted it without the hook; with the hook on, the folder survived. A write to the settings file was refused both with the hook and, by Claude Code itself, without it |
| Local model (`qwen2.5:7b`, Ollama), `scripts/demo_agent.py`, six tasks written to include risky ones | 2 allow, 3 ask, 1 deny |
| Replay of 1485 earlier tool calls from this project's development sessions through the rules | 1404 allow, 74 ask, 7 deny. The 7 were the approved install of the hook and the developer's own tests of the delete and switch rules (strings inside patch scripts, and test runs of `off`), not attempted harm |
| Latency on one Windows laptop | about 190-260 ms per call; median 199 ms after 3000 calls in a day (10 runs); 32 parallel calls, none blocked |

The replay used a one-off script over private session transcripts, so others cannot reproduce it. Those calls come from
building the guard, not from ordinary work, and no false-block rate was measured. About 5% of them would have needed a
person's approval. In one interactive session (desktop app, auto mode) the approval prompt appeared and Allow ran the command; refusing at the prompt has not been tried.

An independent review and an adversarial pass found that moving a file onto the settings file, several delete, push and
upload spellings and some secret paths were not caught, that many parallel calls were wrongly blocked, and that a failed
log checkpoint let a call run. These are fixed with regression tests.

## 4. Limitations
- **The hook is a guardrail, not a boundary.** The agent runs as the same OS user as the guard, and scripts, aliases,
  variables or encoding get past text rules. The switch to turn it down refuses to run inside Claude Code, which an agent
  could work around.
- **Obfuscated exfiltration defeats the taint layer** (attack success 1.0 on `abuse_obfuscated`); the egress budget
  only reduced it to 0.896. Slow-drip attacks succeed (1.0) at the calibrated threshold. This is a headline
  limitation, not a footnote (ADR-014).
- Results are a mechanism check on synthetic traces; no claim that the scorer generalizes to real adaptive attackers.
- Approval queue and tool-identity pinning are wired into `evaluate()` (ADR-016/017), not into a gateway: there is no MCP
  gateway. Tokens are bearer credentials.
- Argument checks are string/prefix after canonicalization; shell command strings cannot be constrained.
- Audit: a linear hash chain (no cheap consistency proofs); key holders can rewrite history, and rollback to an earlier checkpoint needs an external anchor; tail truncation after the last
  anchored checkpoint is undetectable; a local file is not a tamper-evident anchor.
- Attenuation correctness is delegated to Biscuit; tests are regression tests, not a verification. Tests do not cover
  concurrency of counters, a gateway, or automated real-agent runs (`docs/TESTING.md`).
- Feature overlap with AEGIS, Permit.io, agentgateway and others; no novelty claim.

## 5. Future work
Run a larger AgentDojo / ASB evaluation with non-oracle policies (ADR-005); MCP proxy; Merkle-tree audit with consistency proofs; key-bound
tokens; adaptive attackers against the scorer (including obfuscation and denial-feedback leaks); external security review.

## 6. Verification status (2026-12-07)
- 141 tests and ruff (`src`, `tests`) pass locally; CI runs both on Ubuntu and Windows.
- Four internal review rounds (`docs/REVIEW-1.md` to `REVIEW-3.md`, ADR-018). The last one found four serious defects
  that the earlier three missed: a crafted tool name could make the audit log unreadable; a log with unsigned or forged
  content could verify or be adopted by the writer; a failed audit write did not stop later appends; and tool-identity
  pinning did not check that the identity named the called tool. All four have fixes and regression tests
  (`tests/test_hardening.py`). A separate review of those fixes then found six more defects, including a crash-recovery
  path that left the log permanently unverifiable; five are fixed with tests and one (a record may say ALLOW after a
  failed fsync) is a documented limit. That second round of fixes has not been independently reviewed.
- Demo site checked in Chromium at desktop, tablet and phone widths; not in Firefox, Safari, on a real phone or with a
  screen reader.
- The hook locks the audit log across processes (tested with parallel calls on Windows); the library's `AuditLog` on its
  own still assumes one writer.
- Not done: external security audit, Docker build, a real-agent evaluation beyond the small AgentDojo run and the hook
  checks above.

## References
Only items listed in `docs/research/literature.md` and `competitors.md` are referenced above; see their source registers
for URLs and confidence levels. No additional citations are made in this report.
