# Decisions (append-only)

## ADR-001 Biscuit for capability tokens (2026-12-07)
Use `biscuit-python` (biscuit_auth). Verified: installs on Windows/Py3.12; sign,
verify, attenuate (append block) and revocation ids round trip. Rejected: hand-rolled
token format (crypto risk); JWT (no offline attenuation). Fallback if it breaks:
macaroons lib, recorded here first.

## ADR-002 Risk can only tighten (2026-12-07)
Final decision = most restrictive of (static PDP, risk adjustment). Risk may turn
allow -> approve/deny, never deny -> allow, never approve -> allow. Enforced in one
function and covered by a Hypothesis property test.

## ADR-003 Audit log honesty (2026-12-07)
Hash chain (SHA-256) over canonical JSON; Ed25519-signed checkpoints every N records;
head hash exportable to an external anchor (file/stdout/git tag). A local attacker with
the signing key can rewrite everything; SECURITY.md must state this residual limit.

## ADR-004 No LLM in the core; SQLite default (2026-12-07)
Decision path is deterministic and local. LLMs appear only in benchmark agents.
PostgreSQL optional later (psql not installed).

## ADR-005 Benchmark order and baselines (2026-12-07)
(1) Deterministic replay of scripted/benchmark attacker traces; (2) AgentDojo subset
with a local model as a later, labelled spike. Baselines: no guard, static
least-privilege (Progent/AgenTRIM style), static AgentGuard, adaptive AgentGuard.
Report utility, attack success, false positives, p50/p99 latency, with CIs.

## ADR-006 Positioning narrowed (2026-12-07)
Phase 0 found overlapping work (AEGIS, Permit.io, agentgateway). Do not claim novelty
for the feature set. See PROJECT.md.

## ADR-007 Project location (2026-12-07)
D:\Dev\Projects\agentguard (matches existing project folders; C: has 21 GB free).

## Review-1 resolutions (2026-12-07; see docs/REVIEW-1.md)

## ADR-008 One decision function (resolves C1)
`decide(call, token, state)` in policy.py is the only entry. Layers: (a) Biscuit verdict
(allow/deny only), (b) rule layer: approve-rules and call counters, (c) risk (M4).
Combine = most restrictive (deny > approve > allow), implemented once, covered by the
ADR-002 property test. Counters: SQLite, atomic increment, keyed on the root token's
revocation id. Arguments are flattened deterministically to facts (path-like keys,
scalars only); anything unrepresentable (maps in lists, oversize, non-UTF8) => deny.

## ADR-009 Approvals are bound (resolves H1)
Approval record = hash(tool identity, canonical args, token revocation ids), single-use,
short expiry, default deny. Revocation and expiry are re-checked at execution time.

## ADR-010 Tool identity and canonicalization (resolves H2, H3)
Tool identity = (server_id, tool_name, description_hash). Args canonicalized before
checks: Unicode NFC, reject control chars, resolve paths and reject traversal outside
allowed roots. Shell command strings cannot be constrained by string checks: such tools
are approve-by-default or denied; documented as a limit.

## ADR-011 Audit specifics (resolves H4)
Canonical JSON = sorted keys, no whitespace, UTF-8. Write-ahead: record the decision
before the action runs. Checkpoint key is separate from the root issuer key. The
"anchor" is an operator-supplied external sink; a local file does NOT count and is
documented as not tamper-evident against the gateway host. Tail truncation after the
last anchored checkpoint is a stated residual risk.

## ADR-012 Study redesign (resolves C2, H5)
Adaptive-vs-static is compared at matched utility against a SWEEP of static policies of
varying strictness, not one baseline. Features and thresholds frozen before test runs.
Held-out and slow-drip traces included; each trace ends at its first non-allow (no
replay after a block). Success criterion fixed in advance: lower attack success at
<= 5 percentage points utility loss versus the best static policy. A null/negative
result is reported as such. Attenuation fuzzing is a regression test of Biscuit, not a
headline claim. Revocation latency is reported for the in-process set and any cache.

## ADR-013 Scope (resolves H6)
Build M1 + M2 + M4 with an in-process SDK hook. MCP proxy and approvals UI are stretch;
dashboard minimal or cut; Docker/CI only after the study runs.

## ADR-014 M4 interpretation (2026-12-07)
Report the study as a mechanism/protocol check on synthetic traces. The obfuscated-exfil failure is a headline limitation, not a footnote. Do not claim the adaptive scorer generalizes until run on an external benchmark.
