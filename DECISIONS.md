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

## ADR-015 REVIEW-2 resolutions (2026-12-07; see docs/REVIEW-2.md)
Status of REVIEW-1 items previously marked resolved, stated honestly:
- ADR-011 audit: NOW implemented: mandatory header + signed checkpoints over (log_id, seq, head) at least every
  `every` records; verify rejects forged/rewritten logs without the key, missing checkpoints, unverified tails,
  malformed input (never raises); fsync; torn tail refuses reopen. Residual: rollback to an earlier valid
  checkpoint needs an external anchor; key holder can rewrite; single writer (no lock).
  Write-ahead logging is available via `evaluate(..., audit=log)`; audit failure => DENY. Not default.
- ADR-010: `..` rejected outright; NFKC; user keys with '.' rejected (collision); key-suffix path set widened;
  `Rules.allowed_args` denies undeclared args; `Rules.resolve_paths` opt-in realpath. Executors MUST run
  `Verdict.args`. identity.py hooks into `evaluate(registry=, identity=)`. Shell tools are NOT approve-by-default
  (still open). Approvals (approvals.py) NOT wired into evaluate (still open).
- decide is total (any internal error => DENY); non-Decision risk output => DENY; APPROVE spends call budget.
- Root cause found for flaky results: Biscuit's default authorizer max_time is 1 ms, so CPU load produced spurious
  DENYs (fail closed). Now 100 ms (bounded). This also explains the unreproducible 0.7277 M4 row (run under load).
- Still open: audience check/max expiry, deny-reason oracle, external "held-out traces written by someone else",
  per-template reporting as primary M2 output, symlink-safe default, Windows ADS/trailing-dot handling.
- M4 benign set now includes whole-document forwards; thresholds recalibrated; see docs/BENCHMARKS.md.

## ADR-016 (2026-12-07): hardening round after REVIEW-2
- Approvals wired into `evaluate(approvals=)`: APPROVE becomes ALLOW only if a valid single-use bound approval is consumed; without an approvals object APPROVE stays APPROVE (caller must not execute). Consume runs after the budget check; any approvals error fails closed. Closes ADR-015 "approvals not wired".
- Optional token audience checked against `Rules.audience`; `Rules.max_token_lifetime` (default 24h) caps remaining lifetime at verify time (tokens without an expiry fact are denied while the cap is on).
- Deny reasons returned to callers are generic ("ok"/"approval required"/"denied"); detail goes to the audit record only. Timing side channel not addressed.
- `Rules.approve_shell` is opt-in and name-heuristic; shell strings remain unconstrained. Still open: Windows ADS/trailing-dot paths, externally authored held-out traces, concurrent-approval test.

## ADR-017 (2026-12-07): REVIEW-3 fixes
- Approval `bound_hash` hashes the canonical args `_core` verified (resolved when `Rules.resolve_paths`); `Verdict.binding` exposes it on APPROVE so `request(bound=)` cannot drift from `evaluate` (identity mismatch stays APPROVE, fail closed).
- Call budget is spent once, only on a call that returns ALLOW (including after approval); APPROVE spends nothing. Supersedes the ADR-015 "APPROVE spends call budget" rule. Budget is checked before the approval is consumed so an exhausted budget does not burn it.
- Approval consumed or budget spent, then write-ahead audit fails: both are restored and the verdict is DENY.
- `Approvals.request` requires `requester`; `resolve` rejects an approver equal (NFKC, casefold) to it. The audit reason for an approved call carries approval id and approver. Residual: approver ids are not authenticated.
- DENY verdicts return empty args (hash stays in the audit record). `approve_shell`: NFKC, casefold, camelCase split, run/execute/start verbs with code/script/python/process, spawn/popen/repl/interpreter; non-ASCII names count as shell-like.
- `max_token_lifetime` cutoff uses the real clock, not the caller's `now`.
- Tokens minted before ADR-016 have no `expiry` fact and are denied under the default `Rules()` (re-mint, or set `max_token_lifetime=None`).
- Approvals table gained a `requester` column: pre-ADR-017 approval DB files are incompatible (recreate them).


## ADR-018: fixes from the pre-publication audit (2026-12-07)
- Audit readers split on LF only: U+2028/U+2029/U+0085 in a tool name used to make the log unreadable.
- A log with no signed checkpoint does not verify. Reopening verifies the whole file, pins `every` from configuration
  and refuses an unsigned tail unless `recover=True`. A failed write or signature latches the writer. Checkpoint and
  header records may not carry extra fields. Residual: after an fsync error the last record may say ALLOW for a call
  that was denied.
- Tool identity must name the called tool (`server/tool`) and is checked after the token, so a bad token cannot pin.
- Approvals are checked against the same flattened args the call runs with (paths resolved once).
- Keys that collide after NFKC and surrogate characters are rejected; `attenuate` refuses a path prefix on a key that
  does not get `..` rejection.
- A second review of these fixes found six further defects, fixed the same day: `recover=True` now signs at once (it
  could leave the log permanently unverifiable); records must be in canonical form (a duplicate JSON key could change a
  record and still verify); an unused header-only log reopens; integers outside 64 bits are denied (they made
  `evaluate` raise); the prefix guard covers drive-letter, relative and `file:` prefixes. Left as a limit: the fsync
  residual above. These last fixes have regression tests but no further independent review.

## ADR-019: Claude Code hook as the first real integration (2026-12-07)
- One short process per tool call. The policy file's rules are the tighten-only risk layer of `evaluate`.
- ALLOW prints nothing: answering "allow" would skip Claude Code's own permission prompt.
- Every failure exits 2 and the settings entry sets `onFailure: "block"`.
- The audit log is guarded by a file lock, a new file by day and size, checkpoint after every record.
- The hook runs from an installed copy, not the working tree: a half-saved edit once blocked a whole session.
- The token is minted per call; delegation, revocation and approvals are not exercised by the hook.
- Default mode is observe, so false blocks are measured before anything is blocked.
