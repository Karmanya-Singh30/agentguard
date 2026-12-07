# Architecture and threat model

## Components
```mermaid
flowchart LR
  A[Agent / LLM loop] -->|tool call| G[Gateway or SDK hook]
  G --> PDP[PDP: token + policy]
  PDP -->|allow/deny/approve| R[Risk adjuster - tighten only]
  R --> D{decision}
  D -->|allow| T[Tool / MCP server]
  D -->|approve| H[Approval queue - human]
  D -->|deny| X[Reject]
  PDP --> L[(Audit log: hash chain)]
  R --> L
  H --> L
  REV[(Revocation set)] --> PDP
  I[Issuer: root key] -->|mint, attenuate| A
```

## Module boundaries (src/agentguard)
| Module | Responsibility | Depends on |
|---|---|---|
| tokens.py | mint, attenuate, verify Biscuit; revocation ids | biscuit_auth |
| policy.py | ToolCall, Decision, deterministic evaluate() | tokens |
| approvals.py | single-use approvals bound to exact arguments | stdlib |
| identity.py | tool pinning by name and description hash | stdlib |
| canon.py | argument canonicalization, fail closed | stdlib |
| bench.py, study.py | synthetic benchmark and study | policy, risk |
| audit.py | append, verify chain, checkpoints, anchor | cryptography/stdlib |
| risk.py (M4) | features, score, tighten() | policy |
| gateway/ (planned, not built) | MCP proxy | all |

## Data flow
1. Issuer mints root token for an agent: `right(tool, name)` facts plus checks
   (expiry, argument constraints). Call budgets live in `policy.Rules`, not in the token.
2. Delegation appends blocks (checks only) -> scope can only shrink.
3. Each call: verify signature, check revocation id of every block, evaluate checks
   against `operation(tool, name, args...)` facts, then risk tighten, then log, then act.
4. Approval: an APPROVE becomes ALLOW only by consuming a single-use approval bound to the exact arguments.

## Threat model (STRIDE-lite)
| Threat | Mitigation | Residual |
|---|---|---|
| Prompt-injected agent calls out-of-scope tool | Token scope enforced outside model | Allowed tools can still be abused within scope |
| Token theft / replay | short expiry, audience check, revocation | bearer token; bind to key later |
| Delegation widening | Biscuit attenuation + fuzz test | library bugs |
| Revocation bypass | check all block ids each call | cache staleness = measured latency |
| Audit tampering | hash chain + signed checkpoints + external anchor | without an external anchor, file write access allows rewrite/rollback (forgery needs the signing key) |
| Approval fatigue / spoofing | args bound by hash, default deny; rate limit planned | human error |
| Risk model evasion/poisoning | tighten-only; never grants | adversary degrades utility |
| Gateway bypass (agent talks to tool directly) | out of scope; deployment must remove direct creds | documented |
| Key compromise (root key) | key file ACL and rotation (planned) | total compromise of trust |

## Alternatives considered
- JWT+OPA: simpler, no offline attenuation; rejected for delegation story.
- Macaroons: fewer features than Biscuit (no datalog policies).
- Cedar/OPA as PDP: viable later as pluggable backend; M1 uses Biscuit checks plus a
  small Python rule layer to keep zero extra services.

## Evaluation methodology
See DECISIONS ADR-005. Metrics: utility retention, attack success rate, false-positive
rate, p50/p99 latency, revocation latency, tamper-detection rate, escalation count
under fuzzing. Raw results are JSON under benchmarks/results.
