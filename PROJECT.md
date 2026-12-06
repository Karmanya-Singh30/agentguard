# AgentGuard — scope

Source of truth: vault note `D:\Karmanya-HQ\10-Projects\agentguard.md` (id IND8).
Status: Phase 1 (spec) done pending review; M1 core library next.

## Problem
Autonomous LLM agents call tools (MCP, HTTP, shell) with whatever authority the host
gives them. Prompt injection turns that ambient authority into unauthorized actions.
Authorization must be enforced outside the model, deterministically.

## Product
A local-first, open-source authorization layer for agent tool calls:
1. **Capability tokens** (Biscuit): signed, scoped, expiring, delegatable, attenuable.
2. **Deterministic PDP**: tool-call + token + policy -> allow | deny | approve.
3. **Revocation**: by token revocation id; measured latency.
4. **Human approval**: held calls resolved by a human; default deny on timeout.
5. **Tamper-evident audit**: hash chain, signed checkpoints, external head anchor.
6. **Monitor / dashboard**: tool-call view, approvals queue (later milestone).
7. **Gateway** (later): MCP proxy applying the same PDP.

## Honest positioning (post Phase 0)
The feature list alone is NOT a differentiator: AEGIS (arXiv 2603.12621, demo paper,
no code found) and Permit.io describe approval + audit; agentgateway/Cerbos give
policy. Defensible angles, each testable:
- attenuating delegation (sub-agent gets <= parent scope), fuzzed for escalation;
- measured revocation latency and decision latency, local, no LLM in the core;
- a **controlled** adaptive-risk vs static-authorization comparison with a static
  least-privilege baseline (none found in Phase 0 literature; absence not proof).

## Users
Developers running local/CI agents (MCP clients, LangGraph-style loops) who need a
least-privilege and audit layer without a SaaS.

## Non-goals
Prompt-injection *detection* as the primary defense; hosted SaaS; multi-tenant IAM;
LLM in the decision core; claiming production readiness.

## MVP (M1-M4)
M1 core lib (tokens, PDP, audit, revocation) -> M2 benchmark harness (replay traces)
-> M3 gateway + approvals (FastAPI/SQLite) -> M4 risk scoring + adaptive-vs-static
study -> M5 dashboard, docs, CI, Docker.

## Constraints
Zero spend; Windows 11/WSL; 6 GB VRAM; no paid APIs; SQLite default; Python 3.12.
