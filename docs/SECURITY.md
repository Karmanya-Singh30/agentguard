# Security notes

Threat model: see ARCHITECTURE.md. Honest residual limits (as implemented, M1-M4):
- Audit log: with the signing key, history can be rewritten; without it, forged logs fail verification (checkpoints required every `every` records), but rollback to an earlier valid checkpoint needs an external anchor. Tail truncation after the
  last checkpoint is undetectable without an operator-supplied external head anchor (tested, ADR-011).
- Token is a bearer credential; no key binding yet. Revocation is checked per call against local SQLite.
- Argument checks are string/prefix based after canonicalization (ADR-010); shell command strings are not
  constrainable this way. Tool-identity pinning is available via `evaluate(registry=, identity=)` (ADR-010).
- Approvals (approvals.py, ADR-009) and tool-identity pinning (identity.py, ADR-010) are wired into `evaluate(approvals=, registry=, identity=)` (not `decide()`; no gateway yet). An APPROVE verdict becomes ALLOW only by consuming a valid single-use bound approval; without an `approvals` object it stays APPROVE and the caller must not execute. consume() atomicity relies on SQLite BEGIN IMMEDIATE and was tested sequentially only. Approval rows are HMAC-tagged; with the default random key they become unusable after restart.
- Token audience (`mint(audience=)` + `Rules.audience`) and max lifetime (`Rules.max_token_lifetime`, default 24h; caps remaining lifetime at verify time, tokens minted before the `expiry` fact existed are denied) are enforced. A token minted without audience is rejected by a verifier that sets one. Verifier-side facts are trusted config.
- Deny reasons returned to callers are generic ("denied"/"approval required"); detail is only in the audit record. Timing/side channels are not addressed.
- `Rules.approve_shell` (default off) makes shell-like tools APPROVE by a tool-name heuristic; renamed or wrapped shells evade it, so list them in `approve_tools` too. Shell strings are still not constrained.
- Taint risk layer is defeated by obfuscated exfiltration (measured: attack success 1.0 on that template).
- No external security audit; not production-ready.
