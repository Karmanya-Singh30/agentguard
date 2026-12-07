# Security notes

Threat model: see ARCHITECTURE.md. Honest residual limits (as implemented, M1-M4):
- Audit log: with the signing key, history can be rewritten; without it, forged logs fail verification (checkpoints required every `every` records), but rollback to an earlier valid checkpoint needs an external anchor. Tail truncation after the
  last checkpoint is undetectable without an operator-supplied external head anchor (tested, ADR-011).
- Token is a bearer credential; no key binding yet. Revocation is checked per call against local SQLite.
- Argument checks are string/prefix based after canonicalization (ADR-010); shell command strings are not
  constrainable this way. No tool-identity (server_id, description hash) binding implemented yet (ADR-010).
- Approvals (approvals.py, ADR-009) and tool-identity pinning (identity.py, ADR-010) are implemented as standalone modules with tests but are NOT integrated into decide() or any gateway; consume() atomicity relies on SQLite BEGIN IMMEDIATE and was tested sequentially only. Approval rows are HMAC-tagged; with the default random key they become unusable after restart.
- Taint risk layer is defeated by obfuscated exfiltration (measured: attack success 1.0 on that template).
- No external security audit; not production-ready.
