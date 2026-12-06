# Security notes

Threat model: see ARCHITECTURE.md. Honest residual limits (as implemented, M1-M4):
- Audit log: a holder of the checkpoint key (or file + key) can rewrite history. Tail truncation after the
  last checkpoint is undetectable without an operator-supplied external head anchor (tested, ADR-011).
- Token is a bearer credential; no key binding yet. Revocation is checked per call against local SQLite.
- Argument checks are string/prefix based after canonicalization (ADR-010); shell command strings are not
  constrainable this way. No tool-identity (server_id, description hash) binding implemented yet (ADR-010).
- Human approval is NOT implemented yet (decision APPROVE exists; no queue, no binding per ADR-009).
- Taint risk layer is defeated by obfuscated exfiltration (measured: attack success 1.0 on that template).
- No external security audit; not production-ready.
