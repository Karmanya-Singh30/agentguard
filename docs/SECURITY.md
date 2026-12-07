# Security notes

Threat model: see ARCHITECTURE.md. Honest residual limits (as implemented, M1-M4):
- Audit log: with the signing key, history can be rewritten; without it, forged logs fail verification (checkpoints required every `every` records), but rollback to an earlier valid checkpoint needs an external anchor. Tail truncation after the
  last checkpoint is undetectable without an operator-supplied external head anchor (tested, ADR-011).
- Token is a bearer credential; no key binding yet. Revocation is checked per call against local SQLite.
- Argument checks are string/prefix based after canonicalization (ADR-010); shell command strings are not
  constrainable this way. Tool-identity pinning is available via `evaluate(registry=, identity=)` (ADR-010).
- Approvals (approvals.py, ADR-009) and tool-identity pinning (identity.py, ADR-010) are wired into `evaluate(approvals=, registry=, identity=)` (not `decide()`; no gateway yet). An APPROVE verdict becomes ALLOW only by consuming a valid single-use bound approval; without an `approvals` object it stays APPROVE and the caller must not execute. consume() atomicity relies on SQLite BEGIN IMMEDIATE; a test runs 8 threads (separate handles, one DB file) and exactly one wins. Approval rows are HMAC-tagged; with the default random key they become unusable after restart.
- Token audience (`mint(audience=)` + `Rules.audience`) and max lifetime (`Rules.max_token_lifetime`, default 24h; caps remaining lifetime at verify time, tokens minted before the `expiry` fact existed are denied) are enforced. A token minted without audience is rejected by a verifier that sets one. The lifetime cap uses the host's real clock; a caller-supplied `now` cannot extend it. Verifier-side facts are trusted config.
- Deny reasons returned to callers are generic ("denied"/"approval required"); detail is only in the audit record. Timing/side channels are not addressed.
- `Rules.approve_shell` (default off) makes shell-like tools APPROVE by a tool-name heuristic; renamed or wrapped shells evade it, so list them in `approve_tools` too. Shell strings are still not constrained.
- Taint risk layer is defeated by obfuscated exfiltration (measured: attack success 1.0 on that template).
- No external security audit; not production-ready.
- Approvals (ADR-017): the approval is bound to the canonical (resolved, when `resolve_paths`) args that run; `Verdict.binding` on APPROVE is the hash to pass as `Approvals.request(bound=)`. An identity or `resolve_paths` mismatch between `request` and `evaluate` never matches (call stays APPROVE). `request` needs `requester`; `resolve` rejects an equal approver id, but any code holding the `Approvals` handle can still pick any other id: keep `resolve` on the human side of the trust boundary (no approver signing yet). Budget is spent only when a call is ALLOWed; if the write-ahead audit fails, the consumed approval and budget unit are restored. Path resolution remains a TOCTOU at execution time. DENY verdicts carry empty args.
- Audit writer (ADR-018): reopening refuses an unsigned tail; call `checkpoint()` before exit. `recover=True` signs up to
  `every` records nobody had signed, so use it only after a crash you can account for. A half-written last line is not
  repaired, even with `recover=True`: set the file aside and start a new one. `..` is rejected only for path-like
  argument names; `attenuate` refuses a prefix containing a slash on any other name, except non-`file:` URLs.
