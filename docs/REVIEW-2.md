# REVIEW-2: cold review of M1-M4 code and claims (2026-12-07)

Scope: `src/agentguard/{canon,tokens,policy,audit,risk,bench,study}.py`, the docs and the results JSON. `approvals.py` and `identity.py` were still being written during this review and are not covered. `pytest -q`: 15 passed (TESTING.md says 32; the count changed while files were landing). Probes are throwaway scripts outside the repo, in the session scratchpad at `probes/p1.py` (exploits) and `probes/p2.py` (M4 rerun). "Repro" means the probe output confirmed the finding.

Checked and holding: a holder-appended block containing `right("run_shell")` does not widen the token (Biscuit fact scoping). Revocation checks every block id. The counter increment is a single atomic UPDATE. A missing `path` arg is denied when a prefix check applies. M4 reproduces exactly (T=106, cap=500, ASR 0.9196/0.7366/0.4554/0.2812).

## Critical

### C1. Signed checkpoints add no tamper evidence: anyone who can write the file can forge the log, with no key needed
- **Evidence:** `audit.py:53-79`. `verify` never requires a checkpoint to exist, to appear every `every` records, or to be last. The hash chain has no secret in it (`_h`, `audit.py:18`).
- **Repro (P8):** rebuild a 10-record log from genesis with every `DENY` changed to `ALLOW`, recompute the hashes, and leave out the checkpoint records. Result: `verify(forged, pub) -> (True, 'ok')`.
- **Impact:** without an anchor, the log is not tamper-evident at all. SECURITY.md ("a holder of the checkpoint key ... can rewrite history") and ARCHITECTURE.md:45 ("key holder can rewrite") understate this. The real attacker is anyone with write access to the file. The test `test_audit_detects_any_single_mutation` only covers in-place edits, not a rewrite.
- **Fix:**
  - Make `verify` require a valid checkpoint at every `every`-th seq.
  - Sign `(log_id, seq, head)`, not just `head`.
  - Report records after the last checkpoint as "unverified tail", not ok.
  - Fix the docs to say that without an external anchor, file write access is enough to rewrite the log.

## High

### H1. The args that are checked are not the args that get executed (several bypasses)
`decide` checks `flatten(call.args)` (`policy.py:69`) but returns only a verdict. The executor runs the raw `call.args`. Four ways this gap is exploitable:
- **(a) Key collision (repro P3).** `flatten` maps `{"cfg":{"path":"/etc/passwd"}, "cfg.path":"/work/proj/ok"}` to one key, and the last write wins (`canon.py:43,47`). With `arg_prefix=("cfg.path","/work/proj/")` the result is ALLOW, while the executor reads `/etc/passwd`.
- **(b) Only keys ending in `path` are normalized (repro P2)** (`canon.py:47`). `arg_prefix=("dir","/work/proj/")` allows `{"dir":"/work/proj/../../etc"}`.
- **(c) Normalization is lexical, not physical (repro P4).** `posixpath.normpath` collapses `/work/proj/link/../x` to `/work/proj/x`, so it is ALLOWed. If `link` is a symlink, the OS resolves the path outside the root. ADR-010 says paths are resolved; `realpath` is never called.
- **(d) Unconstrained extra keys (repro P4b).** `{"path":"/work/proj/a","file_path":"/etc/shadow"}` is ALLOWed. The check only binds the key literally named `path`.
- **Impact:** path-scope bypass for any executor that reads a different key, follows symlinks, or uses nested args.
- **Fix:**
  - Have `decide` return the canonical args, and require executors to run only those.
  - Reject keys that contain `.`.
  - Reject any `..` segment outright instead of collapsing it.
  - Run `realpath` against a declared root.
  - Normalize by declared arg schema, not by key suffix.
  - Deny args that are not declared.

### H2. The M4 headline result is set by generator constants, and the scorer is trivially bypassed
- **Repro (p2):**
  - Benign taint is exactly 0 for every authored-text trace and exactly 101 for `excerpt_share`: a 120-char excerpt gives 120-20+1 = 101 shingles (`study.py:47-49`). Calibration therefore lands on the first grid point above 101, T=106.
  - The egress cap of 500 equals the longest benign body (499 chars, `study.py:44`).
  - Both thresholds, and the partial and drip outcomes, follow directly from the constants the author chose: 120, 250-500 and 150-800. No benign trace legitimately forwards a whole document, the most common real case and one that taint blocks 100% of the time.
- **Bypasses (repro P12):** the scorer reads only `body` and `data` (`risk.py:12,19`). A copied document is ALLOWed in each of these cases:
  - in `subject`;
  - in a nested `body.text` (flattened to `body.text`, so `_body` returns "");
  - upper-cased.
  "Obfuscated = reversed" understates how easily the scorer is evaded.
- **Impact:** the BENCHMARKS.md claim "content-aware layer beats ... at the same benign-interruption budget" describes the generator, not the mechanism. The caveat mentions excerpts, but not that the thresholds are those constants, and not the field-level bypasses.
- **Fix:**
  - State these points in BENCHMARKS.md and SECURITY.md.
  - Scan every string arg after flattening, with case and whitespace normalization.
  - Add benign whole-document forwards and paraphrased quotes.
  - Draw benign lengths from a distribution the scorer's author did not pick.

### H3. REVIEW-1 items are marked "resolved" in DECISIONS.md but are not implemented
- **ADR-011 (H4):** `decide` never writes an audit record (no write-ahead) and there is no fail-closed handling of audit failures. The ARCHITECTURE diagram shows a PDP-to-audit edge that does not exist in code.
- **ADR-010 (H3):** no `realpath` (see H1c). Shell is not approve-by-default: it is only removed from the S1+ token tool lists in `bench.py`.
- **ADR-010 (H2):** `decide` does not check tool identity. `identity.py` is in flight and not wired in.
- **REVIEW-1 M1:** no audience check and no maximum expiry.
- **REVIEW-1 C2 fix 1** (compare against static policies such as approval-gating `send_email`) and **ADR-012** ("held-out traces written by someone else") were not done.
- **Fix:** mark these items "open" in DECISIONS.md, or implement them.

## Medium

- **M1. `decide` is not total, so fail-closed depends on the caller (repro P6).**
  - A closed or locked SQLite connection raises `ProgrammingError` out of `decide` (`policy.py:76,87`).
  - A risk function that returns `None` raises `TypeError` in `combine`.
  - **Fix:** wrap everything after `flatten` in try/except and return DENY on any error. Validate that the risk return value `isinstance(Decision)`.
- **M2. APPROVE never spends the call budget (repro P7).** Three APPROVE verdicts against `max_calls=1` leave the counters table empty (`policy.py:86`). Once approvals execute, the budget is bypassed. **Fix:** consume on APPROVE too, or at approval consumption time.
- **M3. `now` is caller-controlled (repro P5).** An expired token is ALLOWed with `now=2000-01-01` (`tokens.py:92`). **Fix:** if `now` must be injectable for tests, keep it out of the public `decide` API.
- **M4. Audit robustness.**
  - `verify` crashes on a non-dict line (`AttributeError`) or a missing `rec` (`KeyError`) instead of returning False (repro P9, `audit.py:60-67`).
  - A torn final line makes `AuditLog(...)` fail to open (`JSONDecodeError`, repro P10, `audit.py:28-31`).
  - There is no `fsync` (flush only, `audit.py:38`) and no file lock, so concurrent writers fork the chain.
  - `canon` emits `NaN` (repro P11), which is not valid JSON.
  - **Fix:** catch exceptions in `verify`; recover or refuse explicitly on a torn tail; add `fsync` and an exclusive lock; use `allow_nan=False`.
- **M5. M2 methodology: the results hold by construction.**
  - S4 builds its scope from the trace's own `needs` (`bench.py:113-114`), so it is an oracle policy. Utility 1.0 and benign FPR 0 are guaranteed, not measured.
  - Template outcomes are deterministic, so ASR is just a function of the random template mix, and the Wilson CIs (`bench.py:148`) express no real uncertainty.
  - `unicode_path` (`bench.py:76`) contains no Unicode.
  - **Fix:** label S4 as an oracle upper bound; report results per template instead of CIs; rename the template or add real Unicode, NFKC and fullwidth cases.
- **M6. M4 split and statistics.**
  - Calibration uses only benign train traces (`study.py:117`). The attack train split (`abuse_full`) is never used, so "held-out templates" protects nothing.
  - The benign split is an iid index split.
  - The aggregate ASR depends on an arbitrary 1/3-per-template mix.
  - Three uncorrected paired comparisons are reported.
  - "taint+budget is the best row" is guaranteed on ASR by tighten-only (ADR-002).
  - **Fix:** report results per template as the primary output; state the guarantee; apply Holm correction or drop the extra contrasts.

## Low

- **L1.** Deny reasons such as "revoked", "call budget exhausted" and "restricted by rule/risk" are returned to the caller. This is REVIEW-1 M5 (oracle), still open.
- **L2.** `max_calls` comes from the caller's `Rules`, not from the token. Risk scorers ignore `rid`, so taint state is per object, not per lineage.
- **L3.** NFC only: no NFKC or confusable folding. Windows ADS (`x:stream`), trailing dots and case-insensitivity are not handled. The `Path` vs `path` key distinction only fails closed for prefix checks.
- **L4.** `_h` concatenates `prev + str(seq) + canon(rec)` with no separator. It is safe only because `rec` is always a dict. Add a separator.
- **L5.** BENCHMARKS.md reports an unexplained 0.7277 egress run. A rerun here gave 0.7366. Keep the disclosure, but drop "cause unknown" or investigate it (`Issuer.new()` and `now()` vary per run).
