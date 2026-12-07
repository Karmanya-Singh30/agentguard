# REVIEW-3: cold review of commit ca3932b (ADR-016 hardening) (2026-12-07)

Scope: the `ca3932b` diff and the code around it in `src/agentguard/{policy,tokens,approvals,identity,audit,canon}.py`, checked against `docs/REVIEW-2.md` and DECISIONS.md ADR-015/016. The changes under review: approvals wired into `evaluate()`, token audience, `max_token_lifetime`, generic deny reasons, and `approve_shell`. `pytest -q`: 44 passed. Probes are throwaway scripts outside the repo, in the session scratchpad at `probes3/p3.py` and `probes3/p3b.py`. "Repro" means the probe output confirmed the finding.

Checked and holding:
- **Forged facts in an appended block don't verify.** A holder-appended block containing `audience("gw-b")`, `presented_audience("gw-a")` or a short `expiry(...)` does not get a token past an audience or lifetime check (P1, all DENY). Biscuit scopes authorizer checks to the authority block plus the authorizer, so the new facts cannot be forged by the holder.
- **Audience binding works both ways.** A token with an audience is denied by a verifier with no audience. A token with no audience is denied by a verifier that has one.
- **Approvals cannot override DENY.** An approved call that a risk layer DENYs, or whose token is revoked, stays DENY (tests).
- **A broken approvals object fails closed.** `approvals=None` never turns APPROVE into ALLOW. An approvals object that raises gives DENY. `Approvals.consume` returns False on its internal errors, so the call stays APPROVE.
- **Single use holds under concurrency.** Eight threads, each with its own `Approvals` on one shared file DB and one shared key, consumed one approval: exactly 1 ALLOW and 7 APPROVE (P8). SECURITY.md still says this was "tested sequentially only". That statement is now conservative, though there is still no test for it in the repo.
- **Callers get generic reasons.** They see only `ok`, `approval required` or `denied`. The detail goes to the audit record. A failed audit write returns DENY with the generic reason.

No Critical or High findings.

## Medium

### M1. The approval is bound to the raw args, but the args executed are resolved: an approval TOCTOU when `resolve_paths=True`
- **Evidence:**
  - `approvals.bound_hash` hashes `flatten(call.args)` with `resolve=False` (`approvals.py:27`).
  - `_core` verifies the token against `flatten(call.args, rules.resolve_paths)` and returns those resolved args as `Verdict.args`, the args the executor must run (`policy.py:98,126-127`).
  - `consume` re-verifies the token against the unresolved args (`approvals.py:99`).
- **Repro (P5):** `write_file {"path": "x.txt"}`, approve-gated, `resolve_paths=True`.
  1. The first verdict is APPROVE with `.../A/x.txt`, and the human approves.
  2. The resolution context changes (here the working directory; in practice a symlink being retargeted).
  3. The same approval yields ALLOW with `Verdict.args = .../B/x.txt`.

  The human approved one file and a different one is executed.
- **Impact:**
  - The approval does not bind what is executed whenever path resolution is on, and resolution is the opt-in symlink defence from REVIEW-2 H1c.
  - The token's prefix checks still run on the resolved path, so this stays inside token scope. Within that scope, though, the approval guarantee (ADR-009: "bound to args") is broken.
- **Fix:**
  - Bind and check approvals against the same canonical args that `_core` verified. Pass `flat` (or `Rules.resolve_paths`) into `request`/`consume`/`bound_hash`.
  - Show the resolved args to the approver.
  - Document that resolution is a TOCTOU at execution time either way.

### M2. An approved call spends the call budget twice, so with `max_calls=1` an approve-gated call can never run
- **Evidence:** `_core` spends one budget unit for any non-DENY verdict, APPROVE included (`policy.py:124`), before it tries `approvals.consume` (`policy.py:126`). The natural flow makes two `evaluate` calls: evaluate → APPROVE → `request`/`resolve` → evaluate again. That spends two units.
- **Repro (P2):**
  - `max_calls=1`: 0 approved calls can execute.
  - `max_calls=2`: 1 can execute.
  - `max_calls=3`: 1 can execute.
  - Pre-approving without the first evaluate (P2b) uses one unit, but nothing documents that flow.
- **Impact:**
  - This fails closed, so it is not a bypass. It is a functional regression from combining REVIEW-2 M2's fix (APPROVE spends budget) with the new wiring.
  - Budgets on approve-gated tools are effectively halved.
  - The test `test_approval_not_spent_when_budget_exhausted` only covers the case where the budget is already exhausted.
- **Fix:** don't spend budget on a verdict that stays APPROVE. Spend only on ALLOW, including ALLOW-after-approval. If you want to rate-limit APPROVE requests, use a separate counter for them. Add a test: `max_calls=1` plus one approval gives exactly one ALLOW.

## Low

- **L1. The `approve_shell` heuristic misses common code-execution tool names (repro P3).**
  - Not flagged: `execute_code`, `run_python`, `python_repl`, `code_interpreter`, `start_process`, `interact_with_process`, `spawn`, `popen`, `run_script`, `cmdline`.
  - camelCase names are not flagged either (`RunCommand`, `executeCommand`), because `lower()` runs before the split on non-alphanumerics.
  - Look-alikes are not flagged: fullwidth `ｂａｓｈ` and Cyrillic `ѕhell`.
  - It is documented as a name heuristic and is opt-in, but the docstring's "renaming evades it" understates this: names that are normal, not renamed, miss it too.
  - **Fix:** split camelCase before lowercasing. Apply NFKC and reject non-ASCII names. Add `exec*`/`execute`, `run_*` with `code|script|python|process`, `spawn`, `popen`, `repl`, `interpreter`. Better still, treat this as approve-by-default for unknown tools rather than a blocklist.
- **L2. A residual oracle through `Verdict.args` on DENY (repro P4).**
  - The reason is generic now, but a DENY still returns the canonical args. With `resolve_paths=True`, those are `realpath`-resolved, so a denied call for `{"path":"secret.txt"}` returns the verifier's absolute working directory (and would return symlink targets).
  - `args == {}` also tells "unrepresentable/internal error" apart from other denials.
  - This only matters if `Verdict.args` reaches the agent.
  - **Fix:** return `{}` on every DENY. Keep the args hash in the audit record, which is already done.
- **L3. Approver authentication and accountability.**
  - `Approvals.resolve` accepts any non-empty approver string, so any code holding the `Approvals` handle can approve its own request (repro P7: approver `"the-agent-itself"`, then ALLOW).
  - The audit record for an approved ALLOW has `reason: "approved"` but no approval id and no approver (repro P10).
  - Now that approvals turn APPROVE into ALLOW, `resolve` is the only gate. Docs should state that it must not be reachable from the agent's side of the trust boundary.
  - **Fix:** record the approval id and approver in the decision audit record. Document the trust assumption, or sign approvals with an approver key.
- **L4. A failed audit write burns an approval that was already consumed (repro P9).** The approval is consumed inside `_core`, then the write-ahead audit fails and the verdict becomes DENY. A retry after the disk recovers gives APPROVE, so the human must approve again. This fails closed. **Fix:** consume in the same transaction as the audit write, or document it.
- **L5. An identity mismatch silently never matches (repro P6).** If `approvals.request` is called without `identity` but `evaluate` runs with `registry`/`identity`, the bound hashes differ and the call stays APPROVE forever. This fails closed, but it is easy to get wrong. **Fix:** have `evaluate` expose (or `request` derive) the exact binding, for example by returning the bound hash on APPROVE.
- **L6. The `max_token_lifetime` cap inherits REVIEW-2 M3 (repro P1b).** The cap is computed from the caller-supplied `now`. A 30-day token is ALLOWed with `now = +29d1h`. This is not new, but ADR-016 presents the cap as a guarantee. **Fix:** close M3 by taking the time from the host clock in the public API.
- **L7. Doc errors.**
  - README now says identity pinning is "wired in via `evaluate(approvals=...)`". It is wired via `registry=`/`identity=`, and the sentence still begins "exist as modules ... but are wired in".
  - SECURITY.md "tested sequentially only" is accurate for the repo's tests but now understated (see P8 above). Add P8 as a test rather than changing the wording.
  - ADR-016 does not mention that pre-ADR-016 tokens (no `expiry` fact) are denied under the default `Rules()`. SECURITY.md does mention it.
