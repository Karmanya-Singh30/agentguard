# REVIEW-1: Phase 1 spec, independent critical review (2026-12-07)

Reviewed: all spec docs (ARCH = docs/ARCHITECTURE.md). One external page was read: the Biscuit Datalog reference, https://doc.biscuitsec.org/reference/datalog (**[B]**). Each finding is tagged **Fact** (stated in a file or in [B]) or **Inference** (my reasoning).

## Critical

### C1. The PDP is split across two engines with no defined boundary
- **Evidence:** ARCH §Data flow step 1 puts "argument constraints, max-calls" in token checks. ARCH §Alternatives adds a "small Python rule layer". PROJECT §Product item 2 outputs `allow | deny | approve`. [B]: Biscuit policies are only allow/deny, and fact types are int, string, bytes, date, bool and set, with no map type. (Fact)
- **Why it matters:**
  - `approve` cannot come from Biscuit, so a second, unspecified policy language decides it.
  - `max-calls` is state, and a stateless token cannot count.
  - Nested JSON arguments do not map to facts without a flattening scheme.
  - The "no widening" test does not cover the Python layer. (Inference)
- **Fix:** Before M1 code, write a one-page PDP contract:
  1. Biscuit answers yes/no on scope only.
  2. Python may only tighten that answer, to approve or deny. Put both in one `combine()` function under the ADR-002 property test.
  3. The authorizer injects a call count from SQLite, as `calls(lineage, n)`. It increments the count atomically (`BEGIN IMMEDIATE`) and keys it on the root revocation id, so child tokens spend the parent's budget.
  4. Arguments are flattened deterministically, as `arg("path", "/x")`. Anything that cannot be represented is denied.

### C2. The adaptive-vs-static study proves its own premise
- **Evidence:**
  - ADR-002: risk only tightens.
  - ADR-005: deterministic replay of scripted traces.
  - competitors §7: "scripted attacks are not adaptive".
  - RESEARCH §Spot-checked: TRAP's advantage is "only under abrupt degradation". (Fact)
- **Why it matters:**
  - Under tighten-only, adaptive is ≥ static on blocking and ≤ static on utility *by construction*. The RESEARCH §Hypothesis "reduces unauthorized actions" is therefore guaranteed, not tested.
  - Replay is counterfactually invalid after the first deny or hold, because the real agent would have reacted.
  - Scripted "inject, then exfiltrate" traces are abrupt, which is exactly TRAP's favourable regime.
  - One author writes the traces, the features and the thresholds, so overfitting is likely. (Inference)
- **Fix:**
  1. Ask whether adaptive beats a **sweep of static strictness levels**, such as more tools placed behind approval. Report ASR-vs-FPR frontiers.
  2. Pre-register features and thresholds in DECISIONS before running held-out traces written by someone else.
  3. Add gradual and slow-drip traces.
  4. End each trace at its first non-allow.
  5. Define "acceptable utility cost" as a number.
  6. State that replay cannot test adaptive attackers.

## High

### H1. Approval has a time-of-check/time-of-use (TOCTOU) gap and is not bound to the call
- **Evidence:** ARCH §Data flow step 4 says only "pending record; human resolves; timeout = deny". (Fact)
- **Why it matters:** Nothing binds the approval to the exact arguments, the tool, the token or a single use. The token can also be revoked or expire while the call waits. (Inference)
- **Fix:**
  - The approval record stores a hash of the canonical arguments, the tool identity, the revocation ids and the expiry, plus a nonce.
  - Each approval is single-use.
  - At execution, re-run the PDP and the revocation check and compare the hash.
  - Log the approver's identity.

### H2. Tool identity is a bare name, so tool poisoning and rug-pulls are unmodelled
- **Evidence:** ARCH uses `right(tool, name)`. The threat model has no malicious-server row. literature §5 lists "MCP tool-poisoning papers" as "Not reviewed". (Fact)
- **Why it matters:** Another server, or an updated one, can expose the same name with a different schema or behaviour, and the token would still authorize it. (Inference)
- **Fix:** Define tool identity as (server id, name, hash of the schema and description), pinned at mint time. Deny on mismatch, and add the threat row.

### H3. Arguments are not canonicalized, and shell arguments are opaque
- **Evidence:** [B] string predicates are `starts_with`, `contains` and `matches`. PROJECT §Problem names shell as a target. (Fact)
- **Why it matters:** `starts_with("/data/")` passes `/data/../etc/passwd`, encoded paths, Unicode look-alikes and symlinks. A shell string cannot be constrained meaningfully by these predicates. (Inference)
- **Fix:**
  - Canonicalize each type before injecting facts: `realpath` for paths, parse-and-normalize for URLs, NFC for strings.
  - Make shell approve-only.
  - Add a bypass test corpus.

### H4. The audit "external anchor" is not external, and the chain tail can be truncated
- **Evidence:** ADR-003 anchors to "file/stdout/git tag" with checkpoints every N records. literature §2 requires the anchor to be "outside the gateway's trust domain". (Fact)
- **Why it matters:**
  - A local file or tag shares the gateway's trust domain.
  - Records after the last checkpoint can be deleted without detection.
  - A checkpoint key stored next to the issuer key means one compromise forges both.
  - "Canonical JSON" is unspecified, so floats and key order will break verification. (Inference)
- **Fix:**
  - Use RFC 8785 JCS for canonical JSON.
  - Keep the checkpoint key separate from the root key.
  - Anchor on a time or count trigger to a target the gateway user cannot write.
  - Fail closed on audit-write failure.
  - Log the decision before acting and the outcome after.
  - State the truncation window in SECURITY.md.

### H5. Positioning: two of the three "defensible angles" belong to the library or are trivial
- **Evidence:** PROJECT §Honest positioning lists attenuation "fuzzed for escalation" and "measured revocation latency". [B]: "adding a block can only restrict what a token can do". (Fact)
- **Why it matters:**
  - Fuzzing attenuation tests Biscuit, not AgentGuard.
  - Revocation against an in-process set takes microseconds, so measuring it shows nothing.
  - That leaves only the study, which is flawed as designed (C2).
  - The comparisons with agentgateway, AEGIS and Permit.io rest on what pages did not mention, or on marketing (competitors §1 and §4). (Inference)
- **Fix:**
  - Lead with the corrected study.
  - Fuzz your own layers: the tighten layer, flattening, canonicalization and approval binding.
  - Measure revocation across processes with caches, or drop it as a differentiator.
  - Read agentgateway's CEL docs and Invariant's flow rules before claiming any gap.

### H6. M1-M5 does not fit 3-5 weeks for one developer
- **Evidence:** TASKS puts in M3 the gateway, approvals and MCP proxy; in M4 the study and an AgentDojo spike; in M5 the dashboard, Docker, CI, report and video. (Fact)
- **Why it matters:** An MCP proxy that handles stdio and HTTP, JSON-RPC and streaming is a project in itself. The C2 study needs held-out traces and parameter sweeps. (Inference)
- **Fix:**
  - MVP = M1 + M2 + M4 using an SDK hook only.
  - A stdio-only proxy is stretch work.
  - Cut the dashboard, video and Docker.
  - Timebox each milestone, with a kill criterion for the AgentDojo spike.

## Medium

### M1. Audience and token binding are unspecified
- **Evidence:** ARCH threat row: "audience check ... bind to key later". [B] shows no native audience claim. (Fact)
- **Fix:** Make `check if audience(...)` mandatory in the authority block. Set expiry to 15 minutes or less. Note third-party blocks as the later route to proof-of-possession.

### M2. The confused deputy is unmodelled
- **Evidence:** The threat model covers gateway bypass only. (Fact)
- **Why it matters:** Tools act with the gateway's downstream credentials, not the caller's scope. (Inference)
- **Fix:** Scope downstream credentials per tool, pass the token lineage downstream, and add a threat row.

### M3. Baselines are undefined
- **Evidence:** ADR-005 lists "static least-privilege (Progent/AgenTRIM style)" separately from "static AgentGuard". literature §3: Progent uses LLM-generated policies. (Fact)
- **Why it matters:** No document says how the two baselines differ, and Progent is not LLM-free.
- **Fix:** Define each baseline as a concrete policy file, and merge or distinguish them explicitly.

### M4. Replay determinism and the meaning of the CIs
- **Evidence:** competitors §7 says "exact confidence intervals". ADR-005 requires "with CIs". (Fact)
- **Why it matters:** Deterministic replay has no run-to-run variance, and expiry checks read the real clock. (Inference)
- **Fix:** Inject the clock as a fact, bootstrap the CIs over traces, and report the number of traces.

### M5. Denials and risk scores act as an oracle
- **Evidence:** The causality-laundering paper (literature §3 and §5) raises this, and ARCH is silent on it. (Fact)
- **Fix:** Return uniform denials to the agent, keep the detail in the audit log only, and never expose scores.

## Low
- **L1.** ADR-001 says "Verified" but the repo holds only docs (Fact). Commit the spike script and output.
- **L2.** literature §6 marks Biscuit Datalog unverified; ARCH assumes it (Fact). [B] confirms it; update the note.
- **L3.** SECURITY.md (ADR-003) and PROGRESS.md do not exist (Fact). Create in M1.
- **L4.** Approval "rate limit" is undefined (Fact). Cap pending approvals per lineage; overflow = auto-deny + log.

Not verified: `biscuit-python` API surface; agentgateway/Permit.io features beyond pages read.
