# AgentGuard Phase 0: Literature and Standards Review

Date: 2026-12-07. Method: each entry below was opened (WebFetch) or appeared in a search result in this session. Confidence = how sure I am the entry is accurately characterised: **H** = abstract/spec text read directly; **M** = read abstract only, or claim partly from search snippet; **L** = search snippet only. Nothing here claims novelty for AgentGuard. Dates are as shown on the pages. 2026 arXiv items are non-peer-reviewed preprints; only abstracts/spec pages were read.

## 1. Standards

**MCP authorization.** Current protocol version is **2026-07-28** (versioning page, H). Previous: 2025-11-25. I read the *draft* authorization page (which uses 2026-07-28 in its examples) and the 2025-11-25 page; I did not open the dated 2026-07-28 URL itself, so treat differences between draft and final as unverified.
- Authorization is OPTIONAL; applies to HTTP transports only; stdio SHOULD NOT use it (H).
- MCP server = OAuth 2.1 resource server (draft-ietf-oauth-v2-1-13); MUST implement RFC 9728 protected-resource metadata; clients MUST send RFC 8707 `resource`; PKCE S256; tokens MUST be audience-validated; token passthrough forbidden (H).
- Client registration: Client ID Metadata Documents preferred; Dynamic Client Registration (RFC 7591) deprecated as of 2026-07-28; RFC 9207 `iss` mix-up validation added (H, draft page).
- Scopes: coarse `scope` strings, `insufficient_scope` 403 step-up flow (H).
- **What it does not cover** (my reading of the text; the spec does not list these as non-goals explicitly): authorization-server internals are out of scope; no per-tool-call/argument-level policy (scopes only); no agent-identity or delegation chain model; no human-approval protocol; no audit-log format (security-best-practices page only recommends logging elevation events); no defence against prompt injection or tool poisoning; stdio servers get no standard auth.

**OWASP Top 10 for LLM Apps 2025** (H): LLM01 Prompt Injection, LLM02 Sensitive Info Disclosure, LLM03 Supply Chain, LLM04 Data/Model Poisoning, LLM05 Improper Output Handling, **LLM06 Excessive Agency**, LLM07 System Prompt Leakage, LLM08 Vector/Embedding Weaknesses, LLM09 Misinformation, LLM10 Unbounded Consumption. https://genai.owasp.org/llm-top-10/
- LLM06 root causes: excessive functionality, permissions, autonomy. Mitigations: minimal tools, least-privilege downstream, human approval for high-impact actions, **enforce authorization downstream, not via the LLM**, logging/rate limiting (H). https://genai.owasp.org/llmrisk/llm062025-excessive-agency/ . This is the direct requirements source for AgentGuard.

**OWASP Top 10 for Agentic Applications 2026** (page dated 2025-12-09; ASI01 and ASI02 details M). ASI01 Agent Goal Hijack (mitigations: least privilege, human approval for high-impact actions, log goal state/tool patterns, alert on drift); ASI02 Tool Misuse and Exploitation (from search summary only). I did not retrieve the ASI03-ASI10 names; do not cite them from this note. https://genai.owasp.org/agentic-applications-2026/asi01-agent-goal-hijack/ , https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/

**NIST.**
- SP 800-207 Zero Trust Architecture (Rose, Borchert, Mitchell, Connelly; Aug 2020) (H): per-request verification, no trust from network location; policy engine / policy enforcement point split. Relevant as the architectural vocabulary; it predates agents. https://csrc.nist.gov/pubs/sp/800/207/final
- AI RMF 1.0 (26 Jan 2023) and GenAI Profile NIST AI 600-1 (26 Jul 2024); page says RMF is being revised (H). Governance-level; not an enforcement spec. https://www.nist.gov/itl/ai-risk-management-framework
- **NIST "Design Tenets for Agent Identity Management Systems"** (Booth, Fisher, Galluzzo, Clancy; 2026-10-27) (H): per-agent verifiable identity linked to humans, short-lived revocable continuously checked authorization, escalate high-risk to humans, separate policy from reasoning engine with deterministic decisions, tamper-evident append-only evidence independent of the agent. Near-1:1 with AgentGuard's feature list. https://www.nist.gov/blogs/cybersecurity-insights/design-tenets-agent-identity-management-systems
- NCCoE concept paper "Accelerating the Adoption of Software and AI Agent Identity and Authorization" (Feb 2026; comments to 2 Apr 2026; SP 1800-series planned) (M, search result only, PDF not opened). https://www.nccoe.nist.gov/projects/software-and-ai-agent-identity-and-authorization
- CAISI AI Agent Standards Initiative (17 Feb 2026) and AgentDojo-based hijacking evaluations (L: search snippets and a CSA note only).

## 2. Authorization primitives

| Item | Finding | Relevance to AgentGuard | Conf. |
|---|---|---|---|
| Macaroons (Birgisson, Politz, Erlingsson, Taly, Vrable, Lentczner; NDSS 2014) https://research.google/pubs/macaroons-cookies-with-contextual-caveats-for-decentralized-authorization-in-the-cloud/ | Bearer credentials built from chained HMACs; anyone can add caveats (attenuate) but not remove them. | Natural model for scoped, attenuable agent tokens. Verification needs the root secret (not third-party verifiable). Still bearer tokens. | H |
| Biscuit https://doc.biscuitsec.org/ | Public-key verifiable tokens, offline attenuation, policy in a logic language (I did not confirm Datalog from this page). | Public-key verifiability suits a gateway plus separate services. | M |
| UCAN v1.0.0 https://github.com/ucan-wg/spec | DID-identified, public-key verifiable delegable capabilities; delegation and invocation required; revocation recommended. | Closest design match for delegation chains between agents. Ecosystem is small. | M |
| ZCAP-LD / Authorization Capabilities v0.4.0 (W3C CCG work item, draft) https://w3c-ccg.github.io/zcap-spec/v0.4.0/ | Linked delegation documents with caveats and signed invocation. | Same family as UCAN; draft status, low adoption. | M |
| Cedar (Cutler et al., arXiv 2403.04651, 2024) https://arxiv.org/abs/2403.04651 | Policy language, formalised in Lean, Rust impl, analysable; authors report faster than OpenFGA and Rego. Benchmark is authors' own. | Strong candidate for the deterministic policy core (default-deny, forbid-overrides-permit, analysable). | H |
| OPA / Rego https://www.openpolicyagent.org/docs/policy-language | Declarative policy language. I could not confirm determinism or CNCF status from this page. | Mature alternative; larger ecosystem than Cedar. | M |
| Zanzibar (Pang et al., USENIX ATC 2019) https://research.google/pubs/zanzibar-googles-consistent-global-authorization-system/ ; OpenFGA (not fetched: https://openfga.dev/docs/intro returned 404) | Relationship-based access control at Google scale. | Useful only if AgentGuard needs ReBAC (user/resource relations); OpenFGA claims unverified here. | M (Zanzibar), L (OpenFGA) |
| RFC 6962 CT v1 (2013, Experimental) https://www.rfc-editor.org/rfc/rfc6962.html ; RFC 9162 CT v2.0 (Dec 2021, Experimental, obsoletes 6962) https://www.rfc-editor.org/rfc/rfc9162.html | Append-only Merkle tree, inclusion and consistency proofs, signed tree heads. | Reference design for tamper-evident audit log; hash-chain alone gives no cheap consistency proofs. | H |
| Crosby and Wallach, "Efficient Data Structures for Tamper-Evident Logging", USENIX Security 2009 https://www.usenix.org/conference/usenixsecurity09/technical-sessions/presentation/efficient-data-structures-tamper-evident | Tree-based history structure; logarithmic audit/lookup vs linear for plain hash chains. | Justifies Merkle over a linear hash chain. | M (PDF unreadable; from search snippet and slides listing) |

Inference (not sourced): a gateway-written log is tamper-evident only if its head hash is anchored outside the gateway's trust domain.

## 3. Agent security papers

| Paper (authors, year) URL | Finding | Relevance | Conf. |
|---|---|---|---|
| AgentDojo (Debenedetti, Zhang, Balunovic, Beurer-Kellner, Fischer, Tramer; 2024) https://arxiv.org/abs/2406.13352 | Dynamic benchmark for prompt-injection attacks/defences on tool agents; existing attacks compromise some properties but not others. | Primary evaluation harness. | H |
| InjecAgent (Zhan, Liang, Ying, Kang; 2024) https://arxiv.org/abs/2403.02691 | Indirect prompt-injection benchmark; ReAct GPT-4 attacked successfully 24% of the time. | Attack corpus. | H |
| Agent Security Bench, ASB (Zhang et al.; ICLR 2025) https://arxiv.org/abs/2410.02644 | Attacks up to 84.30% average ASR; current defences of limited effectiveness. | Second benchmark, includes memory/tool attacks. | H |
| Spotlighting (Hines et al.; 2024) https://arxiv.org/abs/2403.14720 | Input-marking transformations cut indirect-injection ASR from >50% to <2% (on GPT-family models, per abstract). | Probabilistic prompt-level defence; not a substitute for enforcement. | H |
| IsolateGPT (Wu, Roesner, Kohno, Zhang, Iqbal; NDSS 2025) https://arxiv.org/abs/2403.04960 | Execution isolation of third-party LLM apps; overhead <30% for most queries. The brief's "f-secure" name was not found; this is the IsolateGPT paper. | Isolation baseline. | H |
| ACE (Li, Mallick, Rose, Robertson, Oprea, Nita-Rotaru; 2025) https://arxiv.org/abs/2504.20984 | Shows attacks on IsolateGPT; two-phase abstract-then-concrete planning plus app isolation. | Architectural comparison point. | H |
| CaMeL, "Defeating Prompt Injections by Design" (Debenedetti, Shumailov, Fan, Hayes, Carlini, Fabian, Kern, Shi, Terzis, Tramer; 2025) https://arxiv.org/abs/2503.18813 | Separates control/data flow with capabilities; 77% of AgentDojo tasks with provable security vs 84% undefended. | Strongest "by design" baseline; needs a custom interpreter, which a gateway cannot add transparently. | H |
| FIDES, "Securing AI Agents with Information-Flow Control" (Costa et al., Microsoft; 2025) https://arxiv.org/abs/2505.23643 | Planner with confidentiality/integrity labels, deterministic policy enforcement. | Information-flow labels are a gap in plain token-scope systems. | H |
| Progent (Shi, He, Wang, Li, Wu, Guo, Song; 2025, rev. 2026) https://arxiv.org/abs/2504.11703 | Privilege control via rule policies (LLM-generated, SMT-checked updates); lowers ASR on AgentDojo and ASB. | Closest published system to static least-privilege tool authorization. | H |
| Task Shield (Jia, Wu, Qin, Squicciarini; 2024) https://arxiv.org/abs/2412.16682 | Checks each instruction/tool call against user goals; 2.07% ASR, 69.79% utility on AgentDojo (GPT-4o). | LLM-in-the-loop alignment check; non-deterministic. | H |
| AgentSpec (Wang, Poskitt, Sun; 2025) https://arxiv.org/abs/2503.18666 | DSL for runtime rules; blocks >90% unsafe code executions, ms overhead. | Rule-DSL prior art. | H |
| AgenTRIM (Betser et al.; 2026) https://arxiv.org/abs/2601.12449 | Offline tool-interface audit plus per-step least-privilege filtering; lowers ASR on AgentDojo. | This is the "tool-filtering" line of work. | H |
| AEGIS (Yuan, Su, Zhao; Mar 2026) https://arxiv.org/abs/2603.12621 | Pre-execution firewall for tool calls: scan, policy, human-approval hold, tamper-evident audit trail; reports 48/48 attacks blocked, 1.2% FPR, 8.3 ms. Numbers are the authors' own on their own test set. | **Overlaps heavily with AgentGuard's gateway, approval and audit scope.** | H (abstract) |
| Agentic Reference Monitor / Causality Laundering (Chinaei; 2026) https://arxiv.org/abs/2604.04035 | Provenance-tracking monitor including denial-feedback leaks. | Shows that denial responses themselves can leak; relevant to error design. | H |

## 4. Closest prior work to the research hypothesis

Hypothesis: adaptive behavioural risk scoring outperforms static authorization for agent tool calls.

**Assessment: the general idea is already published at the proposal/simulation level; I found no peer-reviewed, benchmark-based head-to-head of adaptive scoring vs static policy on AgentDojo/ASB-style tasks.** That absence reflects one session of searching (about 6 queries), not an exhaustive survey, so treat it as "not found", not "does not exist".

| Work | What it does | Evidence level | Conf. |
|---|---|---|---|
| SoK: Trust-Authorization Mismatch (Shi et al.; arXiv 2512.06914, 2025, rev. 2026) https://arxiv.org/abs/2512.06914 | Surveys >200 papers; argues static permissions are decoupled from runtime trustworthiness; calls for dynamic risk-adaptive authorization. | Position/SoK. States the hypothesis as a research direction. | H |
| TRAP, Trust Responsive Runtime Authorization (Shihab et al.; arXiv 2611.06996, Nov 2026) https://arxiv.org/abs/2611.06996 | Readiness score maps to authorization levels; restricts fast, escalates slowly; compared with static, trust-only, risk-only, symmetric policies. Advantage depends on abrupt degradation; under gradual degradation authority stays too high. | **Simulation only (100 Monte Carlo traces); no agent benchmark.** Closest direct comparison to the hypothesis. | H (abstract) |
| Agentic-ZTA (Roy, Praharaj, Gupta, Thuraisingham; arXiv 2610.05782, Oct 2026) https://arxiv.org/abs/2610.05782 | Multi-agent SP 800-207 loop combining trust scores into access decisions; 95.0% accuracy on a testbed. | Testbed on access-control scenarios, not LLM-agent attack benchmarks. | H (abstract) |
| Fortifying the Agentic Web (Huang et al.; arXiv 2508.12259, 2025) https://arxiv.org/abs/2508.12259 | DID/VC zero trust with behavioural attestation and sliding-window trust scores. | Conceptual. | H |
| Agentic AI IAM / Zero-Trust Identity Framework (Huang et al.; arXiv 2505.19301, 2025) https://arxiv.org/abs/2505.19301 | DID/VC identity, fine-grained access control; the dynamic trust-score detail came from a search snippet, not the abstract. | Conceptual. | M |
| Agent-ZTA (Khan, Syed; arXiv 2611.18999, Nov 2026) https://arxiv.org/abs/2611.18999 | Chain-aware zero trust; security events propagate across delegation chains and contain branches. | Conceptual, worked traces. | H (abstract) |
| Authorization Architectures for Tool-Using AI Agents (Surapani et al.; arXiv 2609.15906, Sep 2026) https://arxiv.org/abs/2609.15906 | Narrative review of 89 sources; names runtime enforcement and aggregation bounds as open gaps. Risk-scorer detail is from a search snippet only. | Review. | M |
| Governing at Machine Speed / AGIL (Bokkasam, Durgalakshmi; arXiv 2609.13466, 2026) https://arxiv.org/abs/2609.13466 | Five-layer architecture incl. risk classification and adaptive policy. | Self-declared theoretical proposal, no validation. | H |
| TraceAegis (Liu et al.; arXiv 2510.11203, 2025) https://arxiv.org/abs/2510.11203 | Provenance-based hierarchical behavioural anomaly detection on agent traces, own benchmark. | Empirical; detection, not authorization. | H (abstract) |
| Trajectory Guard (Advani; arXiv 2601.00516, 2026) https://arxiv.org/abs/2601.00516 | Siamese recurrent autoencoder flags off-task/malformed plans; F1 0.88-0.94; 32 ms. | Empirical anomaly detection. | H |
| Praetor / "Enforcing Benign Trajectories" (Dang; arXiv 2604.26274, 2026) https://arxiv.org/abs/2604.26274 | Learns a parameterised automaton from benign traces, enforces per call; ASB ASR down to 5.6%, ~2.2 ms; synonym substitution evades parameter bounds 18% of the time. | Empirical on ASB; a learned-baseline (behavioural) guard, but a hard allow/deny automaton, not an adaptive score. | H |
| Content-Aware Attack Detection in Tool-Call Traffic (arXiv 2605.11053, 2026) https://arxiv.org/pdf/2605.11053 | Empirical study of detection features; search snippet only. | Empirical. | L |

Takeaways:
1. Behavioural anomaly detection on tool traces exists with benchmarks (TraceAegis, Trajectory Guard, Praetor).
2. Risk-adaptive authorization exists as proposals plus one simulation study (TRAP).
3. Not found: a controlled comparison of the same agent+attack suite under (a) static scoped-token policy, (b) static policy plus behavioural score, with utility, ASR, false-positive and latency reported. That gap is where a defensible AgentGuard study could sit, but I cannot rule out that it exists.

## 5. Gaps and open questions

- Evaluation: does a risk score add anything beyond deterministic policy plus argument validation, measured on AgentDojo/ASB with utility and FPR? TRAP's own result suggests gains depend on abrupt, not gradual, degradation.
- Adaptive attackers: Praetor's synonym-substitution result shows learned/lexical bounds are evadable. Adaptive attacks against a risk score (slow-drip, baseline poisoning) are untested in the sources I read. Note a score an attacker can learn from denials is also an oracle (cf. causality laundering).
- Determinism boundary: NIST tenets and OWASP LLM06 both say authorization decisions should be deterministic and outside the LLM. A learned score must therefore only tighten (escalate to human, narrow scope), never loosen, a deterministic decision. This is a design choice I recommend, not a finding.
- MCP gap: no standard for per-tool-call policy, delegation or audit format; own capability tokens vs OAuth scopes is open.
- Overlap risk: AEGIS covers gateway, approval and audit; differentiators would be capability tokens/revocation, externally anchored audit, and the scoring study.
- Not reviewed: RFC 8693, DPoP, SPIFFE, MCP tool-poisoning papers, OpenFGA docs, NCCoE paper body.

## 6. Source register

| # | Source | URL | Opened/seen | Conf. |
|---|---|---|---|---|
| 1 | MCP authorization (draft, 2026-07-28 examples) | https://modelcontextprotocol.io/specification/draft/basic/authorization | opened | H |
| 2 | MCP authorization 2025-11-25 | https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization | opened | H |
| 3 | MCP versioning | https://modelcontextprotocol.io/specification/versioning | opened | H |
| 4 | MCP security best practices (draft) | https://modelcontextprotocol.io/specification/draft/basic/security_best_practices | opened | H |
| 5 | OWASP LLM Top 10 2025 | https://genai.owasp.org/llm-top-10/ | opened | H |
| 6 | OWASP LLM06 Excessive Agency | https://genai.owasp.org/llmrisk/llm062025-excessive-agency/ | opened | H |
| 7 | OWASP Agentic Top 10 2026 (ASI01 page) | https://genai.owasp.org/agentic-applications-2026/asi01-agent-goal-hijack/ | search result | M |
| 8 | OWASP Agentic Top 10 resource page | https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ | opened | M |
| 9 | NIST SP 800-207 | https://csrc.nist.gov/pubs/sp/800/207/final | opened | H |
| 10 | NIST AI RMF | https://www.nist.gov/itl/ai-risk-management-framework | opened | H |
| 11 | NIST agent identity design tenets | https://www.nist.gov/blogs/cybersecurity-insights/design-tenets-agent-identity-management-systems | opened | H |
| 12 | NCCoE agent identity project | https://www.nccoe.nist.gov/projects/software-and-ai-agent-identity-and-authorization | search result | M |
| 14 | Macaroons | https://research.google/pubs/macaroons-cookies-with-contextual-caveats-for-decentralized-authorization-in-the-cloud/ | opened | H |
| 15 | Biscuit docs | https://doc.biscuitsec.org/ | opened | M |
| 16 | UCAN spec | https://github.com/ucan-wg/spec | opened | M |
| 17 | ZCAP v0.4.0 | https://w3c-ccg.github.io/zcap-spec/v0.4.0/ | opened | M |
| 18 | Cedar | https://arxiv.org/abs/2403.04651 | opened | H |
| 19 | OPA Rego | https://www.openpolicyagent.org/docs/policy-language | opened | M |
| 20 | Zanzibar | https://research.google/pubs/zanzibar-googles-consistent-global-authorization-system/ | opened | M |
| 21 | RFC 6962 | https://www.rfc-editor.org/rfc/rfc6962.html | opened | H |
| 22 | RFC 9162 | https://www.rfc-editor.org/rfc/rfc9162.html | opened | H |
| 23 | Crosby and Wallach 2009 | https://www.usenix.org/conference/usenixsecurity09/technical-sessions/presentation/efficient-data-structures-tamper-evident | search result | M |
| 24-37 | arXiv: 2406.13352, 2403.02691, 2410.02644, 2403.14720, 2403.04960, 2504.20984, 2503.18813, 2505.23643, 2504.11703, 2412.16682, 2503.18666, 2601.12449, 2603.12621, 2604.04035 | https://arxiv.org/abs/<id> | opened | H |
| 38-48 | arXiv: 2512.06914, 2611.06996, 2610.05782, 2508.12259, 2505.19301, 2611.18999, 2609.15906, 2609.13466, 2510.11203, 2601.00516, 2604.26274 | https://arxiv.org/abs/<id> | opened | H/M per section 4 |

**Not verified / do not cite without checking:** OpenFGA (docs URL 404); Crosby-Wallach authors/pages beyond the USENIX listing (PDF unreadable); CAISI details; ASI02-ASI10 content; the brief's "f-secure" name (not found); any "tool-filtering" paper other than AgenTRIM and AgentDojo's baseline defence; Biscuit's use of Datalog; OPA's determinism/CNCF status; the 2026-07-28 final authorization page (draft read instead).
