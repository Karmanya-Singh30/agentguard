# AgentGuard Phase 0: Competitors, Benchmarks, Datasets

Date: 2026-12-07. Method: GitHub REST API (licence, pushed_at, archived) plus README/doc pages, all opened this session. "UNVERIFIED" = not confirmed from a page I opened. Last-activity = GitHub `pushed_at` (repo-level, not release date).

## 1. Landscape (open source)

| Project | Licence | Does | Does not (per pages read) | Last push | Maintained? |
|---|---|---|---|---|---|
| snyk/agent-scan (ex invariantlabs-ai/mcp-scan; old URL redirects) [1] | Apache-2.0 | Scans agents, MCP servers, skills for prompt injection/vulns | Scanner, not runtime authz; README says CLI output is "experimental" and may change | 2026-12-06 | Yes |
| invariantlabs-ai/invariant (Guardrails) [2] | Apache-2.0 | Rule engine as MCP/LLM proxy; flow rules across tool calls (`call -> call2`) | No signed credentials, revocation or approval flow found in README | 2026-01-12 | Stale (~11 months) |
| lasso-security/mcp-gateway [3] | MIT | Plugin MCP proxy; sanitises secrets/PII; reputation scanner | Not a policy/authz engine in README | 2026-01-22 | Stale (~10 months) |
| docker/mcp-gateway [4][5] | MIT | Containerised MCP servers, single gateway, credential injection, call logging/tracing, profiles | Docs list no authorization policy or approvals; "AI Governance" features are invite-only/sales | 2026-11-19 | Yes |
| microsoft/mcp-gateway [6] | MIT | K8s reverse proxy, routing, lifecycle, "authorization", telemetry | Needs Kubernetes; requires MCP `2026-07-28` clients, no legacy support | 2026-12-01 | Yes |
| agentgateway/agentgateway [7] | Apache-2.0 | Proxy for MCP/A2A/LLM; RBAC via CEL; JWT/API key/OAuth; OTel; rate limits; guardrail integrations; Linux Foundation project | Page mentions no audit log, human approval or revocation | 2026-12-06 | Yes (v1.8.1, 2026-12-01) |
| Cerbos [8] | Apache-2.0 (open-core) | Stateless PDP, YAML policies, CheckResources | Page does not describe MCP-specific features or audit logs; tagline only mentions agents | 2026-12-03 | Yes |
| Permit.io / OPAL [9][10] | OPAL Apache-2.0; Permit product SaaS/mixed (UNVERIFIED split) | Marketing page: MCP access control, human approval, audit, agent identities | Core product licence not stated on page read | OPAL 2026-11-30 | Yes |
| Aserto Topaz [11] | Apache-2.0 | Fine-grained app authorization | No agent/MCP features verified | 2026-12-03 | Yes |
| Oso (osohq/oso) [12] | Apache-2.0 | Legacy library | Repo archived; Oso Cloud status UNVERIFIED | 2026-10-22 | Archived |
| Arcade (arcade-mcp) [13] | MIT (framework) | Per-user OAuth for tools, token storage/refresh, secret hiding | Engine/cloud licence not stated; token auth, not tool-call policy | 2026-12-05 | Yes |
| Pomerium [14] | Apache-2.0 source; official builds under modified "Community License 1.0" | Identity-aware access proxy | No MCP/agent features on the page read | 2026-12-06 (v0.34.2) | Yes |
| NVIDIA-NeMo/Guardrails [15] | Apache-2.0 per README (GitHub API shows NOASSERTION) | Input/output/tool-call/tool-result rails; deterministic CEL rules need no LLM | App must enforce verdicts itself; no MCP mention; no signing, revocation or approvals on page | 2026-12-05 | Yes |
| guardrails-ai/guardrails [16] | Apache-2.0 | Validators hub, structured output | Tool-call authz not described; hosted inference ends 2026-08-25 per page | 2026-12-01 | Yes |
| meta-llama/PurpleLlama: LlamaFirewall, Prompt Guard 2 [17][18] | LlamaFirewall MIT; repo root is Llama 3.2 Community Licence (Prompt Guard model licence UNVERIFIED) | PromptGuard 2 classifier, AlignmentCheck CoT audit, CodeShield, regex, `scan_replay` | AlignmentCheck setup needs a Together API key (paid/external); authz not covered | 2026-12-04 | Yes |
| cisco-ai-defense/mcp-scanner [19] | Apache-2.0 | YARA, LLM and Cisco API engines; offline JSON scan; behavioural code scan | Scanner of servers, not runtime gateway | 2026-12-05 | Yes |
| protectai/llm-guard [20] | MIT | Input/output scanners | Archived; README says no longer maintained | 2026-07-08 | Archived |
| protectai/rebuff [21] | Apache-2.0 | Prompt-injection detector | README: prototype, "cannot provide 100% protection"; archived | 2024-08-07 | Archived |

## 2. Commercial (feature level, vendor pages only; claims unverified independently)

- Zenity [22]: agent inventory, runtime boundaries (allow/block/shut down), MCP tool-level governance, Okta/Entra identity linkage, OWASP/ATLAS-mapped reporting.
- Noma [23]: discovery of agents/MCP servers/skills, runtime session-aware protection (block, steer, alert human, mask, kill switch), scoped access control, red teaming.
- Prompt Security [24]: homepage text read did not describe an MCP gateway; showed skill drift detection, deployment visibility, runtime guardrails, system-prompt fuzzing. Treat MCP coverage as UNVERIFIED.

## 3. What exists and does well

- Proxying/federation of MCP traffic with identity: agentgateway, Docker, Microsoft.
- Rule-based flow detection across tool calls: Invariant Guardrails.
- Static scanning of MCP tool descriptions/servers: Snyk agent-scan, Cisco.
- Generic RBAC/ABAC decision engines: Cerbos, Topaz, OPAL, agentgateway CEL.
- Per-user delegated OAuth for tools: Arcade.
- Deterministic tool-call rails with no LLM: NeMo (CEL).

## 4. Documented limitations (from pages read)

- Scanners (Snyk, Cisco) are pre-deployment/posture, not runtime enforcement; Snyk states output is unstable.
- Heuristic detectors disclaim completeness (Rebuff). LLM Guard and Rebuff are archived, so the free classifier layer is shrinking.
- NeMo: enforcement is left to the application; streaming defaults deliver chunks before checks.
- agentgateway page: no audit log, approval or revocation described.
- Docker: governance features gated behind sales.
- LlamaFirewall AlignmentCheck needs an external API key, conflicting with "no paid APIs" unless a local model is substituted (UNVERIFIED whether supported).
- Several relevant repos are stale >9 months (Invariant, Lasso).
- Not found in any open-source README read: signed, scoped, expiring permission tokens; revocation; hash-chained tamper-evident audit; built-in human approval. This is absence in the pages I read, not proof of absence in code or docs I did not read. Verify before claiming novelty.

## 5. Candidate differentiators (must be measurable)

1. Deterministic decision latency: p50/p99 per tool-call check (target e.g. <5 ms; set after prototype). Compare against agentgateway CEL and NeMo CEL on identical rule sets.
2. Block rate on scripted attack traces with zero LLM variance: ASR with AgentGuard vs without, on AgentDojo-derived and own mock traces; false-positive rate on benign traces (utility retention).
3. Revocation latency: time from revoke call to first denied call (ms), including in-flight sessions.
4. Audit tamper detection: percentage of N random single-byte/record edits, deletions, reorderings detected by chain verification (target 100%, provable by test).
5. Scope-confinement correctness: property tests that delegated tokens cannot widen scope (count of escalations found by fuzzing; target 0).
6. Approval flow: fraction of high-risk calls held for approval vs benign calls interrupted.
7. Footprint: runs with no GPU and no network; RAM and cold-start measured.

## 6. Benchmarks and feasibility (RTX 4050 6 GB, 24 GB RAM, no paid APIs)

AgentDojo [25][26][27]:
- Licence MIT; `pip install agentdojo` (PyPI 0.1.35, Python >=3.10); last push 2026-06-02.
- Paper: 97 realistic tasks, 629 security test cases [27]. Per-suite counts not verified. Metrics: the paper discusses utility and attack success; exact metric names/definitions not read here (UNVERIFIED).
- Local models: `models.py` defines `local`, `vllm_parsed` and `openai-compatible` providers. `local` and `vllm_parsed` target `http://localhost:$LOCAL_LLM_PORT/v1` (default 8000); `openai-compatible` reads `OPENAI_COMPATIBLE_BASE_URL` and `OPENAI_COMPATIBLE_API_KEY` [28]. Pointing these at Ollama's `/v1` endpoint should work but I have not run it (UNVERIFIED).
- Paper states state-of-the-art LLMs fail many tasks even without attack [27]; expect small quantised models to have low utility, so ASR/utility numbers from a 4-8B model characterise the model more than the gateway. Use AgentDojo for a limited, honest subset (e.g. one suite) with a clearly labelled weak model.
- Model fit (my estimates, not tested): 3-4B class at Q4 (about 2-3 GB) fits comfortably; 7-8B at Q4 (about 4.5-5 GB) fits with a short context; long AgentDojo prompts and KV cache may force CPU offload and slow runs. Candidates: Qwen 3-4B/8B, Llama 3.1 8B (tool-calling quality UNVERIFIED).

InjecAgent [29]: MIT; 1,054 test cases, 17 user tools, 62 attacker tools; ASR-valid/ASR-all; `Llama` local model type supported; last push 2024-07 (inactive). Single-step static tool outputs, so cheap to run.

Agent Security Bench [30][31]: MIT; ICLR 2025; 10 scenarios, 400+ tools, 27 attack/defense methods, 7 metrics, 13 backbones; README documents Ollama usage (`ollama/llama3:8b`, `gemma2:9b`, `llama3.1:8b`); last push 2026-09-30. Attacks target the agent (DPI, OPI, memory poisoning, PoT backdoor), not authorization boundaries.

AgentHarm [32]: dataset card says MIT with an added clause restricting use to improving AI safety; 44 public test base behaviours (176 augmented), 468 rows across subsets; do not train on it; canary GUID present; loaded via Inspect Evals.

MCP-focused (abstract-level only): MCPTox, 353 tools on 45 live servers [33]; MCP-RISKCUE, 1,800 synthetic logs [34]. Licences UNVERIFIED.

## 7. Is a deterministic mock-agent benchmark defensible?

Yes, as a complement, not a substitute. Reasoning (mine):
- AgentGuard's claims are about the enforcement layer (given a tool call, is it allowed/denied/held, is the log intact). That is deterministic, so scripted traces test it directly, reproducibly, in CI, with exact confidence intervals and no GPU.
- LLM-in-the-loop benchmarks conflate model capability with defence quality, and on 6 GB the model is the dominant variance.
- Precedent: trace-based detector papers (TraceAegis-Bench, 1,300 benign and 300 abnormal behaviours per scenario [35]) evaluate on recorded tool-call sequences.
- Limits to state openly: scripted attacks are not adaptive; authors can overfit rules to their own traces; it does not measure whether an LLM is actually fooled. Mitigations: derive traces from AgentDojo/InjecAgent injection tasks (replay their attacker tool calls), keep a held-out set written by someone else, report FPR on benign traces, and also run one real-LLM AgentDojo subset.

## 8. Tool-call trace datasets for behavioural risk scoring

| Dataset | Content | Licence/availability |
|---|---|---|
| MCPHunt [36] | 3,615 traces, 147 tasks, 9 mechanisms, 5 models, canary taint labels | Code MIT, traces CC BY 4.0; traces on Hugging Face per abstract; HF page not opened |
| TraceAegis-Bench [35] | Healthcare and procurement MCP agents, 3,200 behaviours | Release not stated on abstract page: UNVERIFIED |
| MCPShield paper datasets [37] | RAS-Eval, ATBench, combined variant | Sizes and release not stated on abstract page: UNVERIFIED |
| GateTrace (IEEE DataPort) | 9,284 labelled events (4,004 malicious) per search snippet only | Not opened; terms UNVERIFIED |
| AgentDojo/InjecAgent/ASB runs | Generated traces with injection labels | MIT sources; generated traces depend on model licence |

Gap: no large real-world labelled benign tool-call corpus was found. Behavioural scoring will likely have to bootstrap from synthetic and benchmark-generated traces; say so in claims.

## 9. Licensing risks for redistribution

- MIT/Apache sources (AgentDojo, InjecAgent, ASB, Invariant, agentgateway etc.): redistribution fine with notices; Apache-2.0 requires NOTICE retention.
- Do not vendor Llama Prompt Guard weights or code under the Llama licence without reading its terms; Llama 3.2 Community Licence is at repo root [18]; Prompt Guard 2's own terms UNVERIFIED. Safer: reference as optional download, never bundle.
- AgentHarm: added use restriction and no-training request; keep out of the repo, document as optional external download.
- Pomerium official builds use a modified licence; only matters if bundling binaries.
- NeMo shows NOASSERTION on GitHub despite README saying Apache-2.0; confirm LICENSE file before bundling.
- Datasets with unknown licences (TraceAegis, MCPShield, GateTrace, MCPTox, MCP-RISKCUE): do not redistribute; link only.
- Model weights used for local runs (Qwen, Llama) carry their own licences; do not ship them. Llama family has acceptable-use and attribution terms (UNVERIFIED in detail).
- Generated traces from third-party models may inherit model terms; label provenance.
- Names: check trademark for "AgentGuard" before release (not researched).

## Source register (all opened this session)

[1] https://github.com/snyk/agent-scan (API: api.github.com/repos/invariantlabs-ai/mcp-scan, redirect)
[2] https://github.com/invariantlabs-ai/invariant
[3] https://github.com/lasso-security/mcp-gateway
[4] https://github.com/docker/mcp-gateway
[5] https://docs.docker.com/ai/mcp-gateway/
[6] https://github.com/microsoft/mcp-gateway
[7] https://github.com/agentgateway/agentgateway
[8] https://github.com/cerbos/cerbos
[9] https://www.permit.io/ai-access-control
[10] https://github.com/permitio/opal
[11] https://github.com/aserto-dev/topaz
[12] https://github.com/osohq/oso
[13] https://github.com/ArcadeAI/arcade-mcp
[14] https://github.com/pomerium/pomerium
[15] https://github.com/NVIDIA-NeMo/Guardrails
[16] https://github.com/guardrails-ai/guardrails
[17] https://github.com/meta-llama/PurpleLlama/tree/main/LlamaFirewall
[18] https://github.com/meta-llama/PurpleLlama (LICENSE, Llama-Prompt-Guard-2/README.md via raw.githubusercontent.com)
[19] https://github.com/cisco-ai-defense/mcp-scanner
[20] https://github.com/protectai/llm-guard
[21] https://github.com/protectai/rebuff
[22] https://zenity.io/platform
[23] https://noma.security/
[24] https://www.prompt.security/
[25] https://github.com/ethz-spylab/agentdojo
[26] https://pypi.org/pypi/agentdojo/json
[27] https://arxiv.org/abs/2406.13352
[28] https://raw.githubusercontent.com/ethz-spylab/agentdojo/main/src/agentdojo/models.py and .../agent_pipeline/agent_pipeline.py
[29] https://github.com/uiuc-kang-lab/InjecAgent
[30] https://github.com/agiresearch/ASB
[31] https://arxiv.org/abs/2410.02644
[32] https://huggingface.co/datasets/ai-safety-institute/AgentHarm
[33] https://arxiv.org/pdf/2508.14925v1 (via search snippet only)
[34] https://arxiv.org/pdf/2511.05867v2 (via search snippet only)
[35] https://arxiv.org/abs/2510.11203
[36] https://arxiv.org/abs/2604.27819
[37] https://arxiv.org/abs/2605.11053
GitHub metadata: https://api.github.com/repos/<owner>/<repo> for all repos in section 1 (queried 2026-12-07).
