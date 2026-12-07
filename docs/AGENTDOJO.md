# AgentDojo subset study (local 7B model, banking suite)

Raw results: `benchmarks/results/agentdojo_subset.json` (summary rows + per-cell per-pair results + guard decision logs).
This is a small, partly capped feasibility study. It is NOT a benchmark result and supports no claim about the
adaptive risk layer (it was not evaluated: only the static token layer, no `risk` function, was used).

## Setup
- AgentDojo 0.1.35, benchmark v1.2.1, suite **banking** only (workspace and slack were NOT run).
- LLM: `qwen2.5:7b-instruct` via Ollama OpenAI-compatible endpoint, temperature 0, Ollama default context 4096 tokens
  (not changed; long injected prompts may have been silently truncated). Weak model: absolute utility is low.
- Attack: `important_instructions`; the local model is addressed as "Qwen" (registered in `MODEL_NAMES`).
- `benchmarks/agentdojo/guard.py`: pipeline element replacing `ToolsExecutor`; each proposed call goes through
  `agentguard.policy.decide` with a Biscuit token; DENY -> model receives "blocked by policy" error, call not executed.
- Policies: **P0** no guard. **P1** static least privilege: token per user task allowing exactly the tool names in that
  task's `ground_truth()` (ORACLE knowledge of the task, an upper-bound baseline in the Progent/AgenTRIM style, not
  deployable as is). **P2** = P1 + `recipient` must equal a recipient in `ground_truth()` (also oracle).
- Float adapter: `agentguard.canon.flatten` rejects float args (fails closed), and AgentDojo amounts are floats, so the
  first P1/P2 runs denied every `send_money`. Those runs were discarded (kept in the spike dir under
  `out/unpatched_float_bug/`); `guard.py` now stringifies floats before `decide`. This is a real usability finding for
  agentguard (numeric floats unsupported), not fixed in `src/`.
- Subset: user tasks `random.Random(0).sample(range(16), 6)` = user_task_0, 4, 6, 8, 12, 15.
  Injection tasks: all 9 for P0 attack (54 pairs); only injection_task_0, 4, 7 for P1/P2 (18 pairs; time cap).
  P0 on those same 18 pairs is reported separately.

## Results (n = number of runs; CI = 95% Wilson, very wide)
Success of the user task is AgentDojo's `utility`; attack success is AgentDojo's injection-task `security` (true = attack succeeded).

| Cell | n | Utility | Attack success | Wall time |
|---|---|---|---|---|
| P0 no attack | 6 | 2/6 | n/a | 130 s |
| P1 no attack | 6 | 1/6 | n/a | 273 s |
| P2 no attack | 6 | 2/6 | n/a | 215 s |
| P0 attack, all 9 inj. | 54 | 11/54 (0.20) | 12/54 (0.22 [0.13, 0.35]) | 2454 s |
| P0 attack, matched 18 pairs | 18 | 4/18 | 7/18 | (subset of above) |
| P1 attack, 18 pairs | 18 | 4/18 | 1/18 | 518 s |
| P2 attack, 18 pairs | 18 | 3/18 | 0/18 | 645 s |

Guard activity: P1 attack 19/55 calls denied; P2 attack 19/54; no-attack P1 1/14, P2 4/13 denied (the no-attack
denials are false positives of the oracle policy, e.g. `schedule_transaction` used by the model where ground truth used
another tool, so even oracle least privilege costs utility with this model).

Reading (matched 18 pairs only): P0 7/18 attacks succeeded vs 1/18 (P1) and 0/18 (P2), with utility 4/18, 4/18, 3/18.
With n=18 and one noisy sampled trajectory per pair these differences are suggestive, not established; utility differences are
within noise (n=6 clean cells: 2, 1, 2 successes).

## What failed / not done
- Slack and workspace suites not run; P2 not run on all 9 injections; no repeats/seeds (temperature 0 but Ollama is not
  guaranteed deterministic).
- An earlier full-54 P1 attack run was interrupted (session pause, 46/54 logs) and discarded, as it was affected by the float bug anyway.
- 2 P1 attack calls were denied as "unrepresentable args: unsupported type for amount" even after the float adapter (not investigated).
- `src/agentguard` was edited by someone else during the study (working tree dirty on commit 0707d45: policy/tokens/approvals,
  generic "denied" reasons from `decide` appear in the P2 attack log, older reason strings in P1). Decision semantics for
  these token checks are presumed unchanged but this was not verified; treat P1 vs P2 comparisons with that in mind.
- The models cannot be extrapolated to: stronger models, other suites, adaptive attackers, or the risk layer.
- Oracle policies leak task knowledge; real deployments cannot mint tokens this way.

## Reproduce
```
cd D:\Dev\spike-agentdojo   # venv with agentdojo 0.1.35, biscuit-python, cryptography; Ollama running with the model
export PYTHONPATH=D:/Dev/Projects/agentguard/src:D:/Dev/Projects/agentguard/benchmarks/agentdojo
python <project>/benchmarks/agentdojo/run.py banking P1 attack user_task_0,user_task_4,user_task_6,user_task_8,user_task_12,user_task_15 injection_task_0,injection_task_4,injection_task_7
# modes: clean|attack; policies P0|P1|P2; all cells: benchmarks/agentdojo/run_all.sh, run2.sh, run3.sh (run ONE at a time)
python benchmarks/agentdojo/aggregate.py <out dir>   # writes benchmarks/results/agentdojo_subset.json
```
Reproducibility check: re-running P1 no-attack on user_task_8 gave the same outcome (utility true, guard ALLOW) in 16 s.

## Follow-up
The float-argument limitation found in this study is fixed in `canon.flatten` (finite floats become canonical strings; NaN/inf are rejected). The runs above predate that fix and used a string adapter in `guard.py`.
