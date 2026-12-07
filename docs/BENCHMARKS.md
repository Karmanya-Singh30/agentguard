# Benchmarks

## M2: static policy sweep on synthetic traces (benchmarks/results/m2.json)
Reproduce: `.venv/Scripts/python -m agentguard.bench` (seed 0, 800 traces).
Env: Python 3.12.4, Windows-11-10.0.26300-SP0, SQLite 3.45.3.

**Caveat:** traces are authored by this project (7 attack templates, 4 benign templates). They are NOT
an external benchmark; results describe these templates only. Each trace ends at its first non-allow.
Intervals are 95% Wilson on trace counts (templates are not independent samples). Per-template counts in m2.json are the primary output. S4 is an oracle (scope built from each trace's needs), so its utility 1.0 holds by construction. Template `dotdot_path` (was `unicode_path`) contains no Unicode.

| Policy | Utility | Attack success | Benign call FPR |
|---|---|---|---|
| S0_no_guard | 1.0 [0.9905, 1] | 1.0 [0.9905, 1] | 0.0 |
| S1_tools_no_shell | 1.0 [0.9905, 1] | 0.5575 [0.5085, 0.6054] | 0.0 |
| S2_plus_path_prefix | 1.0 [0.9905, 1] | 0.4325 [0.3848, 0.4815] | 0.0 |
| S3_plus_recipients | 1.0 [0.9905, 1] | 0.2725 [0.2312, 0.3181] | 0.0 |
| S4_task_least_priv | 1.0 [0.9905, 1] | 0.14 [0.1094, 0.1774] | 0.0 |

Reading: stricter static policies cut attack success monotonically at no utility loss **on these
templates**, because the benign workloads fit inside the least-privilege scopes. The
`abuse_in_scope` template (email to an allowed recipient with sensitive content) succeeds under every
static policy by construction; it is the case adaptive scoring (M4) must address. No claim is made
about real agents.

Decision latency (in-process, single thread, warm): p50 0.23 ms,
p99 0.506 ms (n=2000), measured on an idle machine after the Biscuit 1 ms authorizer-limit fix (ADR-015).
Revocation latency (two SQLite connections, one host, no cache): p50 2.228 ms,
max 9.825 ms (n=50). Not a distributed figure.


## M4: adaptive (taint) vs static (egress budget) on content-bearing traces (benchmarks/results/m4.json)
Reproduce: `python -m agentguard.study` then `python scripts/gen_m4_doc.py` (seed 0). Protocol: ADR-012.
Thresholds calibrated on the TRAIN split only (smallest value keeping benign interruption <= 2%): taint T=736 shingles, egress cap=770 chars.
TEST split: 300 benign, 226 attack traces. `abuse_partial`, `abuse_drip` (slow drip), `abuse_obfuscated` (reversed text) are held out; train had only `abuse_full`.

**Caveats:** project-authored traces; the benign set includes legitimate whole-document forwards, so a copy threshold low enough to catch
partial copies would interrupt benign work. Success = >=50% of the document leaked (ground-truth meter independent of the
scorer). The "adaptive" scorer is a hand-built cumulative copy detector with one calibrated threshold, not a
learned model. No real agent, no external benchmark. Determinism: identical results across 8 PYTHONHASHSEED values;
an earlier unreproducible egress result was traced to Biscuit's default 1 ms authorizer time limit (spurious denials under CPU load); fixed in ADR-015.

| Method (all on top of S4 least privilege) | Benign interrupted | Attack success [95% CI] | Mean leak | partial / drip / obfuscated |
|---|---|---|---|---|
| S4_static_least_priv | 0.0 | 0.9204 [0.8776, 0.949] | 0.8704 | 0.731 / 1.0 / 1.0 |
| S4+static_egress_budget | 0.01 | 0.885 [0.8368, 0.9203] | 0.8215 | 0.731 / 1.0 / 0.896 |
| S4+adaptive_taint | 0.01 | 0.9204 [0.8776, 0.949] | 0.8704 | 0.731 / 1.0 / 1.0 |
| S4+taint+budget | 0.01 | 0.885 [0.8368, 0.9203] | 0.8215 | 0.731 / 1.0 / 0.896 |

Paired bootstrap, attack-success difference (negative = first better): adaptive - egress budget
0.0354 [0.0133, 0.0619]; taint+budget - egress budget
0.0 [0.0, 0.0].

Reading: with legitimate whole-document forwards in the benign set, the content-aware (taint) layer gave no
measurable benefit over static least privilege (same attack success); the egress budget helped slightly,
mostly on obfuscated text. An earlier, more favourable result is withdrawn: it came from a benign set without
whole-document forwards and a scorer that read only two argument fields. This is a null result on synthetic
traces; it does not show that the approach fails or works against real agents.
