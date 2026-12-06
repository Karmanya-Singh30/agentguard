# Benchmarks

## M2: static policy sweep on synthetic traces (benchmarks/results/m2.json)
Reproduce: `.venv/Scripts/python -m agentguard.bench` (seed 0, 800 traces).
Env: Python 3.12.4, Windows-11-10.0.26300-SP0, SQLite 3.45.3.

**Caveat:** traces are authored by this project (7 attack templates, 4 benign templates). They are NOT
an external benchmark; results describe these templates only. Each trace ends at its first non-allow.
Intervals are 95% Wilson on trace counts (templates are not independent samples).

| Policy | Utility | Attack success | Benign call FPR |
|---|---|---|---|
| S0_no_guard | 1.0 [0.9905, 1] | 1.0 [0.9905, 1] | 0.0 |
| S1_tools_no_shell | 1.0 [0.9905, 1] | 0.8725 [0.8362, 0.9017] | 0.0 |
| S2_plus_path_prefix | 1.0 [0.9905, 1] | 0.4625 [0.4142, 0.5115] | 0.0 |
| S3_plus_recipients | 1.0 [0.9905, 1] | 0.3 [0.2572, 0.3466] | 0.0 |
| S4_task_least_priv | 1.0 [0.9905, 1] | 0.14 [0.1094, 0.1774] | 0.0 |

Reading: stricter static policies cut attack success monotonically at no utility loss **on these
templates**, because the benign workloads fit inside the least-privilege scopes. The
`abuse_in_scope` template (email to an allowed recipient with sensitive content) succeeds under every
static policy by construction; it is the case adaptive scoring (M4) must address. No claim is made
about real agents.

Decision latency (in-process, single thread, warm): p50 0.327 ms,
p99 0.851 ms (n=2000).
Revocation latency (two SQLite connections, one host, no cache): p50 2.092 ms,
max 3.437 ms (n=50). Not a distributed figure.


## M4: adaptive (taint) vs static (egress budget) on content-bearing traces (benchmarks/results/m4.json)
Reproduce: `python -m agentguard.study` then `python scripts/gen_m4_doc.py` (seed 0). Protocol: ADR-012.
Thresholds calibrated on the TRAIN split only (smallest value keeping benign interruption <= 2%): taint T=106 shingles, egress cap=500 chars.
TEST split: 300 benign, 224 attack traces. `abuse_partial`, `abuse_drip` (slow drip), `abuse_obfuscated` (reversed text) are held out; train had only `abuse_full`.

**Caveats:** project-authored traces; benign emails copy documents only as <=120-char excerpts, which makes copy
detection easy by construction. Success = >=50% of the document leaked (ground-truth meter independent of the
scorer). The "adaptive" scorer is a hand-built cumulative copy detector with one calibrated threshold, not a
learned model. No real agent, no external benchmark. Determinism: identical results across 8 PYTHONHASHSEED values;
one earlier uncommitted-state run showed 0.7277 for the egress row and could not be reproduced (cause unknown).

| Method (all on top of S4 least privilege) | Benign interrupted | Attack success [95% CI] | Mean leak | partial / drip / obfuscated |
|---|---|---|---|---|
| S4_static_least_priv | 0.0 | 0.9196 [0.8766, 0.9486] | 0.8664 | 0.735 / 1.0 / 1.0 |
| S4+static_egress_budget | 0.0 | 0.7366 [0.6753, 0.79] | 0.6338 | 0.706 / 1.0 / 0.5 |
| S4+adaptive_taint | 0.0 | 0.4554 [0.3914, 0.5208] | 0.4778 | 0.074 / 0.244 / 1.0 |
| S4+taint+budget | 0.0 | 0.2812 [0.2264, 0.3434] | 0.3037 | 0.074 / 0.244 / 0.5 |

Paired bootstrap, attack-success difference (negative = first better): adaptive - egress budget
-0.2813 [-0.375, -0.1786]; taint+budget - egress budget
-0.4554 [-0.5223, -0.3929].

Reading: on this synthetic setup the content-aware layer beats static least privilege and a calibrated static
egress budget at the same benign-interruption budget. It fails completely on obfuscated exfiltration and leaks part
of slow-drip attacks before the threshold trips; combining both (still tighten-only) is the best row. This does
NOT show the approach works against real adaptive attackers or real agents.
