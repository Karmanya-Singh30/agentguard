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
