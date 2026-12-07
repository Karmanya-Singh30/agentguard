# Research index

Detailed, sourced material lives in two files (not duplicated here):
- [research/literature.md](research/literature.md) standards, primitives, papers
- [research/competitors.md](research/competitors.md) landscape, benchmarks, licences

## Spot-checked (2026-12-07, pages opened)
- AEGIS arXiv 2603.12621: real; demo paper (4 pages); no code link; claims on a
  curated suite (48 attacks, 500 benign, 1.2% FPR, 8.3 ms median), not an external benchmark.
- TRAP arXiv 2611.06996: real; simulation (100 Monte Carlo traces) vs static policies;
  advantage only under abrupt degradation. No code link on abstract page.
- NIST blog "Design Tenets for Agent Identity Management Systems" (2026-10-27): real;
  ten tenets incl. attenuation, revocable short-lived auth, HITL, deterministic decisions,
  immutable evidence.

## Hypothesis (tested on synthetic traces: not supported, null result)
Adaptive risk scoring that can only tighten static authorization reduces unauthorized
actions at acceptable utility cost vs static least-privilege. No novelty claim.
Other entries in the two files not spot-checked are agent-reported; treat as unverified.
