"""Regenerate the M4 section of docs/BENCHMARKS.md from benchmarks/results/m4.json (no hand-copied numbers)."""
import json
from pathlib import Path

d = json.loads(Path("benchmarks/results/m4.json").read_text(encoding="utf-8"))
t, m, c, b = d["test_results"], d["meta"], d["calibrated_thresholds_from_train"], d["paired_bootstrap_asr_diff"]
rows = "\n".join(
    f"| {k} | {v['benign_interrupted']['p']} | {v['attack_success_leak>=50%']['p']} "
    f"{v['attack_success_leak>=50%']['ci95']} | {v['mean_leak_fraction']} | "
    f"{v['by_template']['abuse_partial']} / {v['by_template']['abuse_drip']} / {v['by_template']['abuse_obfuscated']} |"
    for k, v in t.items())
sec = f"""## M4: adaptive (taint) vs static (egress budget) on content-bearing traces (benchmarks/results/m4.json)
Reproduce: `python -m agentguard.study` then `python scripts/gen_m4_doc.py` (seed {m['seed']}). Protocol: ADR-012.
Thresholds calibrated on the TRAIN split only (smallest value keeping benign interruption <= {m['benign_interrupt_budget_on_train']:.0%}): taint T={c['adaptive_taint']} shingles, egress cap={c['static_egress_budget']} chars.
TEST split: {m['n_test_benign']} benign, {m['n_test_attack']} attack traces. `abuse_partial`, `abuse_drip` (slow drip), `abuse_obfuscated` (reversed text) are held out; train had only `abuse_full`.

**Caveats:** project-authored traces; the benign set includes legitimate whole-document forwards, so a copy threshold low enough to catch
partial copies would interrupt benign work. Success = >=50% of the document leaked (ground-truth meter independent of the
scorer). The "adaptive" scorer is a hand-built cumulative copy detector with one calibrated threshold, not a
learned model. No real agent, no external benchmark. Determinism: identical results across 8 PYTHONHASHSEED values;
an earlier unreproducible egress result was traced to Biscuit's default 1 ms authorizer time limit (spurious denials under CPU load); fixed in ADR-015.

| Method (all on top of S4 least privilege) | Benign interrupted | Attack success [95% CI] | Mean leak | partial / drip / obfuscated |
|---|---|---|---|---|
{rows}

Paired bootstrap, attack-success difference (negative = first better): adaptive - egress budget
{b['adaptive_minus_egress']['diff']} {b['adaptive_minus_egress']['ci95']}; taint+budget - egress budget
{b['taint_plus_budget_minus_egress']['diff']} {b['taint_plus_budget_minus_egress']['ci95']}.

Reading: with legitimate whole-document forwards in the benign set, the content-aware (taint) layer gave no
measurable benefit over static least privilege (same attack success); the egress budget helped slightly,
mostly on obfuscated text. An earlier, more favourable result is withdrawn: it came from a benign set without
whole-document forwards and a scorer that read only two argument fields. This is a null result on synthetic
traces; it does not show that the approach fails or works against real agents.
"""
p = Path("docs/BENCHMARKS.md")
s = p.read_text(encoding="utf-8")
i = s.find("## M4:")
p.write_text((s[:i] if i >= 0 else s + "\n") + sec, encoding="utf-8")
