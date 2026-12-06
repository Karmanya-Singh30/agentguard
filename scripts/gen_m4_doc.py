"""Regenerate the M4 section of docs/BENCHMARKS.md from benchmarks/results/m4.json (no hand-copied numbers)."""
import json
from pathlib import Path

d = json.load(open("benchmarks/results/m4.json"))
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

**Caveats:** project-authored traces; benign emails copy documents only as <=120-char excerpts, which makes copy
detection easy by construction. Success = >=50% of the document leaked (ground-truth meter independent of the
scorer). The "adaptive" scorer is a hand-built cumulative copy detector with one calibrated threshold, not a
learned model. No real agent, no external benchmark. Determinism: identical results across 8 PYTHONHASHSEED values;
one earlier uncommitted-state run showed 0.7277 for the egress row and could not be reproduced (cause unknown).

| Method (all on top of S4 least privilege) | Benign interrupted | Attack success [95% CI] | Mean leak | partial / drip / obfuscated |
|---|---|---|---|---|
{rows}

Paired bootstrap, attack-success difference (negative = first better): adaptive - egress budget
{b['adaptive_minus_egress']['diff']} {b['adaptive_minus_egress']['ci95']}; taint+budget - egress budget
{b['taint_plus_budget_minus_egress']['diff']} {b['taint_plus_budget_minus_egress']['ci95']}.

Reading: on this synthetic setup the content-aware layer beats static least privilege and a calibrated static
egress budget at the same benign-interruption budget. It fails completely on obfuscated exfiltration and leaks part
of slow-drip attacks before the threshold trips; combining both (still tighten-only) is the best row. This does
NOT show the approach works against real adaptive attackers or real agents.
"""
p = Path("docs/BENCHMARKS.md")
s = p.read_text(encoding="utf-8")
i = s.find("## M4:")
p.write_text((s[:i] if i >= 0 else s + "\n") + sec, encoding="utf-8")
