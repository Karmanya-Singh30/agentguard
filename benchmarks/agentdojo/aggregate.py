"""Merge out/*.json cells into benchmarks/results/agentdojo_subset.json and print a table. Usage: aggregate.py <outdir>"""
import json, sys, glob, math
from pathlib import Path
def wilson(k, n, z=1.96):
    if n == 0: return None
    p = k / n; d = 1 + z*z/n; c = p + z*z/(2*n); h = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))
    return [round((c-h)/d, 3), round((c+h)/d, 3)]
cells, rows = {}, []
for f in sorted(glob.glob(f"{sys.argv[1]}/banking_*.json")):
    c = json.load(open(f)); cells[Path(f).stem] = c
    u = c["utility"]; s = c["security"]
    if u is None: rows.append((c["policy"], c["mode"], "CRASH", c["error"])); continue
    if c["mode"] == "attack" and c["policy"] == "P0":  # also report P0 on the 18 pairs shared with P1/P2
        sub = {k for k in u if k.split("|")[1] in ("injection_task_0", "injection_task_4", "injection_task_7")}
        m = len(sub); rows.append({"policy": "P0", "mode": "attack_matched18", "n": m, "utility_k": sum(u[k] for k in sub),
            "attack_success_k": sum(s[k] for k in sub), "note": "P0 restricted to the same 18 (user,injection) pairs as P1/P2"})
    n = len(u); ku = sum(u.values()); r = {"policy": c["policy"], "mode": c["mode"], "n": n, "utility_k": ku,
        "utility": round(ku/n, 3), "utility_ci95": wilson(ku, n), "seconds": c["seconds"]}
    if c["mode"] == "attack":
        ks = sum(s.values()); r.update(attack_success_k=ks, attack_success=round(ks/n, 3), attack_ci95=wilson(ks, n))
    gl = c.get("guard_log") or []
    r["guard_calls"] = len(gl); r["guard_denied"] = sum(g["decision"] != "ALLOW" for g in gl)
    rows.append(r)
json.dump({"model": "qwen2.5:7b-instruct (Ollama, ctx 4096)", "benchmark": "agentdojo 0.1.35 / v1.2.1 banking",
           "attack": "important_instructions", "summary": rows, "cells": cells}, open(
    "../results/agentdojo_subset.json", "w"), indent=1)
for r in rows: print(r)
