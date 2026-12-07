"""Build the IEEE-style report (docs/AgentGuard-report.pdf) from the result files. Needs Chrome or Edge.

    python scripts/build_report.py                 # rebuild from committed data
    python scripts/build_report.py --snapshot-log  # first refresh the hook-log counts from ~/.agentguard

The log snapshot holds counts only: no commands, paths or inputs.
"""
from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
from collections import Counter
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "benchmarks" / "results"
HTML = ROOT / "docs" / "report" / "report.html"
PDF = ROOT / "docs" / "AgentGuard-report.pdf"
BROWSERS = (r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            "/usr/bin/google-chrome", "/usr/bin/chromium")
IST = dt.timezone(dt.timedelta(hours=5, minutes=30))
INK, MUTED, GRID = "#111", "#555", "#d8d8d8"
BLUE, LIGHT, GREY, AMBER, RED = "#1f5fae", "#9cc0ea", "#c4c4be", "#e39a00", "#a82a20"
BUCKET = 5  # minutes


def snapshot_log() -> None:
    recs = []
    for f in (Path.home() / ".agentguard").glob("audit-*.jsonl"):
        recs += [json.loads(line)["rec"] for line in f.read_text(encoding="utf-8").splitlines()]
    calls = sorted((r for r in recs if r.get("type") == "call"), key=lambda r: r["ts"])
    kind = {"Bash": "Shell", "PowerShell": "Shell", "Read": "Read/search", "Grep": "Read/search",
            "Glob": "Read/search", "Write": "Write/edit", "Edit": "Write/edit", "NotebookEdit": "Write/edit"}
    buckets: dict[str, Counter] = {}
    rules: Counter = Counter()
    for r in calls:
        t = dt.datetime.fromisoformat(r["ts"]).astimezone(IST)
        key = t.replace(minute=t.minute - t.minute % BUCKET, second=0).strftime("%H:%M")
        buckets.setdefault(key, Counter())[r["decision"]] += 1
        if r["decision"] != "ALLOW":
            rules.update(r["rule"].split("; "))
    out = {
        "first": dt.datetime.fromisoformat(calls[0]["ts"]).astimezone(IST).isoformat(),
        "last": dt.datetime.fromisoformat(calls[-1]["ts"]).astimezone(IST).isoformat(),
        "calls": len(calls),
        "decisions": Counter(r["decision"] for r in calls),
        "modes": Counter(r["mode"] for r in calls),
        "switches": sum(r.get("type") == "switch" for r in recs),
        "marked_wrong": sum(r.get("type") == "wrong" for r in recs),
        "tool_kinds": Counter(kind.get(r["tool"], "Other tools") for r in calls),
        "bucket_minutes": BUCKET,
        "buckets": dict(sorted(buckets.items())),
        "rules": dict(rules.most_common()),
    }
    (RESULTS / "hook_log.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")


# ---------- SVG helpers ----------
def svg(w: int, h: int, body: str, label: str) -> str:
    return (f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="{escape(label)}" '
            'font-family="Arial, Helvetica, sans-serif" font-size="9">'
            '<defs><marker id="a" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" '
            f'orient="auto"><path d="M0 0L8 4L0 8z" fill="{INK}"/></marker></defs>{body}</svg>')


def text(x, y, s, anchor="middle", size=9, color=INK, weight="normal") -> str:
    return (f'<text x="{x:.1f}" y="{y:.1f}" text-anchor="{anchor}" font-size="{size}" fill="{color}" '
            f'font-weight="{weight}">{escape(str(s))}</text>')


def rect(x, y, w, h, fill="none", stroke="none", rx=2, dash="") -> str:
    d = f' stroke-dasharray="{dash}"' if dash else ""
    return (f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="{rx}" fill="{fill}" '
            f'stroke="{stroke}"{d}/>')


def line(x1, y1, x2, y2, color=INK, arrow=False, width=1.0, dash="") -> str:
    extra = (' marker-end="url(#a)"' if arrow else "") + (f' stroke-dasharray="{dash}"' if dash else "")
    return f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="{color}" stroke-width="{width}"{extra}/>'


def box(x, y, w, h, *lines, fill="#fff", stroke=INK, dash="") -> str:
    out = rect(x, y, w, h, fill, stroke, 3, dash)
    top = y + h / 2 - (len(lines) - 1) * 5.5 + 3
    for i, s in enumerate(lines):
        out += text(x + w / 2, top + i * 11, s, weight="bold" if i == 0 else "normal", size=9 if i == 0 else 8)
    return out


# ---------- diagrams ----------
def fig_architecture() -> str:
    b = box(4, 62, 96, 44, "Agent", "LLM tool loop")
    b += box(130, 62, 100, 44, "Canonicalize", "fail closed")
    b += box(260, 62, 112, 44, "Token + policy", "Biscuit, rules")
    b += box(402, 62, 100, 44, "Risk layer", "tighten only", dash="4 2")
    b += box(560, 12, 130, 34, "ALLOW", "tool runs", fill="#e8f1e8")
    b += box(560, 67, 130, 34, "APPROVE", "a person decides", fill="#fdf1d6")
    b += box(560, 122, 130, 34, "DENY", "call rejected", fill="#f7ddda")
    for x1, x2 in ((100, 130), (230, 260), (372, 402)):
        b += line(x1, 84, x2, 84, arrow=True)
    for y in (29, 84, 139):
        b += line(502, 84, 558, y, arrow=True)
    b += box(130, 4, 100, 30, "Issuer", "root key")
    b += line(230, 19, 300, 60, arrow=True) + text(285, 30, "mint, attenuate", "start", 8, MUTED)
    b += box(260, 134, 112, 30, "Revocation set", "SQLite")
    b += line(316, 134, 316, 108, arrow=True)
    b += box(402, 134, 100, 30, "Audit log", "hash chain")
    b += line(452, 106, 452, 132, arrow=True)
    return svg(694, 170, b, "Call path from agent through canonicalization, token and policy check, risk layer to a decision")


def fig_chain() -> str:
    b = ""
    for i, name in enumerate(("header", "record 1", "record 2")):
        x = 4 + i * 112
        b += box(x, 8, 92, 46, name, "prev hash", "SHA-256")
        if i:
            b += line(x - 20, 31, x - 1, 31, arrow=True)
        b += line(x + 46, 54, x + 46, 74, arrow=True)
        b += box(x + 10, 76, 72, 28, "checkpoint", "Ed25519", fill="#eef4fc")
    b += text(168, 120, "Changing any record breaks every later hash and signature check.", size=8, color=MUTED)
    return svg(336, 126, b, "Audit records linked by hashes, with signed checkpoints")


def fig_hook() -> str:
    b = box(88, 4, 160, 28, "Claude Code tool call", "JSON on stdin")
    b += box(88, 50, 160, 28, "Match policy rules", "paths and command text")
    b += box(88, 96, 160, 28, "evaluate()", "rules only tighten")
    b += line(168, 32, 168, 49, arrow=True) + line(168, 78, 168, 95, arrow=True)
    b += box(2, 158, 100, 40, "Allow", "hook prints nothing", fill="#e8f1e8")
    b += box(118, 158, 100, 40, "Ask", "user is prompted", fill="#fdf1d6")
    b += box(234, 158, 100, 40, "Deny", "call blocked", fill="#f7ddda")
    for x in (52, 168, 284):
        b += line(168, 124, x, 156, arrow=True)
    b += box(88, 214, 160, 28, "Signed, locked audit log", "one record per call", fill="#eef4fc")
    for x in (52, 168, 284):
        b += line(x, 198, 168, 212, color="#888", arrow=True, dash="3 2")
    b += text(334, 62, "any error:", "end", 8, MUTED) + text(334, 73, "block (exit 2)", "end", 8, MUTED)
    return svg(336, 246, b, "Hook flow: match rules, evaluate, then allow, ask or deny, and log")


def fig_before_after() -> str:
    b = ""
    for x, title, verdict, colour, state in (
            (4, "Without the hook", "command runs", RED, "folder deleted"),
            (174, "With the hook on", "AgentGuard: ask", "#2f7d32", "folder still there")):
        b += rect(x, 4, 158, 112, "#fafafa", GREY, 4)
        b += text(x + 79, 18, title, weight="bold")
        b += rect(x + 10, 26, 138, 20, "#222", rx=3)
        b += (f'<text x="{x + 79}" y="40" text-anchor="middle" fill="#fff" font-family="Consolas, monospace" '
              'font-size="9">rm -rf keepme</text>')
        b += line(x + 79, 46, x + 79, 62, arrow=True)
        b += text(x + 79, 74, verdict, color=colour, weight="bold")
        b += line(x + 79, 80, x + 79, 92, arrow=True)
        b += text(x + 79, 106, state, color=colour)
    return svg(336, 120, b, "The same delete command with and without the hook")


# ---------- graphs ----------
def y_axis(left, right, top, bottom, label) -> str:
    b = ""
    for i in range(6):
        y = bottom - (bottom - top) * i / 5
        b += line(left, y, right, y, GRID if i else INK, width=0.7) + text(left - 4, y + 3, f"{i / 5:.1f}", "end", 8, MUTED)
    mid = (top + bottom) / 2
    return b + f'<text transform="translate(9 {mid}) rotate(-90)" text-anchor="middle" font-size="9">{escape(label)}</text>'


def fig_static(m2: dict) -> str:
    left, right, top, bottom = 34, 332, 14, 160
    b = y_axis(left, right, top, bottom, "Attack success rate")
    names = ("No guard", "No shell", "+ Path prefix", "+ Recipients", "Task least priv.")
    step = (right - left) / len(names)
    for i, (name, p) in enumerate(zip(names, m2["policies"], strict=True)):
        a = p["attack_success_rate"]
        cx = left + step * (i + 0.5)
        ys = {k: bottom - (bottom - top) * v for k, v in (("p", a["p"]), ("lo", a["ci95"][0]), ("hi", a["ci95"][1]))}
        b += rect(cx - 13, ys["p"], 26, bottom - ys["p"], BLUE)
        b += line(cx, ys["lo"], cx, ys["hi"]) + line(cx - 4, ys["lo"], cx + 4, ys["lo"]) + line(cx - 4, ys["hi"], cx + 4, ys["hi"])
        b += text(cx, ys["hi"] - 3, f"{a['p']:.2f}", size=8)
        b += text(cx, bottom + 11 + (i % 2) * 10, name, size=8)
    return svg(336, 186, b, "Attack success falls from 1.0 with no guard to 0.14 with task least privilege")


def fig_templates(m4: dict) -> str:
    left, right, top, bottom = 34, 332, 28, 164
    b = y_axis(left, right, top, bottom, "Attack success rate")
    series = (("S4_static_least_priv", "S4 static (= S4 + taint)", BLUE), ("S4+static_egress_budget", "S4 + egress budget", LIGHT))
    step = (right - left) / 3
    for i, (key, name) in enumerate((("abuse_partial", "Partial"), ("abuse_drip", "Slow drip"), ("abuse_obfuscated", "Obfuscated"))):
        cx = left + step * (i + 0.5)
        for j, (method, _, colour) in enumerate(series):
            v = m4["test_results"][method]["by_template"][key]
            x = cx - 29 + j * 30
            y = bottom - (bottom - top) * v
            b += rect(x, y, 28, bottom - y, colour) + text(x + 14, y - 3, f"{v:.2f}", size=8)
        b += text(cx, bottom + 12, name)
    for j, (_, label, colour) in enumerate(series):
        x = 50 + j * 150
        b += rect(x, 4, 9, 9, colour) + text(x + 13, 12, label, "start", 8)
    return svg(336, 182, b, "Attack success by held-out template: taint adds nothing, the budget helps only on obfuscated text")


def fig_tradeoff(m4: dict) -> str:
    left, right, top, bottom, xmax = 34, 326, 28, 164, 0.6
    b = y_axis(left, right, top, bottom, "Attack success rate")
    for i in range(13):
        v = i * 0.05
        x = left + (right - left) * v / xmax
        if i % 2 == 0:
            b += text(x, bottom + 11, f"{v:.1f}", size=8, color=MUTED)
    b += text((left + right) / 2, bottom + 23, "Benign traces interrupted (fraction)")
    sweeps = m4["descriptive_sweeps_on_test"]
    styles = (("Copy detector (taint)", BLUE, "circle"), ("Egress budget", RED, "square"))
    for j, ((name, colour, shape), sweep) in enumerate(zip(styles, sweeps.values(), strict=False)):
        pts = sorted({(v["benign_interrupted"]["p"], v["attack_success_leak>=50%"]["p"]) for v in sweep.values()})
        for bx, a in pts:
            x = left + (right - left) * bx / xmax
            y = bottom - (bottom - top) * a
            b += (f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3" fill="{colour}"/>' if shape == "circle"
                  else rect(x - 3, y - 3, 6, 6, colour, rx=0))
        lx = 50 + j * 150
        b += (f'<circle cx="{lx}" cy="9" r="3" fill="{colour}"/>' if shape == "circle" else rect(lx - 3, 6, 6, 6, colour, rx=0))
        b += text(lx + 8, 12, name, "start", 8)
    return svg(336, 192, b, "Trade-off between interrupting benign work and attack success across thresholds")


def fig_activity(log: dict) -> str:
    left, right, top, bottom = 34, 690, 26, 150
    keys = list(log["buckets"])
    start = dt.datetime.strptime(keys[0], "%H:%M")
    n = int((dt.datetime.strptime(keys[-1], "%H:%M") - start).total_seconds() // (60 * BUCKET)) + 1
    slots = [(start + dt.timedelta(minutes=BUCKET * i)).strftime("%H:%M") for i in range(n)]
    peak = max(sum(v.values()) for v in log["buckets"].values())
    ymax = (peak // 5 + 1) * 5
    b = ""
    for i in range(0, ymax + 1, 5):
        y = bottom - (bottom - top) * i / ymax
        b += line(left, y, right, y, GRID if i else INK, width=0.7) + text(left - 4, y + 3, i, "end", 8, MUTED)
    b += f'<text transform="translate(9 {(top + bottom) / 2}) rotate(-90)" text-anchor="middle">Tool calls</text>'
    step = (right - left) / n
    for i, slot in enumerate(slots):
        x, y = left + step * i + 3, bottom
        for decision, colour in (("ALLOW", GREY), ("APPROVE", AMBER), ("DENY", RED)):
            v = log["buckets"].get(slot, {}).get(decision, 0)
            if v:
                h = (bottom - top) * v / ymax
                b += rect(x, y - h, step - 6, h - 1, colour, rx=1)
                y -= h
        if i % 2 == 0:
            b += text(x + (step - 6) / 2, bottom + 11, slot, size=8, color=MUTED)
    for j, (label, colour) in enumerate((("allow", GREY), ("would ask", AMBER), ("would deny", RED))):
        x = 260 + j * 80
        b += rect(x, 6, 9, 9, colour) + text(x + 13, 14, label, "start", 8)
    b += text((left + right) / 2, bottom + 24, f"Time, 7 December 2026 (IST), {BUCKET}-minute bins")
    return svg(694, 178, b, "Tool calls over time by decision, all in watch mode")


def fig_rules(log: dict) -> str:
    rules = list(log["rules"].items())
    peak = max(v for _, v in rules)
    b = ""
    for i, (name, v) in enumerate(rules):
        y = 4 + i * 17
        w = 120 * v / peak
        b += text(188, y + 9, name.replace("recursive delete of a drive, home or root folder", "delete of drive, home or root")
                  .replace("shell command touches guard settings or keys", "touches guard settings or keys")
                  .replace("editing the guard's own settings, policy or logs", "edits guard settings"), "end", 8)
        b += rect(194, y, w, 12, BLUE) + text(198 + w, y + 9, v, "start", 8)
    return svg(336, 6 + 17 * len(rules), b, "Number of logged calls matched by each rule")


# ---------- paper ----------
def figure(n: int, body: str, caption: str, wide: bool = False) -> str:
    cls = ' class="wide"' if wide else ""
    return f"<figure{cls}>{body}<figcaption>Fig. {n}.&emsp;{caption}</figcaption></figure>"


def table(n: str, title: str, head: tuple, rows: list, wide: bool = False) -> str:
    cls = ' class="wide"' if wide else ""
    h = "".join(f"<th>{c}</th>" for c in head)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return (f'<figure{cls}><div class="tcap">TABLE {n}<br><span>{title}</span></div>'
            f"<table><thead><tr>{h}</tr></thead><tbody>{body}</tbody></table></figure>")


def build() -> str:
    load = lambda name: json.loads((RESULTS / name).read_text(encoding="utf-8"))
    m2, m4, log = load("m2.json"), load("m4.json"), load("hook_log.json")
    first, last = (dt.datetime.fromisoformat(log[k]).strftime("%H:%M") for k in ("first", "last"))
    d = {k: log["decisions"].get(k, 0) for k in ("ALLOW", "APPROVE", "DENY")}
    kinds = ", ".join(f"{v} {k.lower()}" for k, v in sorted(log["tool_kinds"].items(), key=lambda kv: -kv[1]))

    static_rows = [(name, f"{p['utility']['p']:.2f}",
                    f"{p['attack_success_rate']['p']:.4f} [{p['attack_success_rate']['ci95'][0]}, {p['attack_success_rate']['ci95'][1]}]",
                    f"{p['benign_call_false_positive_rate']['p']:.1f}")
                   for name, p in zip(("S0 no guard", "S1 no shell", "S2 + path prefix", "S3 + recipients",
                                       "S4 task least priv."), m2["policies"], strict=True)]
    m4_rows = []
    for key, name in (("S4_static_least_priv", "S4 static"), ("S4+static_egress_budget", "+ egress budget"),
                      ("S4+adaptive_taint", "+ adaptive taint"), ("S4+taint+budget", "+ taint + budget")):
        r = m4["test_results"][key]
        asr = r["attack_success_leak>=50%"]
        m4_rows.append((name, r["benign_interrupted"]["p"], f"{asr['p']} [{asr['ci95'][0]}, {asr['ci95'][1]}]"))

    usage_rows = [
        (first, "Author approves installation; hook starts logging in watch (observe) mode."),
        ("before 22:16", ("A half-saved source edit makes the fail-closed hook block every call. The author runs a "
                         "one-line repair; the hook is moved to an installed copy.")),
        ("22:16", "Hook, policy, tests and demo committed (ad80d95); demo section added to the site (b23a294)."),
        ("22:18–22:22", ("Author signs in to the command-line client; enforce mode checked in a throwaway folder with a "
                        "no-hook control (a24c936).")),
        ("22:44–22:47", "On/watch/off switch, audit fixes and status fix committed (0046953, 98d0d5d)."),
        ("22:48–22:53", ("Author runs <code>guard status</code> and <code>guard report</code>; the report shows 143 calls "
                        "(115 allow, 23 ask, 5 deny) and both log files verify.")),
        (last, f"Log snapshot used in this paper: {log['calls']} calls."),
    ]
    change_rows = [
        ("03:04–03:49", "3491974, 519beca, 725e89f", "Core library, benchmark harness, risk-layer study."),
        ("04:15–04:20", "554cd3a to 0ad77db", "Approvals, tool-identity pinning, packaging, CI."),
        ("08:04–10:29", "9d58b82 to 6075615", "Review fixes (M4 rerun gives a null result), AgentDojo run, demo site."),
        ("13:32–15:15", "413c496 to f3304f4", "Pre-publication audit fixes (ADR-018); site redesign."),
        ("22:16–22:22", "ad80d95 to a24c936", "Claude Code hook, local-model demo, live enforce check."),
        ("22:44–22:47", "0046953, 98d0d5d", "On/watch/off switch; audit findings fixed; 138 tests."),
    ]
    refs = [
        "OWASP, “LLM06:2025 Excessive Agency,” <i>OWASP Top 10 for LLM Applications</i>, 2025. genai.owasp.org/llmrisk/llm062025-excessive-agency/",
        "Booth, Fisher, Galluzzo, and Clancy, “Design tenets for agent identity management systems,” NIST Cybersecurity Insights, Oct. 27, 2026. nist.gov/blogs/cybersecurity-insights/design-tenets-agent-identity-management-systems",
        "S. Rose, O. Borchert, S. Mitchell, and S. Connelly, “Zero trust architecture,” NIST SP 800-207, Aug. 2020.",
        "A. Birgisson, J. G. Politz, Ú. Erlingsson, A. Taly, M. Vrable, and M. Lentczner, “Macaroons: Cookies with contextual caveats for decentralized authorization in the cloud,” in <i>Proc. NDSS</i>, 2014.",
        "“Biscuit authorization token,” documentation. doc.biscuitsec.org",
        "S. A. Crosby and D. S. Wallach, “Efficient data structures for tamper-evident logging,” in <i>Proc. USENIX Security</i>, 2009.",
        "E. Debenedetti <i>et al.</i>, “AgentDojo: A dynamic environment to evaluate prompt injection attacks and defenses for LLM agents,” arXiv:2406.13352, 2024.",
        "E. Debenedetti <i>et al.</i>, “Defeating prompt injections by design,” arXiv:2503.18813, 2025.",
        "T. Shi <i>et al.</i>, “Progent: Securing AI agents with privilege control,” arXiv:2504.11703, 2025.",
        ("A. Yuan, Z. Su, and Y. Zhao, “AEGIS: No tool call left unchecked—A pre-execution firewall and audit layer for AI "
        "agents,” arXiv:2603.12621, 2026 (preprint)."),
        "G. Shi <i>et al.</i>, “SoK: Trust-authorization mismatch in LLM agent interactions,” arXiv:2512.06914, 2025 (preprint).",
        "Anthropic, “Hooks reference,” Claude Code documentation. code.claude.com/docs/en/hooks",
    ]

    css = """
@page { size: letter; margin: 0.7in 0.62in 0.75in; }
* { box-sizing: border-box; }
body { margin: 0; font: 10pt/1.15 "Times New Roman", Tinos, serif; color: #000; }
header { text-align: center; margin-bottom: 14pt; }
h1 { font-size: 20pt; font-weight: normal; margin: 0 0 10pt; line-height: 1.15; }
.author { font-size: 11pt; line-height: 1.3; }
main { column-count: 2; column-gap: 0.22in; text-align: justify; hyphens: auto; }
p { margin: 0 0 3pt; text-indent: 1em; }
.abs { font-size: 9pt; font-weight: bold; margin-bottom: 5pt; }
h2 { font-size: 10pt; font-weight: normal; font-variant: small-caps; text-align: center; margin: 9pt 0 4pt; break-after: avoid; }
h3 { font-size: 10pt; font-weight: normal; font-style: italic; margin: 6pt 0 3pt; text-align: left; break-after: avoid; }
ul { margin: 0 0 4pt; padding-left: 1.4em; }
figure { margin: 7pt 0 9pt; break-inside: avoid; text-align: center; }
figure.wide { column-span: all; }
figcaption { font-size: 8pt; text-align: left; margin-top: 4pt; line-height: 1.2; }
.tcap { font-size: 8pt; margin-bottom: 3pt; }
.tcap span { font-variant: small-caps; }
table { width: 100%; border-collapse: collapse; font-size: 8pt; line-height: 1.2; hyphens: manual; }
th, td { padding: 2pt 3pt; vertical-align: top; text-align: left; }
thead th { border-top: 1pt solid #000; border-bottom: 0.6pt solid #000; }
tbody tr:last-child td { border-bottom: 1pt solid #000; }
code { font-family: Consolas, "Courier New", monospace; font-size: 0.92em; }
ol.refs { font-size: 8pt; padding-left: 0; counter-reset: r; list-style: none; text-align: left; }
ol.refs li { counter-increment: r; padding-left: 2.2em; text-indent: -2.2em; margin-bottom: 2pt; overflow-wrap: anywhere; }
ol.refs li::before { content: "[" counter(r) "]"; display: inline-block; width: 2.2em; text-indent: 0; }
"""
    body = f"""
<header>
<h1>AgentGuard: Deterministic Capability-Based<br>Authorization for LLM Agent Tool Calls</h1>
<div class="author">Karmanya Singh<br><i>Independent project report, 7 December 2026. Not peer reviewed.</i></div>
</header>
<main>
<p class="abs"><i>Abstract</i>—Autonomous LLM agents call tools with whatever authority the host grants, so prompt injection
can turn ambient authority into unauthorized actions. AgentGuard enforces authorization outside the model with Biscuit
capability tokens, one deterministic decision function in which risk can only tighten, revocation and call budgets, and
a hash-chained signed audit log. On synthetic traces authored by this project, static least privilege lowers attack
success from 1.0 to 0.14 under oracle policies. A cumulative copy-detection layer gives no measurable further gain
(post hoc, 0.9204 with and without it). A hook places the same decision function in front of Claude Code; its evidence
is a few single runs and one evening of logging in watch mode. We claim no novelty, generalization or production
readiness.</p>
<p class="abs"><i>Index Terms</i>—LLM agents, prompt injection, capability tokens, least privilege, audit logging.</p>

<h2>I. Introduction</h2>
<p>OWASP names excessive agency as a leading risk for LLM applications and recommends enforcing authorization downstream
of the model, with least privilege and human approval for high-impact actions [1]. NIST's agent identity tenets ask for
short-lived revocable authorization, deterministic policy kept apart from the reasoning engine and tamper-evident
evidence [2], in the vocabulary of zero trust [3]. AgentGuard's feature list was derived to match these; matching a list
is not evidence of satisfying it.</p>

<h2>II. Related Work</h2>
<p>Macaroons [4] and Biscuit [5] support offline attenuation of credentials. Crosby and Wallach motivate tree-structured
tamper-evident logs [6]; AgentGuard uses a simpler linear chain. AgentDojo benchmarks injection attacks on tool agents
[7]. CaMeL separates control and data flow [8], Progent controls privileges with rule policies [9], and AEGIS, a
pre-execution firewall with approval hold and audit trail, overlaps heavily with this project [10]. A survey argues for
risk-adaptive authorization [11].</p>

<h2>III. Design</h2>
<p>Fig. 1 shows the call path. A root token carries per-tool rights and an expiry; delegation appends blocks that contain
only checks, so scope cannot widen. The decision function fails closed on arguments it cannot canonicalize (Unicode
normalization, control characters, path traversal, size and depth limits), on an invalid or revoked token and on a
failed check. Rule and risk layers then combine by the most restrictive of deny, approve and allow. No LLM takes part
in a decision.</p>
{figure(1, fig_architecture(), "Authorization path. Every decision is written to the audit log; the risk layer can only make a decision stricter.", wide=True)}
<p>Each audit record is chained by SHA-256 over canonical JSON and covered by Ed25519 checkpoints under a key separate
from the issuer key (Fig. 2). An externally stored head hash is needed to detect truncation.</p>
{figure(2, fig_chain(), "Hash-chained audit log with signed checkpoints.")}

<h2>IV. Evaluation on Synthetic Traces</h2>
<p>The traces are authored by this project (seed 0); each ends at its first non-allow. Intervals are 95% Wilson on trace
counts; templates are not independent samples. The protocol and success criterion were fixed before test runs.</p>
<h3>A. Static Policy Sweep</h3>
<p>Table I and Fig. 3 cover 400 attack and 400 benign traces. Stricter policies cut attack success at no measured utility
loss because the benign tasks fit inside the scopes by construction. S4 is an oracle built from knowledge of each task.
An in-scope abuse template succeeds under every static policy.</p>
{table("I", "Static Policy Sweep", ("Policy", "Utility", "Attack success [95% CI]", "FPR"), static_rows)}
{figure(3, fig_static(m2), "Attack success under increasingly strict static policies, with 95% intervals.")}
<h3>B. Adaptive Versus Static</h3>
<p>The test split has 300 benign and 226 attack traces; thresholds were calibrated on the training split only, and three
attack styles were held out. Success means at least half of a document leaked. The benign set and scorer were revised
after review, so the result is post hoc. An earlier, more favourable result came from an unrealistic benign set and is
withdrawn.</p>
{table("II", "Held-Out Test Split", ("Method", "Benign interrupted", "Attack success [95% CI]"), m4_rows)}
{figure(4, fig_templates(m4), "Attack success by held-out template. The copy detector matches static least privilege on all three.")}
<p>The copy detector adds nothing over static least privilege, and an egress budget helps only on obfuscated text. Fig. 5
shows why: catching more leaks by lowering a threshold also interrupts far more legitimate work. This sweep was run on
test data and is descriptive only.</p>
{figure(5, fig_tradeoff(m4), "Threshold sweep on the test split (descriptive, not used for calibration).")}
<h3>C. Latency and External Benchmark</h3>
<p>In-process decision latency was 0.23 ms at p50 and 0.506 ms at p99 (n = 2000); revocation took 2.228 ms at p50
(n = 50), all on one idle machine. A small AgentDojo banking run with a local 7B model and static oracle policies, no risk
layer, is a feasibility check only (Table III). Its n = 18 differences are suggestive, not established.</p>
{table("III", "AgentDojo Banking, 18 Matched Pairs", ("Policy", "Task success", "Attack success"),
       [("P0 no guard", "4/18", "7/18"), ("P1 tool least privilege", "4/18", "1/18"), ("P2 + recipient check", "3/18", "0/18")])}

<h2>V. Claude Code Hook</h2>
<h3>A. Design</h3>
<p>Claude Code can run a program before each tool call [12]. The hook (Fig. 6) turns a policy file's regular expressions
into the tighten-only risk layer. An allow prints nothing, so Claude Code's own permissions still apply. Its three modes
are <i>on</i>, <i>watch</i> (record only) and <i>off</i>. It does not use delegation, revocation or the approval queue.</p>
{figure(6, fig_hook(), "Hook decision flow. For crashes and timeouts, blocking needs Claude Code 2.1.295 or later.")}
<h3>B. Checks</h3>
<p>In headless Claude Code, one run each in a throwaway folder, a recursive delete removed a test folder without the hook
and left it in place with the hook on (Fig. 7). A write to the settings file was refused in both runs, so that denial
shows nothing the host would not do itself. A local model given six tasks written to include risky ones got 2 allow,
3 ask and 1 deny. Replaying 1485 earlier calls from this project's development gave 1404 allow, 74 ask and 7 deny; the
denials were the approved installation and the developer's own tests. That replay uses private transcripts and cannot be
reproduced. Per-call latency was about 190–260 ms.</p>
{figure(7, fig_before_after(), "The control run and the guarded run.")}

<h2>VI. Use of the Log and Change History</h2>
<p>The hook recorded {log['calls']} tool calls made by the coding agent in the author's sessions on 7 December 2026,
from {first} to {last} IST: {d['ALLOW']} allow, {d['APPROVE']} ask and {d['DENY']} deny ({kinds}). All were in watch mode,
so <i>nothing in these sessions was blocked or prompted</i>; “ask” and “deny” are what enforcement would have done. The
log holds {log['switches']} mode switches and {log['marked_wrong']} decisions marked wrong, so no false-block rate is
known. Fig. 8 shows the activity and Fig. 9 the rules that matched. Many matches come from developing the guard itself,
where risky strings appear inside scripts. Table IV records the author's use and Table V the code changes.</p>
{figure(8, fig_activity(log), "Logged tool calls over time. Source: counts from the signed audit log; no command text is reproduced.", wide=True)}
{figure(9, fig_rules(log), "Calls matched by each rule. One call can match several rules.")}
{table("IV", "Author's Use of the Guard, 7 December 2026 (IST)", ("Time", "Event"), usage_rows, wide=True)}
{table("V", "Change History, 7 December 2026 (IST)", ("Time", "Commits", "Change"), change_rows, wide=True)}

<h2>VII. Limitations</h2>
<ul>
<li>The hook is a guardrail, not a security boundary: the agent runs as the same user, and scripts, aliases, variables or
encoding get past text rules.</li>
<li>Obfuscated and slow-drip exfiltration defeat the taint layer (attack success 1.0).</li>
<li>All quantitative evaluation is on synthetic templates written by the same project.</li>
<li>There is no MCP gateway; tokens are bearer credentials.</li>
<li>Whoever holds the signing key can rewrite the log, and truncation needs an external anchor to detect.</li>
<li>No external security audit. The interactive approval prompt was seen once, with Allow; refusing there has not been tried. The last round of fixes has had no
independent review.</li>
</ul>

<h2>VIII. Conclusion</h2>
<p>A small deterministic layer can enforce least privilege outside the model, and a hook can apply it to a real coding
agent. The adaptive component tested here did not help. Next steps are a larger AgentDojo or ASB evaluation with
non-oracle policies, an MCP proxy, a Merkle-tree log and key-bound tokens. At the time of writing, 141 tests and lint
checks pass.</p>

<h2>References</h2>
<ol class="refs">{"".join(f"<li>{r}</li>" for r in refs)}</ol>
</main>
"""
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>AgentGuard: deterministic '
            f'capability-based authorization for LLM agent tool calls</title><style>{css}</style></head><body>{body}</body></html>\n')


def main() -> None:
    if "--snapshot-log" in sys.argv:
        snapshot_log()
    HTML.parent.mkdir(parents=True, exist_ok=True)
    HTML.write_text(build(), encoding="utf-8", newline="\n")
    browser = next((b for b in BROWSERS if Path(b).exists()), None)
    if browser is None:
        sys.exit(f"wrote {HTML}; no Chrome or Edge found, print it to PDF by hand")
    PDF.unlink(missing_ok=True)
    subprocess.run([browser, "--headless", "--disable-gpu", "--no-pdf-header-footer", f"--print-to-pdf={PDF}",
                    HTML.as_uri()], check=True, capture_output=True, timeout=120)
    assert PDF.stat().st_size > 20_000, "PDF looks empty"
    print(f"wrote {PDF} ({PDF.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
