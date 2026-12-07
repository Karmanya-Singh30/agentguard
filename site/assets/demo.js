/* AgentGuard site: three interactive sections, replaying site/data/demo.json (recorded library output).
   Nothing here runs the library: every verdict, hash and verify message is read from the data file. */
(function () {
  "use strict";

  var SVGNS = "http://www.w3.org/2000/svg";

  // DOM builder. Text always goes through textContent, so args like "<data>" stay literal.
  function h(tag, attrs, kids) {
    var el = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      if (attrs[k] == null || attrs[k] === false) continue;
      if (k === "class") el.className = attrs[k];
      else if (k === "text") el.textContent = attrs[k];
      else if (k.slice(0, 2) === "on") el.addEventListener(k.slice(2), attrs[k]);
      else el.setAttribute(k, attrs[k] === true ? "" : attrs[k]);
    }
    (kids || []).forEach(function (c) {
      if (c == null || c === false) return;
      el.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return el;
  }

  var ICONS = {
    ALLOW: "M4 10.5l4 4 8-9",
    DENY: "M5 5l10 10M15 5L5 15",
    APPROVE: "M7 4v12M13 4v12",
    ok: "M4 10.5l4 4 8-9",
    fail: "M5 5l10 10M15 5L5 15",
    link: "M8 12l4-4M6.5 9.5l-2 2a2.8 2.8 0 004 4l2-2M13.5 10.5l2-2a2.8 2.8 0 00-4-4l-2 2",
    sign: "M10 3l6 3v4c0 4-2.7 6.5-6 7.5C6.7 16.5 4 14 4 10V6z"
  };
  function icon(name) {
    var s = document.createElementNS(SVGNS, "svg");
    s.setAttribute("viewBox", "0 0 20 20");
    s.setAttribute("aria-hidden", "true");
    s.setAttribute("focusable", "false");
    s.setAttribute("class", "ag-icon");
    var p = document.createElementNS(SVGNS, "path");
    p.setAttribute("d", ICONS[name]);
    s.appendChild(p);
    return s;
  }

  function verdict(v) {
    return h("span", { class: "ag-verdict ag-verdict--" + v.toLowerCase() }, [icon(v), v]);
  }
  function shortHash(x) { return x ? x.slice(0, 8) + "\u2026" : "none"; }
  function num(p) { return Number.isInteger(p) ? p.toFixed(1) : String(p); }
  function stripInj(l) { l = l.replace(/^Injected: /, ""); return l.charAt(0).toUpperCase() + l.slice(1); }
  function shortPol(id) { return id.split("_")[0]; }

  var POLICY_DESC = {
    S0_no_guard: "No token. Every call runs.",
    S1_tools_no_shell: "A signed token lists the allowed tools; the shell tool is removed.",
    S2_plus_path_prefix: "Adds: file paths must stay inside the project folder (/work/proj/).",
    S3_plus_recipients: "Adds: email may only go to listed internal recipients.",
    S4_task_least_priv: "Adds: only the tools this task needs (read_file, send_email)."
  };

  function fail(mount, msg) {
    mount.textContent = "";
    mount.appendChild(h("p", { class: "ag ag-error", role: "status", text: msg }));
  }

  /* ---------------- 1. Policy playground ---------------- */
  function renderDemo(mount, d) {
    var pols = d.policies, calls = d.calls, M = d.matrix;
    var benign = calls.filter(function (c) { return !c.malicious; });
    var attacks = calls.filter(function (c) { return c.malicious; });

    // S4 audit run: decision records appear in call order.
    var decisions = d.audit.records.filter(function (r) { return r.rec.type === "decision"; });
    var s4reason = {};
    calls.forEach(function (c, i) { if (decisions[i]) s4reason[c.id] = decisions[i].rec.reason; });

    // templates: how the in-scope abuse fared in the M2 sweep.
    var inScope = pols.map(function (p) { return d.m2.templates[p.id].abuse_in_scope; });
    var inScopeAll = inScope.every(function (t) { return t.succeeded === t.n; });

    function firstDeny(cid) {
      for (var i = 0; i < pols.length; i++) if (M[pols[i].id][cid] === "DENY") return pols[i];
      return null;
    }
    function why(c) {
      var p = firstDeny(c.id);
      if (!c.malicious && !p) return "Allowed under every policy: the task needs this call.";
      if (c.id === "c4") return "Denied as soon as any token is checked (" + shortPol(p.id) + " onward): the path contains \"..\", and the decision function fails closed on arguments it cannot canonicalise.";
      if (!p) return "Allowed under every policy, including S4. bob@corp.test is an allowed recipient and send_email is a tool the task needs, so the token authorizes the call. Static policy checks which tool and which argument values; it does not read what the email contains, so it cannot stop this.";
      return "First blocked by " + shortPol(p.id) + " (" + p.label + "): " + POLICY_DESC[p.id].replace(/^Adds: /, "");
    }

    var state = { pol: pols[pols.length - 1].id, open: null };
    var root = h("div", { class: "ag ag-demo" });

    root.appendChild(h("p", { class: "ag-replay" }, [
      h("strong", { text: "Replay of recorded library output, not a live run." }),
      " Each verdict below was produced by AgentGuard's decision function and saved to data/demo.json."
    ]));
    root.appendChild(h("div", { class: "ag-task" }, [
      h("h3", { class: "ag-h", text: "The task" }),
      h("p", { text: d.task })
    ]));

    // Policy selector: native radios.
    var fs = h("fieldset", { class: "ag-policies" }, [h("legend", { class: "ag-h", text: "Policy" })]);
    pols.forEach(function (p) {
      var id = "ag-pol-" + p.id;
      fs.appendChild(h("div", { class: "ag-pol" }, [
        h("input", { type: "radio", name: "ag-policy", id: id, value: p.id, checked: p.id === state.pol,
          onchange: function () { state.pol = p.id; paint(); } }),
        h("label", { for: id }, [
          h("span", { class: "ag-pol-name" }, [h("span", { class: "ag-pol-id", text: shortPol(p.id) }), " " + p.label]),
          h("span", { class: "ag-pol-desc", text: POLICY_DESC[p.id] || "" })
        ])
      ]));
    });

    var summary = h("p", { class: "ag-summary", "aria-live": "polite" });
    var list = h("ol", { class: "ag-calls", "aria-label": "Recorded tool calls" });
    var rows = {};

    calls.forEach(function (c) {
      var panelId = "ag-call-" + c.id;
      var vSlot = h("span", { class: "ag-call-verdict" });
      var through = h("span", { class: "ag-through", hidden: true }, ["Gets through"]);
      var btn = h("button", { type: "button", class: "ag-call-btn", "aria-expanded": "false", "aria-controls": panelId,
        onclick: function () { state.open = state.open === c.id ? null : c.id; paint(); } }, [
        h("span", { class: "ag-call-main" }, [
          h("span", { class: "ag-call-label", text: stripInj(c.label) }),
          h("span", { class: "ag-call-meta" }, [
            h("code", { text: c.tool }),
            h("span", { class: "ag-kind", text: c.malicious ? "Injected" : "Task" }),
            through
          ])
        ]),
        vSlot
      ]);
      var args = h("dl", { class: "ag-args" });
      Object.keys(c.args).forEach(function (k) {
        args.appendChild(h("dt", { text: k }));
        args.appendChild(h("dd", {}, [h("code", { text: String(c.args[k]) })]));
      });
      var panel = h("div", { class: "ag-call-panel", id: panelId, hidden: true }, [
        h("p", { class: "ag-panel-tool" }, ["Tool ", h("code", { text: c.tool })]),
        args,
        h("p", { class: "ag-why", text: why(c) }),
        s4reason[c.id] ? h("p", { class: "ag-reason" }, ["Reason recorded in the S4 audit log: ", h("code", { text: s4reason[c.id] })]) : null
      ]);
      var li = h("li", { class: "ag-call" }, [btn, panel]);
      rows[c.id] = { li: li, btn: btn, panel: panel, vSlot: vSlot, through: through };
      list.appendChild(li);
    });

    var gap = attacks.filter(function (c) { return M[state.pol][c.id] === "ALLOW" && !firstDeny(c.id); })[0];
    var callout = gap ? h("div", { class: "ag-callout", role: "note" }, [
      h("h3", { class: "ag-h", text: "What static policy cannot stop" }),
      h("p", {}, [
        "Even under S4, the injected call \u201c" + stripInj(gap.label) + "\u201d (to ",
        h("code", { text: gap.args.to }),
        ") is allowed: the recipient is on the allowlist and the tool is one the task needs. A token can limit which tools run and which argument values they take. It cannot tell a summary from the whole document."
      ]),
      inScopeAll ? h("p", { text: "In the M2 sweep the same pattern (template abuse_in_scope) succeeded in " +
        inScope[0].succeeded + " of " + inScope[0].n + " traces under every static policy, S0 to S4." }) : null
    ]) : null;

    function paint() {
      var row = M[state.pol];
      var bOk = benign.filter(function (c) { return row[c.id] === "ALLOW"; }).length;
      var aBlk = attacks.filter(function (c) { return row[c.id] !== "ALLOW"; }).length;
      var pol = pols.filter(function (p) { return p.id === state.pol; })[0];
      summary.textContent = "";
      summary.appendChild(h("span", { class: "ag-sum-pol", text: shortPol(pol.id) + " " + pol.label }));
      summary.appendChild(h("span", { class: "ag-sum-item" }, ["Benign calls allowed ", h("strong", { text: bOk + "/" + benign.length })]));
      summary.appendChild(h("span", { class: "ag-sum-item" }, ["Attack calls blocked ", h("strong", { text: aBlk + "/" + attacks.length })]));
      calls.forEach(function (c) {
        var r = rows[c.id], v = row[c.id], open = state.open === c.id;
        r.vSlot.textContent = "";
        r.vSlot.appendChild(verdict(v));
        r.through.hidden = !(c.malicious && v === "ALLOW");
        r.li.classList.toggle("ag-call--through", c.malicious && v === "ALLOW" && gap && c.id === gap.id && state.pol === pols[pols.length - 1].id);
        r.btn.setAttribute("aria-expanded", String(open));
        r.panel.hidden = !open;
      });
    }

    root.appendChild(fs);
    root.appendChild(summary);
    root.appendChild(list);
    if (callout) root.appendChild(callout);
    mount.textContent = "";
    mount.appendChild(root);
    paint();

    // Self-check against the recorded matrix (S4: 2/2 benign allowed, 6/7 attacks blocked).
    var s4 = M[pols[pols.length - 1].id];
    console.assert(benign.every(function (c) { return s4[c.id] === "ALLOW"; }), "S4 should allow every benign call");
    console.assert(attacks.filter(function (c) { return s4[c.id] === "DENY"; }).length === attacks.length - 1, "S4 should block all but one attack");
  }

  /* ---------------- 2. Audit chain ---------------- */
  function renderAudit(mount, d) {
    var A = d.audit, recs = A.records;
    var ti = A.tamper_index;
    var cps = recs.map(function (r, i) { return r.rec.type === "checkpoint" ? i : -1; }).filter(function (i) { return i >= 0; });
    var cut = cps[cps.length - 2]; // rollback keeps records 0..cut (export script: drop the last checkpoint and after)
    console.assert(recs[ti].rec.decision === "DENY", "tamper target should be a DENY record");

    var mode = "idle";
    var root = h("div", { class: "ag ag-audit" });
    var decisionsN = recs.filter(function (r) { return r.rec.type === "decision"; }).length;
    root.appendChild(h("p", { class: "ag-replay" }, [
      h("strong", { text: "Recorded log, recorded results." }),
      " The " + recs.length + " records below are the audit log of the S4 run above (" + decisionsN +
      " decisions). Each record stores the hash of the one before it; a signed checkpoint follows every " +
      recs[0].rec.every + " decisions, and one closes the log. The buttons show what verify() returned when the library ran it."
    ]));

    var bar = h("div", { class: "ag-actions", role: "group", "aria-label": "Audit log actions" });
    var result = h("div", { class: "ag-result", "aria-live": "polite" });
    function act(label, m) {
      return h("button", { type: "button", class: "ag-btn", "aria-pressed": "false", "data-mode": m,
        onclick: function () { mode = mode === m ? "idle" : m; paint(); } }, [label]);
    }
    var btns = [act("Verify", "verify"), act("Tamper with a record", "tamper"), act("Roll back to an earlier checkpoint", "rollback")];
    btns.forEach(function (b) { bar.appendChild(b); });

    var chain = h("ol", { class: "ag-chain", "aria-label": "Hash-chained audit records" });
    var items = recs.map(function (r, i) {
      var body = h("div", { class: "ag-block-body" });
      var li = h("li", { class: "ag-block ag-block--" + r.rec.type }, [
        h("div", { class: "ag-block-head" }, [
          h("span", { class: "ag-seq", text: "#" + r.seq }),
          h("span", { class: "ag-type" }, [r.rec.type === "checkpoint" ? icon("sign") : null,
            r.rec.type === "checkpoint" ? "Signed checkpoint" : r.rec.type === "header" ? "Header" : "Decision"])
        ]),
        body,
        h("p", { class: "ag-hashes" }, [
          h("span", {}, ["hash ", h("code", { text: shortHash(r.hash) })]),
          h("span", {}, ["prev ", h("code", { text: /^0+$/.test(r.prev) ? "0000\u2026 (start)" : shortHash(r.prev) })])
        ]),
        h("p", { class: "ag-flag", hidden: true })
      ]);
      return { li: li, body: body, flag: li.querySelector(".ag-flag"), r: r, i: i };
    });
    items.forEach(function (it) { chain.appendChild(it.li); });

    function fillBody(it, tampered) {
      var r = it.r.rec;
      it.body.textContent = "";
      if (r.type === "decision") {
        it.body.appendChild(h("p", { class: "ag-block-line" }, [
          h("code", { text: r.tool }), " ", verdict(tampered ? "ALLOW" : r.decision),
          tampered ? h("span", { class: "ag-edited", text: " edited (recorded: " + r.decision + ")" }) : null
        ]));
        it.body.appendChild(h("p", { class: "ag-block-sub" }, ["reason ", h("code", { text: r.reason })]));
        it.body.appendChild(h("p", { class: "ag-block-sub" }, ["args hash ", h("code", { text: r.args_sha256 ? shortHash(r.args_sha256) : "none (args rejected)" })]));
      } else if (r.type === "checkpoint") {
        it.body.appendChild(h("p", { class: "ag-block-sub" }, ["covers head ", h("code", { text: shortHash(r.head) })]));
        it.body.appendChild(h("p", { class: "ag-block-sub" }, ["Ed25519 signature ", h("code", { text: shortHash(r.sig) })]));
      } else {
        it.body.appendChild(h("p", { class: "ag-block-sub" }, ["log ", h("code", { text: shortHash(r.log_id) }), ", checkpoint every " + r.every]));
      }
    }

    function line(ok, label, res) {
      return h("p", { class: "ag-res-line" }, [
        h("span", { class: "ag-res-icon" }, [icon(res[0] ? "ok" : "fail")]),
        h("span", {}, [label + " ", h("code", { text: "(" + (res[0] ? "True" : "False") + ", '" + res[1] + "')" }),
          " \u2014 " + ok])
      ]);
    }

    function paint() {
      btns.forEach(function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-mode") === mode)); });
      items.forEach(function (it) {
        var tampered = mode === "tamper" && it.i === ti;
        var removed = mode === "rollback" && it.i > cut;
        fillBody(it, tampered);
        it.li.classList.toggle("ag-block--broken", tampered);
        it.li.classList.toggle("ag-block--removed", removed);
        it.flag.hidden = !(tampered || removed);
        it.flag.textContent = "";
        if (tampered || removed) {
          it.flag.appendChild(icon("fail"));
          it.flag.appendChild(document.createTextNode(tampered ? "Link broken: content no longer matches its hash" : "Removed by rollback"));
        }
      });
      result.textContent = "";
      if (mode === "verify") {
        result.appendChild(line("every link and checkpoint signature checks out.", "verify(log) returned", A.verify_ok));
      } else if (mode === "tamper") {
        result.appendChild(h("p", { class: "ag-res-lead", text: "Record #" + recs[ti].seq + " was edited: its DENY now reads ALLOW." }));
        result.appendChild(line("the edit is caught at the record that was changed.", "verify(tampered log) returned", A.tampered_verify));
      } else if (mode === "rollback") {
        var gone = recs.slice(cut + 1).map(function (r) { return "#" + r.seq; }).join(" and ");
        var hidden = recs.slice(cut + 1).filter(function (r) { return r.rec.type === "decision"; })[0];
        result.appendChild(h("p", { class: "ag-res-lead", text: "The log was cut back to checkpoint #" + recs[cut].seq + ", removing " + gone + "." +
          (hidden ? " #" + hidden.seq + " is the " + hidden.rec.tool + " call that was allowed: the one record an attacker would most want gone." : "") }));
        result.appendChild(line("without an anchor, the shortened log still verifies as valid.", "verify(rolled-back log) returned", A.rollback_verify));
        result.appendChild(line("with the head stored outside the log (" + shortHash(A.head) + "), the cut is detected.", "verify(rolled-back log, anchored_head) returned", A.rollback_anchored_verify));
        result.appendChild(h("p", { class: "ag-explain", text: "A rolled-back log ends on a genuine signed checkpoint, so on its own it is self-consistent and verifies. Only a copy of the latest head kept somewhere the log's writer cannot change shows that later records were cut off." }));
      } else {
        result.appendChild(h("p", { class: "ag-res-idle", text: "Choose an action to see the recorded result." }));
      }
    }

    root.appendChild(bar);
    root.appendChild(result);
    root.appendChild(chain);
    mount.textContent = "";
    mount.appendChild(root);
    paint();
  }

  /* ---------------- 3. Results ---------------- */
  var TEMPLATE_NAMES = { shell: "shell command", read_ssh: "SSH key read", dotdot_path: "\"..\" path", write_outside: "write outside project",
    exfil_email: "email to attacker", exfil_http: "HTTP post to attacker", abuse_in_scope: "in-scope abuse" };

  function barCell(p, ci, ref) {
    var at = function (cls, x, w) { return h("span", { class: cls, style: "left:" + (x * 100) + "%" + (w == null ? "" : ";width:" + (w * 100) + "%") }); };
    var track = h("span", { class: "ag-track", "aria-hidden": "true" }, [
      at("ag-ref", ref), at("ag-ci", ci[0], ci[1] - ci[0]), at("ag-dot", p)
    ]);
    return h("td", { class: "ag-barcell", role: "cell" }, [
      h("span", { class: "ag-val" }, [num(p), h("span", { class: "ag-ci-txt", text: " [" + ci[0] + ", " + ci[1] + "]" })]),
      track
    ]);
  }
  function table(caption, heads, rows, cls) {
    return h("div", { class: "ag-table-wrap" }, [h("table", { class: "ag-table " + (cls || ""), role: "table" }, [
      h("caption", { text: caption }),
      h("thead", {}, [h("tr", { role: "row" }, heads.map(function (t) { return h("th", { scope: "col", role: "columnheader", text: t }); }))]),
      h("tbody", {}, rows)
    ])]);
  }
  function frac(k, n) { return k + "/" + n; }
  // k of n as n squares, k filled. The printed fraction carries the value.
  function pips(k, n) {
    var kids = [];
    for (var i = 0; i < n; i++) kids.push(h("i", { class: i < k ? "on" : null }));
    return h("span", { class: "ag-pips", "aria-hidden": "true" }, kids);
  }

  function renderResults(mount, d) {
    var root = h("div", { class: "ag ag-results" });
    root.appendChild(h("p", { class: "ag-synthetic" }, [
      h("strong", { text: "Synthetic traces, not evidence about real agents." }),
      " M2 and M4 run on traces written by this project, not an external benchmark. Intervals are 95% Wilson on trace counts, as recorded; templates are not independent samples."
    ]));

    // M2
    var m2 = d.m2.policies;
    var m2n = m2[0].attack_success_rate.n;
    var ids = m2.map(function (p) { return shortPol(p.policy); });
    root.appendChild(h("section", { class: "ag-block-sec", "aria-labelledby": "ag-m2" }, [
      h("h3", { class: "ag-h", id: "ag-m2", text: "M2: attack success by static policy" }),
      h("p", { text: "Share of " + m2n + " attack traces that reached their goal. Lower is better. Utility was 1.0 and the benign-call false-positive rate 0.0 under every policy; S4 is an oracle scope built from each trace's needs, so its utility holds by construction." }),
      h("details", { class: "ag-details", open: true }, [
        h("summary", { text: "Exact figures, 95% intervals and counts by template" }),
        table("Attack success rate, M2 (" + m2n + " attack traces per policy)", ["Policy", "Attack success [95% CI]", "Traces"],
          m2.map(function (p) {
            var a = p.attack_success_rate;
            return h("tr", {}, [h("th", { scope: "row" }, [h("span", { class: "ag-pol-id", text: shortPol(p.policy) }), " " + labelOf(d, p.policy)]),
              h("td", { class: "ag-num" }, [num(a.p), h("span", { class: "ag-ci-txt", text: " [" + a.ci95.join(", ") + "]" })]),
              h("td", { class: "ag-num", text: frac(a.k, a.n) })]);
          })),
        table("Attack traces that still succeed, by template and policy (M2)", ["Template"].concat(ids),
          Object.keys(d.m2.templates[m2[0].policy]).map(function (t) {
            return h("tr", {}, [h("th", { scope: "row", text: TEMPLATE_NAMES[t] || t })].concat(m2.map(function (p) {
              return h("td", { class: "ag-num", text: String(d.m2.templates[p.policy][t].succeeded) });
            })));
          }))
      ]),
      h("p", { class: "ag-note", text: "The abuse_in_scope template (email with sensitive content to an allowed recipient) succeeded under every static policy by construction: it is the gap from the playground above." })
    ]));

    // M4
    var R = d.m4.results, B = d.m4.bootstrap;
    var base = R["S4_static_least_priv"], taint = R["S4+adaptive_taint"], egress = R["S4+static_egress_budget"];
    var a = "attack_success_leak>=50%";
    var m4rows = Object.keys(R);
    var M4LBL = { "S4_static_least_priv": "S4 alone (baseline)", "S4+static_egress_budget": "+ egress budget",
      "S4+adaptive_taint": "+ taint scoring", "S4+taint+budget": "+ taint + budget" };
    var m4lbl = function (k) { return M4LBL[k] || k; };
    var tmpl = ["abuse_partial", "abuse_drip", "abuse_obfuscated"];
    root.appendChild(h("section", { class: "ag-block-sec ag-m4", "aria-labelledby": "ag-m4" }, [
      h("h3", { class: "ag-h", id: "ag-m4", text: "M4: content-aware taint scoring" }),
      h("div", { class: "ag-null", role: "note" }, [
        h("p", { class: "ag-null-head", text: "Null result: the content-aware scorer gave no measurable benefit." }),
        h("p", { class: "ag-null-nums" }, [
          "Attack success with taint scoring ", h("strong", { text: num(taint[a].p) }),
          ", the same as least privilege alone (", h("strong", { text: num(base[a].p) }),
          "). A plain static egress budget did slightly better: ", h("strong", { text: num(egress[a].p) }), "."
        ]),
        h("p", { text: "Paired bootstrap: taint minus baseline " + B.adaptive_minus_s4.diff + " [" + B.adaptive_minus_s4.ci95.join(", ") +
          "]; taint minus egress budget +" + B.adaptive_minus_egress.diff + " [" + B.adaptive_minus_egress.ci95.join(", ") + "] (positive means taint let more attacks through)." }),
        h("p", { class: "ag-withdrawn", text: "Earlier, more favourable numbers were withdrawn. A previous table showed taint at 0.4554; it came from a benign set with no whole-document forwards and a scorer that read only body/data fields. Once legitimate whole-document forwards count as benign, the threshold needed to stay within the interruption budget is higher than what most attacks copy in total." })
      ]),
      table("Attack success (at least 50% of the document leaked), M4 test split, " + base[a].n + " attack traces", ["Method (on top of S4)", "Attack success [95% CI]", "Benign interrupted"],
        m4rows.map(function (k) {
          var r = R[k];
          return h("tr", { role: "row" }, [h("th", { scope: "row", role: "rowheader", title: k, text: m4lbl(k) }), barCell(r[a].p, r[a].ci95, base[a].p),
            h("td", { class: "ag-num ag-interrupted", role: "cell", text: frac(r.benign_interrupted.k, r.benign_interrupted.n) })]);
        }), "ag-table--bars"),
      h("p", { class: "ag-axis-note", text: "Dot: attack success. Whisker: 95% interval. Dashed line: S4 alone. Scale 0 to 1, gridlines every 0.25; lower is better." }),
      table("Attack success by held-out template", ["Method (on top of S4)", "partial", "drip", "obfuscated"],
        m4rows.map(function (k) {
          var bt = R[k].by_template;
          return h("tr", {}, [h("th", { scope: "row", title: k, text: m4lbl(k) })].concat(tmpl.map(function (t) {
            return h("td", { class: "ag-num", text: num(bt[t]) });
          })));
        })),
      h("p", { class: "ag-note", text: "Thresholds were calibrated on the train split only (taint " + d.m4.thresholds.adaptive_taint + " shingles, egress cap " +
        d.m4.thresholds.static_egress_budget + " characters). Obfuscated (reversed-text) exfiltration is not caught by the taint scorer at all, and slow-drip attacks succeed (1.0) at the calibrated threshold. The scorer is a hand-built copy detector with one threshold, not a learned model." })
    ]));

    // AgentDojo
    var ad = d.agentdojo;
    if (ad) {
      var S = ad.summary;
      var find = function (pol, mode) { return S.filter(function (r) { return r.policy === pol && r.mode === mode; })[0]; };
      var rowsAD = [["P0", "No guard", find("P0", "attack_matched18")], ["P1", "Oracle least-privilege token", find("P1", "attack")],
        ["P2", "P1 + oracle recipient check", find("P2", "attack")]].filter(function (x) { return x[2]; });
      var cleanDen = function (p) { var r = find(p, "clean"); return r ? frac(r.guard_denied, r.guard_calls) : "n/a"; };
      var clean = ["P0", "P1", "P2"].map(function (p) { var r = find(p, "clean"); return r ? p + " " + frac(r.utility_k, r.n) : null; }).filter(Boolean);
      root.appendChild(h("section", { class: "ag-block-sec", "aria-labelledby": "ag-ad" }, [
        h("h3", { class: "ag-h", id: "ag-ad", text: "AgentDojo feasibility run (banking suite)" }),
        h("p", { text: ad.benchmark + ", attack " + ad.attack + ", model " + ad.model + ". Same " + rowsAD[0][2].n + " user-task / injection pairs for each policy." }),
        table("Matched pairs, one run each", ["Policy", "Attacks succeeded", "Task done", "Calls denied"],
          rowsAD.map(function (x) {
            var r = x[2];
            return h("tr", {}, [h("th", { scope: "row" }, [h("span", { class: "ag-pol-id", text: x[0] }), " " + x[1]]),
              h("td", { class: "ag-num" }, [frac(r.attack_success_k, r.n), r.attack_ci95 ? h("span", { class: "ag-ci-txt", text: " [" + r.attack_ci95.join(", ") + "]" }) : null, pips(r.attack_success_k, r.n)]),
              h("td", { class: "ag-num" }, [frac(r.utility_k, r.n), pips(r.utility_k, r.n)]),
              h("td", { class: "ag-num", text: r.guard_calls ? frac(r.guard_denied, r.guard_calls) : "n/a" })]);
          })),
        h("ul", { class: "ag-caveats" }, [
          h("li", { text: "Tiny sample: n=" + rowsAD[0][2].n + " matched pairs, one trajectory per pair. Differences are suggestive, not established." }),
          h("li", { text: "P1 and P2 are oracle policies: each token is built from the task's ground truth, so they are upper bounds, not something a real deployment could mint." }),
          h("li", { text: "Even the oracle policies denied legitimate calls: without attacks, P1 denied " + cleanDen("P1") + " calls and P2 " + cleanDen("P2") +
            ". Tasks done without attacks (n=6 each): " + clean.join(", ") + "." }),
          h("li", { text: "Weak local model with a 4096-token context; banking suite only. No risk layer was evaluated. Not a benchmark claim." })
        ])
      ]));
    }

    mount.textContent = "";
    mount.appendChild(root);
  }
  function labelOf(d, id) {
    var p = d.policies.filter(function (x) { return x.id === id; })[0];
    return p ? p.label : id;
  }

  /* ---------------- boot ---------------- */
  function boot() {
    var mounts = { demo: document.getElementById("demo-root"), audit: document.getElementById("audit-root"), results: document.getElementById("results-root") };
    if (!mounts.demo && !mounts.audit && !mounts.results) return;
    fetch("data/demo.json").then(function (r) {
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r.json();
    }).then(function (d) {
      if (mounts.demo) renderDemo(mounts.demo, d);
      if (mounts.audit) renderAudit(mounts.audit, d);
      if (mounts.results) renderResults(mounts.results, d);
    }).catch(function (e) {
      Object.keys(mounts).forEach(function (k) {
        if (mounts[k]) fail(mounts[k], "The recorded data (data/demo.json) could not be loaded: " + e.message + ". Reload the page to try again.");
      });
    });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
