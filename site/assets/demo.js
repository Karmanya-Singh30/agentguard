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
  // M2 graphic: one mark per attack trace, flowing through the policies. Counts come from m2.templates only.
  var TEMPLATE_NAMES = { shell: "shell command", read_ssh: "SSH key read", dotdot_path: "\"..\" path", write_outside: "write outside project",
    exfil_email: "email to attacker", exfil_http: "HTTP post to attacker", abuse_in_scope: "in-scope abuse" };

  function unitFlow(d) {
    var m2 = d.m2.policies, T = d.m2.templates, n = m2[0].attack_success_rate.n;
    var left = m2.map(function (p) { return p.attack_success_rate.k; });
    var survive = left[left.length - 1];
    var stages = m2.slice(1).map(function (p, i) {
      var prev = T[m2[i].policy], now = T[p.policy];
      var by = Object.keys(now).map(function (t) { return [t, prev[t].succeeded - now[t].succeeded]; }).filter(function (x) { return x[1] > 0; });
      return { id: shortPol(p.policy), name: labelOf(d, p.policy) + (i === m2.length - 2 ? " (oracle)" : ""), left: left[i + 1], drop: left[i] - left[i + 1],
        by: by.map(function (x) { return x[1] + " " + (TEMPLATE_NAMES[x[0]] || x[0]); }) };
    });
    // at = index of the stage that stops the mark; stages.length = never stopped.
    var ats = [];
    stages.forEach(function (st, i) { for (var j = 0; j < st.drop; j++) ats.push(i); });
    for (var j = 0; j < survive; j++) ats.push(stages.length);
    console.assert(ats.length === n && stages.every(function (st) {
      return st.by.reduce(function (a, b) { return a + parseInt(b, 10); }, 0) === st.drop;
    }), "template counts should match policy totals");

    console.assert(Object.keys(T[m2[m2.length - 1].policy]).every(function (t) {
      return T[m2[m2.length - 1].policy][t].succeeded === (t === "abuse_in_scope" ? survive : 0);
    }), "every survivor should be in-scope abuse");

    var summary = "Of " + n + " attack traces that all succeed with no guard: " + stages.map(function (st) {
      return st.left + " still succeed under " + st.id + " " + st.name + " (" + st.drop + " more stopped: " + st.by.join(", ") + ")";
    }).join("; ") + ". The " + survive + " that remain are in-scope abuse: an allowed call with content the token cannot see.";

    var seed = 7;
    function rnd() { seed = seed * 16807 % 2147483647; return seed / 2147483647; }
    for (var i = ats.length - 1; i > 0; i--) { var r = Math.floor(rnd() * (i + 1)), tmp = ats[i]; ats[i] = ats[r]; ats[r] = tmp; }
    var P = ats.map(function (at) { return { at: at, delay: rnd() * 1600, j: rnd() - 0.5 }; });
    var RUN = 2600, SETTLE = 550, END = 1600 + RUN + SETTLE;

    var canvas = h("canvas", { class: "ag-units-canvas", role: "img", "aria-label": summary });
    var ctx = canvas.getContext && canvas.getContext("2d");
    var still = matchMedia("(prefers-reduced-motion: reduce)").matches;
    var replay = h("button", { type: "button", class: "ag-btn", hidden: still, onclick: function () { play(); } }, ["Replay"]);
    var key = function (kind, text) { return h("li", {}, [h("span", { class: "ag-key ag-key--" + kind, "aria-hidden": "true" }), text]); };
    var fig = h("figure", { class: "ag-units" }, ctx ? [
      h("div", { class: "ag-units-bar" }, [
        h("ul", { class: "ag-legend" }, [key("flight", "attack trace"), key("deny", "stopped: DENY"), key("allow", "still succeeds: ALLOW")]),
        replay
      ]),
      canvas,
      h("figcaption", { class: "ag-note", text: "One mark per synthetic attack trace. Marks show recorded counts per template, not the order in which traces ran. S4 is an oracle built from knowledge of each task." })
    ] : [h("p", { text: summary })]);
    if (!ctx) return { fig: fig, ok: false };

    var css = getComputedStyle(document.documentElement);
    var C = {};
    ["text", "muted", "line", "allow", "deny", "font-sans", "font-mono"].forEach(function (k) { C[k] = css.getPropertyValue("--" + k).trim(); });

    var W = 0, H = 0, L = null, now = still ? END : 0, raf = 0;
    function font(size, weight, mono) { ctx.font = (weight || 400) + " " + size + "px " + C[mono ? "font-mono" : "font-sans"]; }
    function wrap(text, max) {
      var lines = [""];
      text.split(" ").forEach(function (word) {
        var cur = lines[lines.length - 1], next = cur ? cur + " " + word : word;
        if (cur && ctx.measureText(next).width > max) lines.push(word);
        else lines[lines.length - 1] = next;
      });
      return lines;
    }
    // Static text and gates are collected during layout; "count" entries are redrawn with the live number.
    function layout() {
      var ops = [], gates = [], wide = W >= 900;
      function t(str, x, y, o) { ops.push({ str: str, x: x, y: y, o: o || {} }); }
      function block(str, x, y, max, o, lh) {
        font(o.size, o.weight, o.mono);
        wrap(str, max).forEach(function (line) { t(line, x, y, o); y += lh; });
        return y;
      }
      var used = stages.map(function () { return 0; }).concat(0);
      var big = { size: 34, weight: 600, mono: true }, name = { size: 14, weight: 600 }, small = { size: 13, color: "muted" };
      var deny = { size: 16, weight: 600, mono: true, color: "deny" }, allow = { size: 15, weight: 600, mono: true, color: "allow" };
      if (wide) {
        var first = 250, step = (W - 262 - first) / (stages.length - 1), cols = Math.min(15, Math.floor((step - 20) / 10));
        var bx = W - 132;
        t(String(n), 0, 34, big);
        t("S0 no guard:", 0, 58, name); t("all succeed", 0, 76, name);
        P.forEach(function (p, i) { p.sx = 4 + (i % 16) * 8.5; p.sy = 104 + Math.floor(i / 16) * 8.5; });
        stages.forEach(function (st, i) {
          var x = first + i * step, c = { align: "center" };
          block(st.id + " " + st.name, x, 18, step - 14, Object.assign({}, name, c), 17);
          t(st.left + " left", x, 86, { size: 20, weight: 600, mono: true, align: "center" });
          gates.push({ x: x, y: 104, w: 0, h: 92 });
          t(null, x, 404, Object.assign({ count: i }, deny, c));
          st.by.reduce(function (y, line) { return block(line, x, y, step - 12, Object.assign({}, small, c), 17); }, 424);
        });
        t(String(survive), bx + 62, 44, Object.assign({}, big, { size: 44, align: "center" }));
        t("still get through", bx + 62, 70, Object.assign({}, name, { align: "center" }));
        var box = { x: bx, y: 104, w: 124, h: 12 + Math.ceil(survive / 7) * 16 };
        var y = box.y + box.h + 24;
        t("verdict: ALLOW", bx + 62, y, Object.assign({}, allow, { align: "center" }));
        block("in-scope abuse the token cannot see", bx + 62, y + 20, 128, Object.assign({}, small, { align: "center" }), 17);
        P.forEach(function (p) {
          var k = used[p.at]++;
          if (p.at < stages.length) {
            var gx = first + p.at * step;
            p.mx = gx - 8; p.my = 150 + p.j * 40;
            p.ex = gx - (cols - 1) * 5 + (k % cols) * 10; p.ey = 380 - Math.floor(k / cols) * 10;
          } else {
            p.mx = bx - 20; p.my = 150 + p.j * 70;
            p.ex = bx + 14 + (k % 7) * 16; p.ey = box.y + 14 + Math.floor(k / 7) * 16;
          }
        });
        H = 480;
      } else {
        var across = Math.floor((W - 4) / 8), per = Math.floor((W - 4) / 10);
        t(String(n), 0, 32, big);
        t("S0 no guard: all succeed", 0, 54, name);
        P.forEach(function (p, i) { p.sx = 4 + (i % across) * 8; p.sy = 70 + Math.floor(i / across) * 8; });
        var top = 70 + Math.ceil(n / across) * 8 + 8, piles = [];
        stages.forEach(function (st, i) {
          gates.push({ x: 0, y: top, w: W, h: 0 });
          var y = block(st.id + " " + st.name, 0, top + 24, W, name, 18);
          t(null, 0, y + 2, Object.assign({ count: i }, deny));
          t(st.left + " left", W, y + 2, { size: 16, weight: 600, mono: true, align: "right" });
          y = block(st.by.join(", "), 0, y + 22, W, small, 17);
          piles.push({ gate: top, y: y - 4 });
          top = y - 4 + Math.ceil(st.drop / per) * 10 + 12;
        });
        gates.push({ x: 0, y: top, w: W, h: 0 });
        t(String(survive), 0, top + 46, Object.assign({}, big, { size: 44 }));
        t("still get through", 64, top + 30, name);
        t("verdict: ALLOW", 64, top + 48, allow);
        var y2 = block("in-scope abuse the token cannot see", 0, top + 70, W, small, 17);
        var sCols = Math.floor((W - 12) / 16);
        var box = { x: 0, y: y2 - 6, w: W - 1, h: 12 + Math.ceil(survive / sCols) * 16 };
        P.forEach(function (p) {
          var k = used[p.at]++;
          p.mx = p.sx;
          if (p.at < stages.length) {
            p.my = piles[p.at].gate - 6;
            p.ex = 4 + (k % per) * 10; p.ey = piles[p.at].y + 4 + Math.floor(k / per) * 10;
          } else {
            p.my = top - 6;
            p.ex = 14 + (k % sCols) * 16; p.ey = box.y + 14 + Math.floor(k / sCols) * 16;
          }
        });
        H = Math.ceil(box.y + box.h + 2);
      }
      L = { ops: ops, gates: gates, box: box, wide: wide };
    }

    // Shape differs as well as colour: dot = in flight, cross = denied, ringed dot = allowed attack.
    function mark(kind, x, y, r) {
      ctx.beginPath();
      if (kind === "deny") {
        ctx.moveTo(x - r, y - r); ctx.lineTo(x + r, y + r); ctx.moveTo(x + r, y - r); ctx.lineTo(x - r, y + r);
        ctx.strokeStyle = C.deny; ctx.lineWidth = 1.8; ctx.stroke(); return;
      }
      ctx.arc(x, y, r, 0, 7);
      ctx.fillStyle = C[kind === "allow" ? "allow" : "text"]; ctx.fill();
      if (kind === "allow") { ctx.strokeStyle = C.text; ctx.lineWidth = 1.2; ctx.stroke(); }
    }
    function ease(x) { return x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2; }
    function draw(t) {
      ctx.clearRect(0, 0, W, H);
      ctx.strokeStyle = C.muted; ctx.lineWidth = 1;
      L.gates.forEach(function (g) {
        ctx.beginPath(); ctx.setLineDash([4, 4]);
        ctx.moveTo(g.x, g.y + 0.5); ctx.lineTo(g.x + g.w, g.y + g.h + 0.5); ctx.stroke();
      });
      ctx.setLineDash([]);
      ctx.strokeStyle = C.allow; ctx.lineWidth = 1.5; ctx.strokeRect(L.box.x + 0.5, L.box.y, L.box.w, L.box.h);

      var done = stages.map(function () { return 0; });
      var marks = P.map(function (p) {
        var u = t - p.delay;
        if (u <= 0) return ["flight", p.sx, p.sy, 2.6];
        // Time to reach a gate grows with how far the mark has to travel.
        var run = RUN * (p.at + 1) / (stages.length + 1);
        if (u < run) {
          var q = u / run, a = ease(Math.min(1, q * 3));
          return ["flight", p.sx + (p.mx - p.sx) * (L.wide ? q : a), p.sy + (p.my - p.sy) * (L.wide ? a : q), 2.6];
        }
        var s = Math.min(1, (u - run) / SETTLE), e = ease(s), x = p.mx + (p.ex - p.mx) * e, y = p.my + (p.ey - p.my) * e;
        if (p.at < stages.length) { done[p.at]++; return ["deny", x, y, 3.2]; }
        return [s > 0.5 ? "allow" : "flight", x, y, 2.6 + 2.9 * e];
      });
      L.ops.forEach(function (op) {
        var o = op.o;
        font(o.size, o.weight, o.mono);
        ctx.fillStyle = C[o.color || "text"]; ctx.textAlign = o.align || "left";
        ctx.fillText(o.count == null ? op.str : done[o.count] + " DENY", op.x, op.y);
      });
      marks.forEach(function (m) { mark(m[0], m[1], m[2], m[3]); });
    }
    function size() {
      var w = Math.floor(fig.clientWidth);
      if (!w) return;
      W = w >= 900 ? w : Math.min(w, 520);
      layout();
      var dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = W * dpr; canvas.height = H * dpr;
      canvas.style.width = W + "px"; canvas.style.height = H + "px";
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      draw(now);
    }
    function play() {
      cancelAnimationFrame(raf);
      var t0 = null;
      raf = requestAnimationFrame(function step(ts) {
        if (t0 === null) t0 = ts;
        now = Math.min(ts - t0, END);
        if (L) draw(now);
        if (now < END) raf = requestAnimationFrame(step);
      });
    }
    // Call once the figure is in the document.
    function start() {
      var seenW = -1;
      function resized() { if (fig.clientWidth !== seenW) { seenW = fig.clientWidth; size(); } }
      resized();
      if (window.ResizeObserver) new ResizeObserver(resized).observe(fig);
      if (document.fonts) document.fonts.ready.then(size);
      if (still) return;
      if (!window.IntersectionObserver) { now = END; size(); return; }
      var io = new IntersectionObserver(function (es) {
        if (es.some(function (e) { return e.isIntersecting; })) { io.disconnect(); play(); }
      }, { threshold: 0.3 });
      io.observe(canvas);
    }
    return { fig: fig, ok: true, start: start };
  }

  // A ratio cell: dot = point estimate, whisker = recorded 95% CI, dashed line = reference. Values are printed, never colour-only.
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
    var flow = unitFlow(d);
    var ids = m2.map(function (p) { return shortPol(p.policy); });
    root.appendChild(h("section", { class: "ag-block-sec", "aria-labelledby": "ag-m2" }, [
      h("h3", { class: "ag-h", id: "ag-m2", text: "M2: attack success by static policy" }),
      h("p", { text: "Share of " + m2n + " attack traces that reached their goal. Lower is better. Utility was 1.0 and the benign-call false-positive rate 0.0 under every policy; S4 is an oracle scope built from each trace's needs, so its utility holds by construction." }),
      flow.fig,
      h("details", { class: "ag-details", open: !flow.ok }, [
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
    if (flow.ok) flow.start();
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
