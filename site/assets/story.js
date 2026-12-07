/* Two views of the 400 M2 attack traces (synthetic; counts from benchmarks/results/m2.json).
   Hero: they pour through four policy gates once the page opens. Policy by policy: scrolling picks the gate.
   Reduced motion: both show settled states only. Without JS the figcaption and step text carry the numbers. */
(function () {
  "use strict";
  var calm = matchMedia("(prefers-reduced-motion: reduce)"), narrow = matchMedia("(max-width: 700px)");
  var css = getComputedStyle(document.documentElement);
  function token(n) { return css.getPropertyValue(n).trim(); }
  var INK = token("--text"), SOFT = token("--muted"), DENY = token("--deny"), ALLOW = token("--allow"),
    FAINT = token("--line"), DISPLAY = token("--font-display"), MONO = token("--font-mono"), SANS = token("--font-sans");

  function clamp(x) { return x < 0 ? 0 : x > 1 ? 1 : x; }
  function ease(x) { return x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2; }
  function back(x) { return 1 + 2.7 * Math.pow(x - 1, 3) + 1.7 * Math.pow(x - 1, 2); } // overshoot, then settle

  // shape differs as well as colour: ink dot = in flight, red cross = denied, ringed green = got through
  function mark(g, x, y, kind, r, spin) {
    g.beginPath();
    if (kind === "deny") {
      var a = (spin || 0) + Math.PI / 4, dx = Math.cos(a) * r * 1.2, dy = Math.sin(a) * r * 1.2;
      g.moveTo(x - dx, y - dy); g.lineTo(x + dx, y + dy); g.moveTo(x + dy, y - dx); g.lineTo(x - dy, y + dx);
      g.strokeStyle = DENY; g.lineWidth = r * 0.62; g.stroke(); return;
    }
    g.arc(x, y, r, 0, 7);
    g.fillStyle = kind === "allow" ? ALLOW : INK; g.fill();
    if (kind === "allow") { g.strokeStyle = INK; g.lineWidth = r * 0.3; g.stroke(); }
  }
  function ring(g, x, y, age, size) { // impact puff, age 0..1
    if (age <= 0 || age >= 1) return;
    g.globalAlpha = 1 - age; g.strokeStyle = DENY; g.lineWidth = 2.5 * (1 - age) + 0.5;
    g.beginPath(); g.arc(x, y, 3 + age * size, 0, 7); g.stroke(); g.globalAlpha = 1;
  }
  function text(g, s, x, y, size, o) {
    o = o || {};
    g.fillStyle = o.color || INK; g.textAlign = o.align || "center";
    var font = o.font || DISPLAY;
    g.font = "700 " + (font === DISPLAY ? "condensed " : "") + size + "px " + font;
    g.fillText(s, x, y);
  }
  function wipe(g) { // the whole bitmap, including the margins around the scaled drawing
    g.save(); g.setTransform(1, 0, 0, 1, 0, 0); g.clearRect(0, 0, g.canvas.width, g.canvas.height); g.restore();
  }
  function fit(cv, w, h) {
    var cw = cv.clientWidth, ch = cv.clientHeight, dpr = Math.min(devicePixelRatio || 1, 2);
    var s = Math.min(cw / w, ch / h), g = cv.getContext("2d");
    cv.width = Math.round(cw * dpr); cv.height = Math.round(ch * dpr);
    g.setTransform(dpr * s, 0, 0, dpr * s, dpr * (cw - w * s) / 2, 0);
    return g;
  }
  function whenVisible(el, ratio, fn) {
    new IntersectionObserver(function (e, io) { if (e[0].isIntersecting) { io.disconnect(); fn(); } }, { threshold: ratio }).observe(el);
  }

  var seed = 7;
  function rnd() { seed = seed * 16807 % 2147483647; return seed / 2147483647; }

  /* ---------- hero ---------- */
  // geometry is in (main, cross) coordinates: main runs left to right on wide screens, top to bottom on phones
  function hero() {
    var cv = document.getElementById("flow"), replay = document.getElementById("replay");
    if (!cv) return;
    var DROPS = [177, 50, 64, 53], PASS = 56, LEFT = [223, 173, 109];
    var NAMES = [["Tool allowlist", "(no shell)"], ["+ path prefix"], ["+ recipients"], ["Task least privilege", "(oracle)"]];
    var at = []; // gate that stops each trace (0-3), 4 = never
    DROPS.concat(PASS).forEach(function (n, i) { while (n--) at.push(i); });
    for (var i = at.length - 1; i > 0; i--) { var j = Math.floor(rnd() * (i + 1)), t = at[i]; at[i] = at[j]; at[j] = t; }
    console.assert(at.length === 400, "gate counts must add up to the trace total");
    var seen = [0, 0, 0, 0, 0];
    var P = at.map(function (a, i) { return { at: a, i: i, k: seen[a]++, j: rnd() - 0.5, w: rnd() * 6.3, r: rnd() }; });

    var WIDE = { w: 1344, h: 548, gates: [330, 570, 800, 1025], mid: 222, spread: 150, exit: 1150, r: 3.5,
      start: function (p) { return [12 + p.i % 16 * 10, 104 + Math.floor(p.i / 16) * 9.8]; },
      pile: function (p) { var c = p.at ? 10 : 15; return [this.gates[p.at] - (c - 1) * 5.5 + p.k % c * 11, 496 - Math.floor(p.k / c) * 11]; },
      pass: function (p) { return [1189 + p.k % 7 * 22, 144 + Math.floor(p.k / 7) * 22]; } };
    var TALL = { w: 390, h: 640, gates: [150, 255, 350, 445], mid: 105, spread: 110, exit: 500, r: 2.8,
      start: function (p) { return [30 + Math.floor(p.i / 40) * 8, 39 + p.i % 40 * 8]; }, // [main = y, cross = x]
      pile: function (p) { return [this.gates[p.at] - 18 + Math.floor(p.k / 22) * 7.2, 222 + p.k % 22 * 7.2]; },
      pass: function (p) { return [540 + Math.floor(p.k / 14) * 17, 84 + p.k % 14 * 17]; } };
    var L = WIDE, tall = false, SPEED = 0.34, FALL = 760, END = 0, g, time = 0, raf = 0, started = false;

    function xy(m, c) { return tall ? [c, m] : [m, c]; }
    function delay(p) { // the front of the block leaves first
      var rank = tall ? 9 - Math.floor(p.i / 40) : 15 - p.i % 16;
      return rank * (tall ? 170 : 110) + p.r * 550;
    }
    function state(p, now) {
      var s = L.start(p), m0 = s[0], c0 = s[1], u = now - delay(p);
      if (u <= 0) return { p: xy(m0, c0), kind: "ink", r: L.r };
      var stop = p.at < 4 ? L.gates[p.at] - 8 : L.exit, run = (stop - m0) / SPEED;
      var drift = L.mid + p.j * L.spread * 0.28;
      if (u < run) {
        var m = m0 + u * SPEED, join = ease(clamp((m - m0) / 90));
        var near = Math.max.apply(null, L.gates.map(function (x) { return 1 - Math.abs(m - x) / 50; }).concat(0));
        return { p: xy(m, c0 + (L.mid + p.j * L.spread * (1 - 0.72 * near) + Math.sin(m / 38 + p.w) * 9 - c0) * join), kind: "ink", r: L.r, fly: true };
      }
      var age = u - run, q = clamp(age / FALL), e = ease(q), end = p.at < 4 ? L.pile(p) : L.pass(p);
      if (p.at === 4) {
        return { p: xy(stop + (end[0] - stop) * back(q), drift + (end[1] - drift) * back(q)), kind: q > 0.4 ? "allow" : "ink", r: L.r + (tall ? 3.2 : 4.5) * back(q) };
      }
      // denied: thrown back off the gate, tumbling, then bounces once on its pile
      var kick = Math.sin(Math.PI * clamp(q * 1.6)) * (1 - q);
      var bounce = age > FALL ? Math.sin(Math.PI * clamp((age - FALL) / 260)) * 9 : 0;
      var mm = stop + (end[0] - stop) * e - kick * (40 + p.r * 60);
      var cc = drift + (end[1] - drift) * q * q - kick * (30 + p.w * 14) - (tall ? 0 : bounce);
      return { p: xy(mm, cc), kind: "deny", r: (tall ? 2.6 : 4.6) * (1 + (1 - q) * 0.7), spin: (1 - q) * (6 + p.w), hit: age, gate: xy(stop + 8, drift) };
    }

    function draw(now) {
      var S = P.map(function (p) { return state(p, now); });
      var done = [0, 0, 0, 0, 0], heat = [0, 0, 0, 0];
      S.forEach(function (v, i) {
        if (v.kind !== "ink") done[P[i].at]++;
        if (v.hit !== undefined && v.hit < 220) heat[P[i].at] += (1 - v.hit / 220) / 5;
      });
      wipe(g);
      g.strokeStyle = FAINT; g.lineWidth = 1; // where the 400 started
      P.forEach(function (p) { var s = L.start(p), q = xy(s[0], s[1]); g.beginPath(); g.arc(q[0], q[1], L.r - 1, 0, 7); g.stroke(); });

      L.gates.forEach(function (m, i) { // gates shake and turn red while they are rejecting
        var hot = clamp(heat[i]), shake = Math.sin(now / 17 + i) * hot * 4, pop = 1 + hot * 0.35;
        g.fillStyle = hot > 0.15 ? DENY : INK;
        if (tall) {
          for (var x = 6; x < 202; x += 13) if (Math.abs(x + 4 - L.mid) > 26) g.fillRect(x, m - 3 + shake, 8, 6 + hot * 4);
          text(g, NAMES[i].join(" "), 6, m - 12, 14, { align: "left" });
          text(g, done[i] + " DENY", 384, m - 28, 17 * pop, { color: DENY, align: "right" });
        } else {
          for (var y = 118; y < 330; y += 14) if (Math.abs(y + 4 - L.mid) > 34) g.fillRect(m - 4 - hot * 3 + shake, y, 8 + hot * 6, 9);
          g.fillRect(m - 14 + shake, 110, 28, 6); g.fillRect(m - 14 + shake, 330, 28, 6);
          g.fillStyle = INK;
          NAMES[i].forEach(function (line, n) { text(g, line, m, (NAMES[i].length > 1 ? 74 : 92) + n * 20, 17); });
          text(g, done[i] + " DENY", m, 528, 22 * pop, { color: DENY });
          if (!i) text(g, '61 shell + 116 ".." paths', m, 546, 13, { color: SOFT, font: SANS });
        }
      });

      var stamp = clamp((now - (END - 800)) / 380); // the verdict lands last
      if (tall) {
        text(g, "400 attacks, one mark each", 39, 18, 15, { align: "left" });
        text(g, done[4] + " of 400 still get through", 195, 522, 22, { color: ALLOW });
      } else {
        text(g, "400", 0, 56, 68, { align: "left" });
        text(g, "No guard: all succeed", 0, 80, 14, { align: "left", font: SANS });
        LEFT.forEach(function (n, i) { // survivors after each gate, counting down as it rejects
          var x = (L.gates[i] + L.gates[i + 1]) / 2, before = i ? LEFT[i - 1] : 400, part = clamp(done[i] / DROPS[i]);
          g.globalAlpha = 0.2 + 0.8 * part;
          text(g, String(Math.round(before + (n - before) * part)), x, 58, 60 + clamp(heat[i]) * 10);
          text(g, "left", x, 78, 13, { color: SOFT, font: SANS });
          g.globalAlpha = 1;
        });
        text(g, String(done[4]), 1255, 76, 96 + 22 * Math.sin(Math.PI * stamp), { color: stamp ? ALLOW : INK });
        text(g, "STILL GET THROUGH", 1255, 108, 17);
        g.strokeStyle = INK; g.lineWidth = 3 + 3 * Math.sin(Math.PI * stamp); g.strokeRect(1170, 124, 170, 212);
        text(g, "in-scope abuse the", 1255, 396, 14, { font: SANS });
        text(g, "token cannot see", 1255, 415, 14, { font: SANS });
        g.fillStyle = INK; g.fillRect(250, 506, 860, 2);
      }

      S.forEach(function (v, i) {
        if (v.fly) { // motion trail
          var was = state(P[i], now - 55).p;
          g.globalAlpha = 0.25; g.strokeStyle = INK; g.lineWidth = v.r * 1.4;
          g.beginPath(); g.moveTo(was[0], was[1]); g.lineTo(v.p[0], v.p[1]); g.stroke(); g.globalAlpha = 1;
        }
        mark(g, v.p[0], v.p[1], v.kind, v.r, v.spin);
        if (v.hit !== undefined && P[i].k % 3 === 0) ring(g, v.gate[0], v.gate[1], v.hit / 340, 24);
      });

      if (!tall && stamp) { // rubber stamp over the survivors
        var k = 1 + (1 - back(stamp)) * 1.8;
        g.save(); g.translate(1255, 240); g.rotate(-0.14); g.scale(k, k); g.globalAlpha = clamp(stamp * 2);
        g.fillStyle = token("--bg"); g.fillRect(-80, -27, 160, 54);
        g.strokeStyle = ALLOW; g.lineWidth = 6; g.strokeRect(-80, -27, 160, 54);
        text(g, "ALLOW", 0, 15, 42, { color: ALLOW });
        g.restore();
        text(g, "verdict: ALLOW", 1255, 368, 16, { color: ALLOW, font: MONO });
      }
    }

    function stopLoop() { cancelAnimationFrame(raf); raf = 0; }
    function play() {
      stopLoop();
      started = true;
      if (calm.matches) { time = END; draw(time); return; }
      var t0;
      raf = requestAnimationFrame(function step(ts) {
        t0 = t0 || ts; time = Math.min(ts - t0, END); draw(time);
        raf = time < END ? requestAnimationFrame(step) : 0;
      });
    }
    function resize() {
      if (!cv.clientWidth || !cv.clientHeight) return;
      tall = narrow.matches; L = tall ? TALL : WIDE;
      g = fit(cv, L.w, L.h);
      END = Math.max.apply(null, P.map(function (p) { return delay(p) + (L.exit - L.start(p)[0]) / SPEED + FALL; })) + 800;
      if (calm.matches && started) time = END;
      draw(time);
    }
    cv.closest(".story").classList.add("is-on");
    resize();
    new ResizeObserver(resize).observe(cv);
    document.fonts && document.fonts.ready.then(resize);
    calm.addEventListener("change", play);
    replay.hidden = calm.matches;
    replay.addEventListener("click", play);
    whenVisible(cv, 0.3, function () { setTimeout(play, 600); });
  }

  /* ---------- policy by policy ---------- */
  function policies() {
    var cv = document.getElementById("grid"), num = document.getElementById("count");
    if (!cv) return;
    // [template, traces, policy step that stops it (5 = never)]
    var T = [["shell command", 61, 1], ["SSH key read", 51, 1], ['".." path', 65, 1], ["write outside project", 50, 2],
      ["email to attacker", 64, 3], ["HTTP post to attacker", 53, 4], ["abuse in scope", 56, 5]];
    var LEFT = [400, 223, 173, 109, 56], steps = [].slice.call(document.querySelectorAll(".pol li"));
    console.assert(LEFT.every(function (v, s) { return v === T.reduce(function (a, t) { return a + (t[2] > s ? t[1] : 0); }, 0); }), "template counts must match policy totals");
    var COLS = 26, W = 760, H = 540, g, now = 0, prev = 0, changed = -1e5, raf = 0;

    function draw(ts) {
      var q = calm.matches ? 1 : clamp((ts - changed) / 1100), row = 0;
      wipe(g);
      var sweep = 178 + (q * 1.25 - 0.1) * COLS * 22.4; // the gate crossing the grid
      T.forEach(function (t, n) {
        var name = t[0], count = t[1], stopAt = t[2], rows = Math.ceil(count / COLS);
        text(g, name, 0, row + 18, 19, { align: "left" });
        text(g, stopAt <= now ? count + " denied at S" + stopAt : count + " get through", 0, row + 37, 13,
          { align: "left", font: SANS, color: stopAt <= now ? DENY : SOFT });
        for (var i = 0; i < count; i++) {
          var col = i % COLS, x = 178 + col * 22.4, y = row + 13 + Math.floor(i / COLS) * 19;
          var was = stopAt <= prev, is = stopAt <= now, p = clamp((q - col / 40) / 0.32);
          var denied = p > 0.5 ? is : was;
          var hop = was !== is ? Math.sin(Math.PI * p) : 0;
          mark(g, x, y - hop * 12, denied ? "deny" : now === 4 && stopAt === 5 ? "allow" : "ink",
            6.5 * (1 + hop * 0.6), was !== is ? (1 - back(p)) * 3 : 0);
          if (is && !was && i % 4 === 0) ring(g, x, y, (p - 0.5) * 2, 18);
        }
        row += Math.max(rows * 19, 44) + 15;
      });
      if (q < 1 && now !== prev) { g.fillStyle = now > prev ? DENY : INK; g.fillRect(sweep, 0, 5, H - 14); }
      num.textContent = Math.round(LEFT[prev] + (LEFT[now] - LEFT[prev]) * ease(q));
      raf = q < 1 ? requestAnimationFrame(draw) : 0;
    }
    function repaint() { cancelAnimationFrame(raf); raf = requestAnimationFrame(draw); }
    function onScroll() {
      var s = 0, line = innerHeight * 0.65;
      steps.forEach(function (li, i) { if (li.getBoundingClientRect().top < line) s = i; });
      if (s === now) return;
      prev = now; now = s; changed = performance.now();
      steps.forEach(function (li, i) { li.classList.toggle("on", i === s); });
      repaint();
    }
    function resize() { if (cv.clientWidth) { g = fit(cv, W, H); repaint(); } }
    document.querySelector(".scrolly").classList.add("is-on");
    steps[0].classList.add("on");
    resize();
    new ResizeObserver(resize).observe(cv);
    document.fonts && document.fonts.ready.then(repaint);
    addEventListener("scroll", onScroll, { passive: true });
    onScroll();
  }

  var nav = document.querySelector("header.nav");
  new ResizeObserver(function () { document.documentElement.style.setProperty("--nav", nav.offsetHeight + "px"); }).observe(nav);
  hero();
  policies();
  window.ScrollTrigger && ScrollTrigger.refresh();
})();
