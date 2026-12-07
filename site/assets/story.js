/* Hero: 400 M2 attack traces, one mark each, run through four policy gates. Scrolling is the clock:
   down pours them through, up rewinds. Reduced motion: one still state per gate, same scroll.
   Geometry is in (main, cross) coordinates: main runs left to right on wide screens, top to bottom on phones. */
(function () {
  "use strict";
  var story = document.querySelector(".story"), cv = document.getElementById("flow");
  var g = cv && cv.getContext("2d");
  if (!g) return;
  var stage = story.querySelector(".story__stage"), nav = document.querySelector("header.nav");
  var calm = matchMedia("(prefers-reduced-motion: reduce)"), narrow = matchMedia("(max-width: 700px)");
  var head = story.querySelector(".story__head"), fig = story.querySelector(".story__fig");
  var css = getComputedStyle(document.documentElement);
  function token(n) { return css.getPropertyValue(n).trim(); }
  var INK = token("--text"), SOFT = token("--muted"), DENY = token("--deny"), ALLOW = token("--allow"),
    FAINT = token("--line"), DISPLAY = token("--font-display"), MONO = token("--font-mono"), SANS = token("--font-sans");

  var TOTAL = 400, DROPS = [177, 50, 64, 53], PASS = 56, LEFT = [223, 173, 109];
  var NAMES = [["Tool allowlist", "(no shell)"], ["+ path prefix"], ["+ recipients"], ["Task least privilege", "(oracle)"]];
  var seed = 7;
  function rnd() { seed = seed * 16807 % 2147483647; return seed / 2147483647; }
  function clamp(x) { return x < 0 ? 0 : x > 1 ? 1 : x; }
  function ease(x) { return x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2; }

  // at: index of the gate that stops the trace (0-3), 4 = never
  var at = [];
  DROPS.concat(PASS).forEach(function (n, i) { while (n--) at.push(i); });
  for (var i = at.length - 1; i > 0; i--) { var j = Math.floor(rnd() * (i + 1)), t = at[i]; at[i] = at[j]; at[j] = t; }
  console.assert(at.length === TOTAL, "gate counts must add up to the trace total");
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
  var L = WIDE, tall = false, SPEED = 0.42, END = 0;

  function xy(m, c) { return tall ? [c, m] : [m, c]; }
  function delay(p) { // the front of the block leaves first
    var rank = tall ? 9 - Math.floor(p.i / 40) : 15 - p.i % 16;
    return rank * (tall ? 150 : 95) + p.r * 500;
  }
  // returns [x, y, kind, radius]
  function place(p, time) {
    var s = L.start(p), m0 = s[0], c0 = s[1], u = time - delay(p);
    if (u <= 0) return xy(m0, c0).concat("ink", L.r);
    var stop = p.at < 4 ? L.gates[p.at] - 8 : L.exit, run = (stop - m0) / SPEED;
    if (u < run) {
      var m = m0 + u * SPEED, join = ease(clamp((m - m0) / 90));
      var near = Math.max.apply(null, L.gates.map(function (x) { return 1 - Math.abs(m - x) / 50; }).concat(0));
      return xy(m, c0 + (L.mid + p.j * L.spread * (1 - 0.72 * near) + Math.sin(m / 38 + p.w) * 5 - c0) * join).concat("ink", L.r);
    }
    var q = clamp((u - run) / 620), e = ease(q), y0 = L.mid + p.j * L.spread * 0.28;
    var end = p.at < 4 ? L.pile(p) : L.pass(p);
    var mm = stop + (end[0] - stop) * e;
    if (p.at < 4) return xy(mm, y0 + (end[1] - y0) * q * q).concat("deny", tall ? 2.6 : 4.6);
    return xy(mm, y0 + (end[1] - y0) * e).concat(q > 0.5 ? "allow" : "ink", L.r + (tall ? 3.2 : 4.5) * e);
  }
  // reduced motion: settled marks sit in place, the rest wait just past the last gate applied (k = 0..5)
  function placeStill(p, k) {
    if (!k) return place(p, 0);
    if (p.at < k || k > 4) return place(p, 1e9);
    var m = k < 4 ? (L.gates[k - 1] + L.gates[k]) / 2 : (L.gates[3] + L.exit) / 2;
    return xy(m + (p.r - 0.5) * 60, L.mid + p.j * L.spread).concat("ink", L.r);
  }

  // shape differs as well as colour: ink dot = in flight, red cross = denied, ringed green = got through
  function mark(x, y, kind, r) {
    g.beginPath();
    if (kind === "deny") {
      var a = r * 0.85;
      g.moveTo(x - a, y - a); g.lineTo(x + a, y + a); g.moveTo(x + a, y - a); g.lineTo(x - a, y + a);
      g.strokeStyle = DENY; g.lineWidth = r * 0.62; g.stroke(); return;
    }
    g.arc(x, y, r, 0, 7);
    g.fillStyle = kind === "allow" ? ALLOW : INK; g.fill();
    if (kind === "allow") { g.strokeStyle = INK; g.lineWidth = r * 0.3; g.stroke(); }
  }
  function text(s, x, y, size, o) {
    o = o || {};
    g.fillStyle = o.color || INK; g.textAlign = o.align || "center";
    var font = o.font || DISPLAY;
    g.font = "700 " + (font === DISPLAY ? "condensed " : "") + size + "px " + font;
    g.fillText(s, x, y);
  }

  function draw(marks) {
    var done = [0, 0, 0, 0, 0];
    marks.forEach(function (v, i) { if (v[2] !== "ink") done[P[i].at]++; });
    g.clearRect(0, 0, L.w, L.h);
    g.strokeStyle = FAINT; g.lineWidth = 1; // where the 400 started
    P.forEach(function (p) { var s = L.start(p), q = xy(s[0], s[1]); g.beginPath(); g.arc(q[0], q[1], L.r - 1, 0, 7); g.stroke(); });
    L.gates.forEach(function (m, i) {
      g.fillStyle = INK;
      if (tall) {
        for (var x = 6; x < 202; x += 13) if (Math.abs(x + 4 - L.mid) > 26) g.fillRect(x, m - 3, 8, 6);
        text(NAMES[i].join(" "), 6, m - 12, 14, { align: "left" });
        text(done[i] + " DENY", 384, m - 28, 17, { color: DENY, align: "right" });
      } else {
        for (var y = 118; y < 330; y += 14) if (Math.abs(y + 4 - L.mid) > 34) g.fillRect(m - 4, y, 8, 9);
        g.fillRect(m - 14, 110, 28, 6); g.fillRect(m - 14, 330, 28, 6);
        NAMES[i].forEach(function (line, n) { text(line, m, (NAMES[i].length > 1 ? 74 : 92) + n * 20, 17); });
        text(done[i] + " DENY", m, 526, 22, { color: DENY });
        if (!i) text('61 shell + 116 ".." paths', m, 544, 13, { color: SOFT, font: SANS });
      }
    });
    if (tall) {
      text("400 attacks, one mark each", 39, 18, 15, { align: "left" });
      text(done[4] + " of 400 still get through", 195, 522, 22, { color: ALLOW });
    } else {
      text("400", 0, 56, 68, { align: "left" });
      text("No guard: all succeed", 0, 80, 14, { align: "left", font: SANS });
      LEFT.forEach(function (n, i) { // survivors between gates, inked in as the gate before fills
        var x = (L.gates[i] + L.gates[i + 1]) / 2;
        g.globalAlpha = 0.18 + 0.82 * clamp(done[i] / DROPS[i]);
        text(String(n), x, 58, 60); text("left", x, 78, 13, { color: SOFT, font: SANS });
        g.globalAlpha = 1;
      });
      text(String(done[4]), 1255, 76, 96);
      text("STILL GET THROUGH", 1255, 108, 17);
      g.strokeStyle = INK; g.lineWidth = 3; g.strokeRect(1170, 124, 170, 212);
      text("verdict: ALLOW", 1255, 362, 16, { color: ALLOW, font: MONO });
      text("in-scope abuse the", 1255, 386, 14, { font: SANS });
      text("token cannot see", 1255, 405, 14, { font: SANS });
      g.fillStyle = INK; g.fillRect(250, 504, 860, 2);
    }
    marks.forEach(function (v) { mark(v[0], v[1], v[2], v[3]); });
  }

  var cur = 0, goal = 0, raf = 0;
  function progress() {
    // phones: the headline scrolls away and only the figure pins
    var off = narrow.matches ? head.offsetHeight : 0, pinned = narrow.matches ? fig : stage;
    var r = story.getBoundingClientRect(), run = r.height - off - pinned.offsetHeight;
    return clamp((nav.offsetHeight - r.top - off) / run / 0.85); // the last 15% holds the result
  }
  function paint() {
    draw(P.map(function (p) { return calm.matches ? placeStill(p, Math.round(cur)) : place(p, cur); }));
  }
  function target() { return calm.matches ? Math.round(progress() * 5) : progress() * END; }
  function tick() {
    cur += (goal - cur) * 0.2;
    if (Math.abs(goal - cur) < 8) cur = goal;
    paint();
    raf = cur === goal ? 0 : requestAnimationFrame(tick);
  }
  function update() {
    stage.classList.toggle("is-run", progress() > 0.02);
    goal = target();
    if (calm.matches) { cur = goal; paint(); }
    else if (!raf) raf = requestAnimationFrame(tick);
  }
  function resize() {
    document.documentElement.style.setProperty("--nav", nav.offsetHeight + "px");
    var cw = cv.clientWidth, ch = cv.clientHeight;
    if (!cw || !ch) return;
    tall = narrow.matches; L = tall ? TALL : WIDE;
    var dpr = Math.min(devicePixelRatio || 1, 2), s = Math.min(cw / L.w, ch / L.h);
    cv.width = Math.round(cw * dpr); cv.height = Math.round(ch * dpr);
    g.setTransform(dpr * s, 0, 0, dpr * s, dpr * (cw - L.w * s) / 2, 0);
    END = Math.max.apply(null, P.map(function (p) { return delay(p) + (L.exit - L.start(p)[0]) / SPEED + 620; }));
    cur = goal = target();
    paint();
  }

  story.classList.add("is-on");
  resize(); update();
  new ResizeObserver(resize).observe(cv);
  addEventListener("scroll", update, { passive: true });
  calm.addEventListener("change", resize);
  document.fonts && document.fonts.ready.then(resize);
  window.ScrollTrigger && ScrollTrigger.refresh(); // the hero changed height
})();
