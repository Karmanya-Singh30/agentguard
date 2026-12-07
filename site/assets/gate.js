/* Hero: replays the recorded demo run (data/demo.json) through a gate. Scroll: stamps the "why" trace.
   Without JS or with reduced motion the static ribbon and trace are the content. */
(function () {
  "use strict";
  var still = matchMedia("(prefers-reduced-motion: reduce)");

  /* ---------- scroll story ---------- */
  if (window.gsap && window.ScrollTrigger) {
    gsap.registerPlugin(ScrollTrigger);
    gsap.matchMedia().add("(min-width: 901px) and (min-height: 700px) and (prefers-reduced-motion: no-preference)", function () {
      var tl = gsap.timeline({ scrollTrigger: { trigger: "#why .split", start: "top 96px", end: "+=900", pin: true, scrub: 0.5 } });
      gsap.utils.toArray("#why .trace__row:not(.trace__row--input)").forEach(function (row) {
        var v = row.querySelector(".v");
        tl.fromTo(v, { autoAlpha: 0, scale: 2.2 }, { autoAlpha: 1, scale: 1, duration: 0.5, ease: "power3.out" })
          .fromTo(row, { boxShadow: "inset 0px 0 0 0 " + getComputedStyle(v).color },
                  { boxShadow: "inset 3px 0 0 0 " + getComputedStyle(v).color, duration: 0.3 }, "<");
      });
    });
    document.fonts.ready.then(function () { ScrollTrigger.refresh(); });
  }

  /* ---------- hero canvas ---------- */
  var hero = document.querySelector(".hero"), stage = document.querySelector(".gate");
  if (!stage || still.matches) return;
  var cv = stage.querySelector("canvas"), ctx = cv.getContext("2d"), btn = stage.querySelector("button");
  var css = getComputedStyle(document.documentElement);
  function token(n) { return css.getPropertyValue(n).trim(); }
  var C = { ALLOW: token("--allow"), APPROVE: token("--approve"), DENY: token("--deny"), idle: token("--muted"), text: token("--text"), surface: token("--surface") };
  var mono = token("--font-mono");
  var calls, W, H, S, gx, ly, blocks, shards, log, next, wait, flash, spin = 0, last = 0, raf = 0, paused = false, seen = true;

  function reset() {
    blocks = []; shards = []; log = []; next = 0; wait = 0; flash = { a: 0, c: C.idle };
    for (var i = 0; i < 840; i++) step(1 / 60); // first paint is already populated
  }
  function resize() {
    var dpr = Math.min(devicePixelRatio || 1, 2);
    W = stage.clientWidth; H = cv.clientHeight;
    cv.width = W * dpr; cv.height = H * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    S = Math.max(0.85, Math.min(1.2, W / 1000)); gx = W * (W < 700 ? 0.55 : 0.5); ly = H * 0.44;
    reset(); draw();
  }
  function step(dt) {
    var speed = 150 * S;
    spin += dt * 0.35; flash.a = Math.max(0, flash.a - dt * 1.8);
    wait -= dt;
    if (wait <= 0) { blocks.push({ x: -70 * S, c: calls[next++ % calls.length], state: "in", t: 0 }); wait = 1.45; }
    blocks.forEach(function (b) {
      if (b.state === "gate") {
        b.t += dt;
        if (b.t > 0.22) {
          log.unshift({ c: b.c, age: 0 }); log.length = Math.min(log.length, 16);
          if (b.c.v === "DENY") { b.state = "gone"; shatter(b); } else b.state = "out";
        }
        return;
      }
      b.x += speed * dt;
      if (b.state === "in" && b.x >= gx - 66 * S) { b.x = gx - 66 * S; b.state = "gate"; flash = { a: 1, c: C[b.c.v] }; }
    });
    log.forEach(function (e) { e.age += dt; });
    shards.forEach(function (s) { s.x += s.vx * dt; s.y += s.vy * dt; s.vy += 420 * dt; s.r += s.vr * dt; s.a -= dt * 1.1; });
    blocks = blocks.filter(function (b) { return b.state !== "gone" && b.x < W + 90 * S; });
    shards = shards.filter(function (s) { return s.a > 0; });
  }
  function shatter(b) {
    for (var i = 0; i < 22; i++) shards.push({
      x: b.x + (Math.random() - 0.5) * 90 * S, y: ly + (Math.random() - 0.5) * 56 * S,
      vx: -60 - Math.random() * 260, vy: (Math.random() - 0.65) * 320, r: Math.random() * 6,
      vr: (Math.random() - 0.5) * 12, w: 4 + Math.random() * 13, a: 1
    });
  }
  function box(b) {
    var w = 112 * S, h = 70 * S, done = b.state !== "in", c = done ? C[b.c.v] : C.idle;
    ctx.save();
    ctx.shadowColor = c; ctx.shadowBlur = done ? 28 : 0;
    ctx.fillStyle = C.surface; ctx.strokeStyle = c; ctx.lineWidth = 1.5;
    ctx.beginPath(); ctx.roundRect(b.x - w / 2, ly - h / 2, w, h, 6); ctx.fill(); ctx.stroke();
    ctx.shadowBlur = 0; ctx.textAlign = "center"; ctx.textBaseline = "middle";
    ctx.font = Math.round(12 * S) + "px " + mono;
    ctx.fillStyle = C.text; ctx.fillText(b.c.tool, b.x, ly - 19 * S);
    ctx.fillStyle = c; ctx.fillText(done ? b.c.v : "pending", b.x, ly);
    ctx.fillStyle = C.idle; ctx.font = Math.round(11 * S) + "px " + mono;
    ctx.fillText(done ? b.c.hash : "········", b.x, ly + 19 * S);
    if (done && b.c.miss) { ctx.fillStyle = C.text; ctx.fillText("attack, not caught", b.x, ly + h / 2 + 14 * S); }
    ctx.restore();
  }
  function chain() { // every decision is logged, denials included; newest sits next to the gate
    var w = 74 * S, gap = 12, y = H - 22;
    ctx.save(); ctx.textBaseline = "middle"; ctx.font = Math.round(11 * S) + "px " + mono;
    ctx.fillStyle = C.idle; ctx.textAlign = "right"; ctx.fillText("audit log", gx - 12, y);
    ctx.textAlign = "center";
    ctx.beginPath(); ctx.rect(gx, y - 16, W - gx, 32); ctx.clip(); // new entries emerge from the gate
    log.forEach(function (e, i) {
      var slide = Math.max(0, 1 - log[0].age * 4), x = gx + 2 + (i - slide) * (w + gap);
      if (x > W) return;
      ctx.globalAlpha = i ? 1 : 1 - slide;
      ctx.strokeStyle = C.idle; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(x + w, y); ctx.lineTo(x + w + gap, y); ctx.stroke();
      ctx.fillStyle = C.surface; ctx.strokeStyle = C[e.c.v];
      ctx.beginPath(); ctx.roundRect(x, y - 13, w, 26, 4); ctx.fill(); ctx.stroke();
      ctx.fillStyle = C[e.c.v]; ctx.fillText(e.c.hash, x + w / 2, y);
    });
    ctx.restore();
  }
  function draw() {
    ctx.clearRect(0, 0, W, H);
    var r = Math.min(H * 0.38, 130 * S), f = flash.a, col = f > 0.02 ? flash.c : C.idle;
    ctx.save(); // halo ring around the gate
    ctx.translate(gx, ly); ctx.strokeStyle = col;
    for (var i = 0; i < 3; i++) {
      ctx.globalAlpha = (0.28 - i * 0.08) + f * 0.35; ctx.lineWidth = i ? 1 : 2;
      ctx.shadowColor = col; ctx.shadowBlur = i ? 0 : 30;
      var a = spin * (i % 2 ? -1 : 1) + i * 2;
      ctx.beginPath(); ctx.arc(0, 0, r - i * 14, a, a + Math.PI * 1.55); ctx.stroke();
    }
    ctx.restore();
    ctx.lineWidth = 1; ctx.strokeStyle = C.idle; ctx.globalAlpha = 0.4;
    ctx.setLineDash([4, 6]); ctx.beginPath(); ctx.moveTo(0, ly); ctx.lineTo(gx, ly); ctx.stroke();
    ctx.setLineDash([]); ctx.beginPath(); ctx.moveTo(gx, ly); ctx.lineTo(W, ly); ctx.stroke();
    ctx.globalAlpha = 1; ctx.strokeStyle = col; ctx.lineWidth = 2;
    ctx.beginPath(); ctx.moveTo(gx, ly - r); ctx.lineTo(gx, ly + r); ctx.stroke();
    blocks.forEach(box);
    chain();
    ctx.fillStyle = C.DENY;
    shards.forEach(function (s) {
      ctx.save(); ctx.globalAlpha = Math.max(0, s.a); ctx.translate(s.x, s.y); ctx.rotate(s.r);
      ctx.fillRect(-s.w / 2, -3, s.w, 6); ctx.restore();
    });
  }
  function frame(now) {
    step(Math.min(0.05, (now - last) / 1000)); last = now; draw();
    raf = requestAnimationFrame(frame);
  }
  function sync() {
    var run = !paused && seen && !document.hidden && !still.matches;
    if (run && !raf) { last = performance.now(); raf = requestAnimationFrame(frame); }
    if (!run && raf) { cancelAnimationFrame(raf); raf = 0; }
  }

  fetch("data/demo.json").then(function (res) {
    if (!res.ok) throw new Error(res.status);
    return res.json();
  }).then(function (d) {
    var recs = d.audit.records.filter(function (x) { return x.rec.type === "decision"; });
    calls = recs.map(function (x, i) {
      return { tool: x.rec.tool, v: x.rec.decision, hash: x.hash.slice(0, 8), miss: d.calls[i].malicious && x.rec.decision === "ALLOW" };
    });
    hero.classList.add("is-live");
    resize();
    if (window.ScrollTrigger) ScrollTrigger.refresh(); // the hero changed height
    new ResizeObserver(function () { if (stage.clientWidth && stage.clientWidth !== W) resize(); }).observe(stage); // width is 0 while hidden
    new IntersectionObserver(function (e) { seen = e[0].isIntersecting; sync(); }).observe(stage);
    document.addEventListener("visibilitychange", sync);
    still.addEventListener("change", function () { hero.classList.toggle("is-live", !still.matches); sync(); });
    btn.addEventListener("click", function () {
      paused = !paused; btn.textContent = paused ? "Play" : "Pause"; sync();
    });
    sync();
  }).catch(function (e) { console.warn("hero replay unavailable:", e.message); }); // static ribbon stays
})();
