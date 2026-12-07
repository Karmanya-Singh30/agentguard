/* Scroll: stamps the "why" trace.
   Without JS or with reduced motion the static trace is the content. */
(function () {
  "use strict";
  /* ---------- scroll story ---------- */
  if (window.gsap && window.ScrollTrigger) {
    gsap.registerPlugin(ScrollTrigger);
    gsap.matchMedia().add("(prefers-reduced-motion: no-preference)", function () {
      var tl = gsap.timeline({ scrollTrigger: { trigger: "#why .trace", start: "top 75%", once: true } });
      gsap.utils.toArray("#why .trace__row:not(.trace__row--input)").forEach(function (row) {
        var v = row.querySelector(".v"), c = getComputedStyle(v).color;
        tl.fromTo(v, { opacity: 0, scale: 2.2 }, { opacity: 1, scale: 1, duration: 0.45, ease: "power3.out" }, "-=0.1")
          .fromTo(row, { boxShadow: "inset 0px 0 0 0 " + c }, { boxShadow: "inset 3px 0 0 0 " + c, duration: 0.3 }, "<");
      });
    });
    document.fonts.ready.then(function () { ScrollTrigger.refresh(); });
  }
})();

// How it works: each card lands, then its drawing performs. Content is already in place if this never runs.
(function () {
  if (!window.gsap || !window.ScrollTrigger) return;
  gsap.matchMedia().add("(prefers-reduced-motion: no-preference)", function () {
    var q = gsap.utils.selector(".cards");
    var tl = gsap.timeline({ scrollTrigger: { trigger: ".cards", start: "top 75%", once: true } });
    tl.from(q("li"), { y: 90, rotation: 4, autoAlpha: 0, duration: .7, ease: "back.out(1.6)", stagger: .22 })
      .from(q(".seal"), { scale: 3, rotation: -140, autoAlpha: 0, svgOrigin: "208 258", duration: .55, ease: "back.out(2)" }, .5)
      .from(q(".strike"), { scaleX: 0, svgOrigin: "78 199", duration: .4, ease: "power3.inOut" }, .9)
      .from(q(".stamp"), { scale: 2.6, autoAlpha: 0, transformOrigin: "50% 50%", duration: .35, ease: "power4.in", stagger: .3 }, 1)
      .from(q("li:nth-child(4) svg > *"), { x: 40, autoAlpha: 0, duration: .35, stagger: .1 }, 1.1);
    gsap.utils.toArray("main > section:not(.hero) h2").forEach(function (h) {
      gsap.from(h, { y: 60, autoAlpha: 0, duration: .7, ease: "back.out(1.7)", scrollTrigger: { trigger: h, start: "top 88%", once: true } });
    });
  });
})();
