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

(function () {
  var cards = document.querySelector(".cards");
  if (!cards || !window.IntersectionObserver || cards.getBoundingClientRect().top < innerHeight) return;
  cards.classList.add("wait");
  new IntersectionObserver(function (e, io) {
    if (e[0].isIntersecting) { cards.classList.remove("wait"); io.disconnect(); }
  }, { threshold: 0.15 }).observe(cards);
})();
