/* A system that asks for reduced motion gets a still page, plus a button to play the animations anyway.
   The choice is the visitor's and is remembered. Must load after the stylesheets and before the other scripts. */
(function () {
  "use strict";
  var real = window.matchMedia.bind(window), on = false;
  if (!real("(prefers-reduced-motion: reduce)").matches) return;
  try { on = localStorage.getItem("motion") === "on"; } catch (e) { /* storage blocked: stay still */ }

  if (on) { // answer both the scripts and the stylesheets as if no preference were set
    window.matchMedia = function (q) {
      return real(q.replace(/\(prefers-reduced-motion:\s*reduce\)/g, "(max-width: 0px)")
        .replace(/\(prefers-reduced-motion:\s*no-preference\)/g, "(min-width: 0px)"));
    };
    [].forEach.call(document.styleSheets, function (sheet) {
      [].forEach.call(sheet.cssRules, function (r) {
        if (r.media && /prefers-reduced-motion/.test(r.media.mediaText))
          r.media.mediaText = /no-preference/.test(r.media.mediaText) ? "all" : "not all";
      });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    var b = document.createElement("button");
    b.type = "button";
    b.className = "motion-btn";
    b.textContent = on ? "Stop animations" : "▶ Play animations";
    b.title = "Your system asks for reduced motion";
    b.addEventListener("click", function () {
      try { localStorage.setItem("motion", on ? "off" : "on"); } catch (e) { return; }
      location.reload();
    });
    document.body.appendChild(b);
  });
})();
