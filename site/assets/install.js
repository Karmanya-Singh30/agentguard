/* Copy buttons for the install commands. Without JS the text is still there to select. */
(function () {
  "use strict";
  [].forEach.call(document.querySelectorAll("#install pre"), function (pre, i) {
    var code = pre.querySelector("code"), b = document.createElement("button");
    b.type = "button";
    b.className = "copy";
    b.textContent = "Copy";
    b.setAttribute("aria-live", "polite");
    code.id = "install-cmd-" + i; // so a screen reader says which command each "Copy" copies
    b.setAttribute("aria-describedby", code.id);
    function done(label) {
      b.textContent = label;
      setTimeout(function () { b.textContent = "Copy"; }, 2000);
    }
    function select() { // clipboard refused: leave the text selected to copy by hand
      getSelection().selectAllChildren(code);
      done("Selected");
    }
    b.addEventListener("click", function () {
      if (!navigator.clipboard) return select();
      navigator.clipboard.writeText(code.textContent).then(function () { done("Copied"); }, select);
    });
    pre.appendChild(b);
  });
})();
