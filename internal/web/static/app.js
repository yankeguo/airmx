// Progressive-enhancement behaviors for list rows, login password toggle,
// and mail view plain-text/HTML tabs. Kept external so CSP can enforce
// script-src 'self' with no 'unsafe-inline'.
(function () {
  // List page: make the whole row clickable (left click navigates; middle
  // click opens a new tab) while the real <a> keeps keyboard and context-menu
  // navigation without duplicate tab stops.
  document.querySelectorAll("tr.rowlink").forEach(function (tr) {
    tr.addEventListener("click", function (e) {
      if (e.target.closest("a") || window.getSelection().toString()) return;
      if (e.metaKey || e.ctrlKey) {
        window.open(tr.dataset.href, "_blank", "noopener");
        return;
      }
      window.location.href = tr.dataset.href;
    });
    tr.addEventListener("auxclick", function (e) {
      if (e.button === 1 && !e.target.closest("a")) {
        window.open(tr.dataset.href, "_blank", "noopener");
      }
    });
  });

  // Login page: password visibility toggle.
  var pwBtn = document.getElementById("pw-toggle");
  var pwInput = document.getElementById("password");
  if (pwBtn && pwInput) {
    pwBtn.addEventListener("click", function () {
      var show = pwInput.type === "password";
      pwInput.type = show ? "text" : "password";
      pwBtn.setAttribute("aria-pressed", show ? "true" : "false");
      pwBtn.setAttribute("aria-label", show ? pwBtn.dataset.hide : pwBtn.dataset.show);
      var icon = pwBtn.querySelector("i");
      if (icon) icon.className = "bi " + (show ? "bi-eye-slash" : "bi-eye");
    });
  }

  // Message view: HTML/plain-text tab toggle with ARIA tablist keyboard
  // navigation. The iframe src is assigned lazily on first activation so
  // remote images are never fetched for the default text view.
  var frame = document.getElementById("mail-html");
  var textEl = document.getElementById("mail-text");
  var tabs = Array.prototype.slice.call(document.querySelectorAll(".bodytabs [role='tab']"));
  if (tabs.length) {
    var activateTab = function (btn, focus) {
      var showHTML = btn.dataset.target === "html";
      tabs.forEach(function (b) {
        var active = b === btn;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
        b.tabIndex = active ? 0 : -1;
      });
      if (showHTML && frame && !frame.getAttribute("src") && frame.dataset.src) {
        frame.src = frame.dataset.src;
      }
      if (frame) frame.hidden = !showHTML;
      if (textEl) textEl.hidden = showHTML;
      if (focus) btn.focus();
    };

    tabs.forEach(function (btn, idx) {
      btn.addEventListener("click", function () {
        activateTab(btn, false);
      });
      btn.addEventListener("keydown", function (e) {
        if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
          e.preventDefault();
          var dir = e.key === "ArrowRight" ? 1 : -1;
          activateTab(tabs[(idx + dir + tabs.length) % tabs.length], true);
        } else if (e.key === "Home") {
          e.preventDefault();
          activateTab(tabs[0], true);
        } else if (e.key === "End") {
          e.preventDefault();
          activateTab(tabs[tabs.length - 1], true);
        }
      });
    });
  }

  // Grow the sandboxed HTML iframe to its content height; the document is
  // same-origin (scripts are blocked by its CSP, not by the sandbox).
  if (frame) {
    frame.addEventListener("load", function () {
      try {
        var doc = frame.contentDocument;
        if (doc && doc.documentElement) {
          frame.style.height = Math.max(doc.documentElement.scrollHeight, 420) + "px";
        }
      } catch (e) { /* keep the default height */ }
    });
  }
})();
