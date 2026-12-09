// Apply the system color scheme before first paint to avoid a flash;
// Bootstrap 5.3 components react to html[data-bs-theme].
(function () {
  var mq = window.matchMedia("(prefers-color-scheme: dark)");
  var apply = function () {
    document.documentElement.dataset.bsTheme = mq.matches ? "dark" : "light";
  };
  apply();
  mq.addEventListener("change", apply);
})();
