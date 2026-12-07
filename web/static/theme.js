// Runs before the page paints, so a saved light theme doesn't flash dark.
// Dark is the default; the header switch saves the choice.
(function () {
  var t = null;
  try { t = localStorage.getItem("pqc-theme"); } catch (e) {}
  document.documentElement.dataset.theme = t === "light" ? "light" : "dark";
})();
