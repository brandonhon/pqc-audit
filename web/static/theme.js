// Runs before the page paints, so a saved light theme doesn't flash dark.
// Dark is the default (set on <html>); the header switch saves the choice.
try {
  if (localStorage.getItem("pqc-theme") === "light") document.documentElement.dataset.theme = "light";
} catch { /* storage blocked: stay dark */ }
