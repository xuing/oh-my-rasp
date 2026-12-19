// Runs before first paint so the page never flashes the wrong theme.
// External file because the CSP allows script-src 'self' only.
(function () {
  var stored = null;
  try {
    stored = localStorage.getItem("ohmyrasp.theme");
  } catch {
    // Storage blocked: follow the system preference.
  }
  var dark = stored === "dark" || (stored !== "light" && matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.classList.toggle("dark", dark);
})();
