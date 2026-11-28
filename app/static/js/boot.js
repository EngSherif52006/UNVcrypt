/* Runs before first paint: theme, language, direction, matching Bootstrap build. */
(function () {
  var d = document.documentElement, lang = "en", theme = null;
  try { lang = localStorage.getItem("uc_lang") || "en"; theme = localStorage.getItem("uc_theme"); } catch (e) {}
  if (!theme) theme = window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  var rtl = lang === "ar";
  d.lang = lang; d.dir = rtl ? "rtl" : "ltr"; d.setAttribute("data-bs-theme", theme);
  var file = rtl ? "bootstrap.rtl.min.css" : "bootstrap.min.css";
  document.write('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/' + file + '">');
})();
