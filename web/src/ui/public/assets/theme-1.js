// The theme chosen in this browser (ui/theme.ts), set before the page is
// first painted: the app itself loads after that, and a dark page would
// flash light. Served as unchanging: rename it to change it.
try {
  var theme = localStorage.getItem("katra-theme");
  if (theme === "light" || theme === "dark") document.documentElement.dataset.theme = theme;
} catch (e) {}
