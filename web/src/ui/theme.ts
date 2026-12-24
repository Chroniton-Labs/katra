// Light, dark or as the system says. The choice is kept in this browser, for
// Katra's pages before and after signing in: a display preference, the one
// thing Katra keeps in Web Storage, and only once someone chooses.

export type Theme = "system" | "light" | "dark";
export const themes: readonly Theme[] = ["system", "light", "dark"];

// public/assets/theme-1.js reads it before a page is drawn.
const key = "katra-theme";

export function currentTheme(): Theme {
  try {
    const kept = localStorage.getItem(key);
    return kept === "light" || kept === "dark" ? kept : "system";
  } catch {
    return "system"; // storage is off in this browser
  }
}

/** Shows theme on this page. */
function show(theme: Theme) {
  if (theme === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = theme;
}

export function setTheme(theme: Theme) {
  try {
    if (theme === "system") localStorage.removeItem(key);
    else localStorage.setItem(key, theme);
  } catch {
    // Not kept, but shown until the page is left.
  }
  show(theme);
}
