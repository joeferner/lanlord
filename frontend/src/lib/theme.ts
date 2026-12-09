import { useSyncExternalStore } from "react";

/** "system" follows the OS; "light" and "dark" are the user's choice, kept in this browser. */
export type Theme = "system" | "light" | "dark";

/** Also read by the inline script in index.html, which sets the theme before the first paint. */
const STORAGE_KEY = "lanlord-theme";

const osDark = window.matchMedia("(prefers-color-scheme: dark)");
const listeners = new Set<() => void>();

function stored(): Theme {
  try {
    const v = localStorage.getItem(STORAGE_KEY);
    return v === "light" || v === "dark" ? v : "system";
  } catch {
    return "system";
  }
}

let current = stored();

/** Sets `.dark` on <html> (shadcn's dark styles key off it) and the native controls' color scheme. */
function apply() {
  const dark = current === "dark" || (current === "system" && osDark.matches);
  document.documentElement.classList.toggle("dark", dark);
  document.documentElement.style.colorScheme = dark ? "dark" : "light";
}

export function setTheme(theme: Theme) {
  current = theme;
  try {
    if (theme === "system") localStorage.removeItem(STORAGE_KEY);
    else localStorage.setItem(STORAGE_KEY, theme);
  } catch {
    // Storage blocked: the choice lasts until the page is reloaded.
  }
  apply();
  listeners.forEach((l) => l());
}

osDark.addEventListener("change", apply);
// Another tab changed the theme.
window.addEventListener("storage", (e) => {
  if (e.key !== STORAGE_KEY && e.key !== null) return;
  current = stored();
  apply();
  listeners.forEach((l) => l());
});
apply();

export function useTheme(): Theme {
  return useSyncExternalStore(
    (onChange) => {
      listeners.add(onChange);
      return () => listeners.delete(onChange);
    },
    () => current,
  );
}
