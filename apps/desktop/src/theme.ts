import { desktop } from "./engine/client";

export type ThemePref = "system" | "light" | "dark" | "vyshyvanka" | "vyshyvanka-night";
const KEY = "paranoia.theme";
const SAVED: readonly ThemePref[] = ["light", "dark", "vyshyvanka", "vyshyvanka-night"];

export function readThemePref(): ThemePref {
  try {
    const v = localStorage.getItem(KEY) as ThemePref;
    return SAVED.includes(v) ? v : "system";
  } catch {
    return "system";
  }
}

export const themeMedia = typeof window !== "undefined" ? window.matchMedia("(prefers-color-scheme: dark)") : null;

/** The light or dark scheme a choice stands on. */
export function resolved(pref: ThemePref): "light" | "dark" {
  if (pref === "system") return themeMedia?.matches ? "dark" : "light";
  return pref === "dark" || pref === "vyshyvanka-night" ? "dark" : "light";
}

/** Applies the theme to <html> and keeps the native title bar in sync. */
export function applyTheme(pref: ThemePref) {
  const root = document.documentElement;
  if (pref === "system") root.removeAttribute("data-theme");
  else root.setAttribute("data-theme", resolved(pref));
  // The vyshyvanka themes are a palette over the light or dark scheme.
  if (pref.startsWith("vyshyvanka")) root.setAttribute("data-palette", "vyshyvanka");
  else root.removeAttribute("data-palette");
  syncTitleBar();
}

/** Pushes the effective colors to the native title bar (after a theme or contrast change). */
export function syncTitleBar() {
  const css = getComputedStyle(document.documentElement);
  desktop?.setTitleBar(css.getPropertyValue("--bg-window").trim(), css.getPropertyValue("--text-2").trim());
}

export function saveThemePref(pref: ThemePref) {
  try {
    localStorage.setItem(KEY, pref);
  } catch {
    /* storage unavailable: the choice lasts until the window closes */
  }
}

/** Reads a CSS custom property (for canvas drawing). */
export function cssVar(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}
