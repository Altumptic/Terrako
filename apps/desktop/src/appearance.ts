/**
 * The one store of how the app looks and speaks: the theme and the display preferences. Every control reads and writes
 * it, so the settings menu, the Preferences dialog and the canvases can never hold different copies. theme.ts and
 * prefs.ts keep the storage and apply the values to <html>; `revision` goes up after each apply, so code that reads
 * colours into a canvas lists it in its effect dependencies.
 */
import { create } from "zustand";

import { applyPrefs, contrastMedia, effectiveHighContrast, readPrefs, savePrefs, type Prefs } from "./prefs";
import { applyTheme, readThemePref, resolved, saveThemePref, themeMedia, type ThemePref } from "./theme";

/** The cards of the theme picker: System and the six themes. High contrast is the light or dark theme with the flag set. */
export const THEME_CARDS = {
  system: { theme: "system", highContrast: null },
  light: { theme: "light", highContrast: false },
  dark: { theme: "dark", highContrast: false },
  "hc-light": { theme: "light", highContrast: true },
  "hc-dark": { theme: "dark", highContrast: true },
  vyshyvanka: { theme: "vyshyvanka", highContrast: false },
  "vyshyvanka-night": { theme: "vyshyvanka-night", highContrast: false },
} as const satisfies Record<string, { theme: ThemePref; highContrast: boolean | null }>;
export type ThemeCard = keyof typeof THEME_CARDS;
export const THEME_CARD_IDS = Object.keys(THEME_CARDS) as ThemeCard[];

/** The card that matches what is on screen: high contrast wins over the theme it is drawn over, as in the styles. */
export function selectedCard(theme: ThemePref, prefs: Prefs): ThemeCard {
  // "System" stays selected while it only follows the computer.
  const high = theme === "system" ? prefs.highContrast === true : effectiveHighContrast(prefs);
  if (high) return resolved(theme) === "dark" ? "hc-dark" : "hc-light";
  return theme;
}

interface Appearance {
  themePref: ThemePref;
  prefs: Prefs;
  revision: number;
  /** A card of the picker: theme and contrast together. */
  pickTheme: (card: ThemeCard) => void;
  /** Changes the preferences named in `patch` and keeps the others as they are now. */
  setPrefs: (patch: Partial<Prefs>) => void;
  /** Applies the current choice again, after the system's theme or contrast setting changed. */
  refresh: () => void;
}

export const useAppearance = create<Appearance>()((set, get) => ({
  themePref: readThemePref(),
  prefs: readPrefs(),
  revision: 0,
  pickTheme: (card) => {
    const { theme: themePref, highContrast } = THEME_CARDS[card];
    const prefs = { ...get().prefs, highContrast };
    saveThemePref(themePref);
    applyTheme(themePref);
    savePrefs(prefs); // applies the contrast and sends the final colours to the title bar
    set({ themePref, prefs, revision: get().revision + 1 });
  },
  setPrefs: (patch) => {
    const prefs = { ...get().prefs, ...patch };
    savePrefs(prefs);
    set({ prefs, revision: get().revision + 1 });
  },
  refresh: () => {
    applyTheme(get().themePref);
    applyPrefs(get().prefs);
    set({ revision: get().revision + 1 });
  },
}));

/** Applies the saved look at start-up and follows the system from then on. */
export function initAppearance() {
  const { refresh } = useAppearance.getState();
  refresh();
  themeMedia?.addEventListener("change", refresh);
  contrastMedia?.addEventListener("change", refresh);
}
