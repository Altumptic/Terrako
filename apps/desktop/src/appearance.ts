/**
 * The one store of how the app looks and speaks: the theme and the display preferences. Every control reads and writes
 * it, so the settings menu, the Preferences dialog and the canvases can never hold different copies. theme.ts and
 * prefs.ts keep the storage and apply the values to <html>; `revision` goes up after each apply, so code that reads
 * colours into a canvas lists it in its effect dependencies.
 */
import { create } from "zustand";

import { applyPrefs, contrastMedia, readPrefs, savePrefs, type Prefs } from "./prefs";
import { applyTheme, readThemePref, resolved, saveThemePref, themeMedia, type ThemePref } from "./theme";

interface Appearance {
  themePref: ThemePref;
  prefs: Prefs;
  revision: number;
  setTheme: (p: ThemePref) => void;
  /** Changes the preferences named in `patch` and keeps the others as they are now. */
  setPrefs: (patch: Partial<Prefs>) => void;
  /** Applies the current choice again, after the system's theme or contrast setting changed. */
  refresh: () => void;
}

export const useAppearance = create<Appearance>()((set, get) => ({
  themePref: readThemePref(),
  prefs: readPrefs(),
  revision: 0,
  setTheme: (themePref) => {
    saveThemePref(themePref);
    applyTheme(themePref);
    set({ themePref, revision: get().revision + 1 });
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

export function useTheme(): [ThemePref, (p: ThemePref) => void, "light" | "dark"] {
  const pref = useAppearance((s) => s.themePref);
  const set = useAppearance((s) => s.setTheme);
  // A system theme change bumps the revision without changing the choice: read it so the caller re-renders.
  useAppearance((s) => s.revision);
  return [pref, set, resolved(pref)];
}
