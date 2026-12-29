/** Display preferences kept on this machine (localStorage): interface size, reduced motion, high contrast and language. The theme is kept by theme.ts; appearance.ts is the store the interface uses. */

import { DEFAULT_LANG, isLang, setLang, type Lang } from "./i18n";
import { syncTitleBar } from "./theme";

const KEY = "paranoia.prefs";

export type DefaultTabPref = "overview" | "disasm" | "pseudo";
export type PseudoModePref = "cssa" | "c" | "ssa";
export type CodeColourPreset = "theme" | "warm" | "cool" | "contrast";

export const CODE_COLOUR_PRESETS: readonly CodeColourPreset[] = ["theme", "warm", "cool", "contrast"];

const PROFILES_KEY = "paranoia.prefProfiles";

export interface PrefProfile {
  name: string;
  prefs: Prefs;
}

export interface Prefs {
  /** Interface zoom, 0.85 – 1.4. */
  scale: number;
  reduceMotion: boolean;
  /** Pseudocode text size in px, 11 – 20. */
  codeSize: number;
  /** High contrast: true/false when chosen here, null to follow the system (prefers-contrast: more). */
  highContrast: boolean | null;
  /** Interface language (Мова / Language): the language of the system at first, Ukrainian or English. */
  lang: Lang;
  /** First tab shown when opening a file. */
  defaultTab: DefaultTabPref;
  /** Initial pseudocode mode. */
  defaultPseudoMode: PseudoModePref;
  /** Show opcode bytes in the listing when a file is opened. */
  showBytesDefault: boolean;
  /** Syntax colour preset for disassembly and pseudocode. */
  codeColours: CodeColourPreset;
  /** Show the "Ask AI" button in the right Inspector panel. */
  showInspectorAi: boolean;
  /** User-customised shortcut overrides (action id -> combo string like "Ctrl+Shift+O"). */
  keybindings: Record<string, string>;
}

export const DEFAULTS: Prefs = {
  scale: 1,
  reduceMotion: false,
  codeSize: 13,
  highContrast: null,
  lang: DEFAULT_LANG,
  defaultTab: "overview",
  defaultPseudoMode: "cssa",
  showBytesDefault: false,
  codeColours: "theme",
  showInspectorAi: true,
  keybindings: {},
};
export const CODE_SIZES = [11, 12, 13, 14, 16, 18, 20] as const;
export const SCALES = [0.85, 1, 1.15, 1.3, 1.4] as const;

export function readPrefs(): Prefs {
  try {
    const v = JSON.parse(localStorage.getItem(KEY) ?? "{}") as Partial<Prefs>;
    const scale = typeof v.scale === "number" && v.scale >= 0.85 && v.scale <= 1.4 ? v.scale : DEFAULTS.scale;
    const codeSize = typeof v.codeSize === "number" && v.codeSize >= 11 && v.codeSize <= 20 ? v.codeSize : DEFAULTS.codeSize;
    const highContrast = typeof v.highContrast === "boolean" ? v.highContrast : null;
    const lang = isLang(v.lang) ? v.lang : DEFAULT_LANG;
    const defaultTab: DefaultTabPref = v.defaultTab === "disasm" || v.defaultTab === "pseudo" ? v.defaultTab : "overview";
    const defaultPseudoMode: PseudoModePref = v.defaultPseudoMode === "c" || v.defaultPseudoMode === "ssa" ? v.defaultPseudoMode : "cssa";
    const showBytesDefault = v.showBytesDefault === true;
    const codeColours: CodeColourPreset =
      v.codeColours === "warm" || v.codeColours === "cool" || v.codeColours === "contrast" ? v.codeColours : "theme";
    const showInspectorAi = v.showInspectorAi !== false;
    const keybindings: Record<string, string> = {};
    if (v.keybindings && typeof v.keybindings === "object" && !Array.isArray(v.keybindings)) {
      for (const [k, val] of Object.entries(v.keybindings)) {
        if (typeof k === "string" && typeof val === "string" && val.trim().length > 0 && val.length <= 32) {
          keybindings[k] = val.trim();
        }
      }
    }
    return { scale, reduceMotion: v.reduceMotion === true, codeSize, highContrast, lang, defaultTab, defaultPseudoMode, showBytesDefault, codeColours, showInspectorAi, keybindings };
  } catch {
    return DEFAULTS;
  }
}

export const contrastMedia = typeof window !== "undefined" ? window.matchMedia("(prefers-contrast: more)") : null;

/** Whether high contrast is in effect: the saved choice, else the system setting. */
export function effectiveHighContrast(p: Prefs): boolean {
  return p.highContrast ?? contrastMedia?.matches ?? false;
}

export function applyPrefs(p: Prefs) {
  const root = document.documentElement;
  const setZoom = typeof window !== "undefined" ? (window as { paranoia?: { setZoom?: (f: number) => void } }).paranoia?.setZoom : undefined;
  root.style.setProperty("--ui-zoom", String(p.scale));
  if (setZoom) {
    setZoom(p.scale);
    root.style.setProperty("--ui-scale", "1");
    root.style.setProperty("zoom", "1");
  } else {
    root.style.setProperty("--ui-scale", String(p.scale));
    root.style.setProperty("zoom", String(p.scale));
  }
  root.style.setProperty("--pseudo-size", `${p.codeSize}px`);
  if (effectiveHighContrast(p)) root.setAttribute("data-contrast", "high");
  else root.removeAttribute("data-contrast");
  setLang(p.lang);
  syncTitleBar();
  if (p.reduceMotion) root.setAttribute("data-motion", "reduce");
  else root.removeAttribute("data-motion");
  if (p.codeColours === "theme") root.removeAttribute("data-code-colours");
  else root.setAttribute("data-code-colours", p.codeColours);
}

export function readProfiles(): PrefProfile[] {
  try {
    const raw = JSON.parse(localStorage.getItem(PROFILES_KEY) ?? "[]");
    if (!Array.isArray(raw)) return [];
    return raw.filter((x): x is PrefProfile => x && typeof x.name === "string" && x.name.trim().length > 0 && x.prefs && typeof x.prefs === "object");
  } catch {
    return [];
  }
}

export function saveProfile(name: string, prefs: Prefs): PrefProfile[] {
  const clean = name.trim().slice(0, 32);
  if (!clean) return readProfiles();
  const next = [...readProfiles().filter((p) => p.name !== clean), { name: clean, prefs }];
  try {
    localStorage.setItem(PROFILES_KEY, JSON.stringify(next));
  } catch {
    /* ignore */
  }
  return next;
}

export function deleteProfile(name: string): PrefProfile[] {
  const next = readProfiles().filter((p) => p.name !== name);
  try {
    localStorage.setItem(PROFILES_KEY, JSON.stringify(next));
  } catch {
    /* ignore */
  }
  return next;
}

export function savePrefs(p: Prefs) {
  try {
    // The view last used wins over the default, so it is replaced only when the default itself changes.
    if (readPrefs().defaultPseudoMode !== p.defaultPseudoMode) localStorage.setItem("paranoia.pseudo.mode", p.defaultPseudoMode);
    localStorage.setItem(KEY, JSON.stringify(p));
  } catch {
    /* storage unavailable: the choice lasts until the window closes */
  }
  applyPrefs(p);
}
