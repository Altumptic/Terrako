/**
 * The keyboard shortcuts, grouped as the settings menu groups the commands. Keep in step with
 * components/MenuBar.tsx. The texts are dictionary keys: read them with shortcutGroups(t).
 */
import { type Key, type TFunction } from "./i18n";
import { keyOf, type KeyPress } from "./keys";

/** A tooltip with its shortcut: "Назад (Alt+←)". */
export const withKeys = (label: string, keys: string): string => `${label} (${keys})`;

export interface Shortcut {
  id?: string;
  keys: string;
  defaultKeys: string;
  what: string;
}
export interface ShortcutGroup {
  title: string;
  items: Shortcut[];
}

export const CUSTOMIZABLE_DEFAULTS: Record<string, string> = {
  open: "Ctrl+O",
  palette: "Ctrl+K",
  sidebar: "Ctrl+B",
  inspector: "Ctrl+J",
  console: "Ctrl+`",
};

const GROUPS: { title: Key; items: [string, Key, string?][] }[] = [
  {
    title: "sc.general",
    items: [
      ["Ctrl+O", "sc.open", "open"],
      ["Ctrl+K", "sc.palette", "palette"],
      ["Ctrl+B", "sc.sidebar", "sidebar"],
      ["Ctrl+J", "sc.inspector", "inspector"],
      ["Ctrl+`", "sc.console", "console"],
      ["Esc", "sc.esc"],
    ],
  },
  {
    title: "sc.views",
    items: [
      ["1", "sc.v.overview"],
      ["2", "sc.v.disasm"],
      ["3", "sc.v.graph"],
      ["4", "sc.v.pseudo"],
      ["5", "sc.v.calls"],
      ["6", "sc.v.hex"],
      ["Space", "sc.v.space"],
      ["Tab", "sc.v.tab"],
    ],
  },
  {
    title: "sc.navigate",
    items: [
      ["Alt+←", "sc.back"],
      ["Alt+→", "sc.forward"],
      ["X", "sc.xrefs"],
    ],
  },
  {
    title: "sc.edit",
    items: [
      ["N", "sc.rename"],
      [";", "sc.comment"],
      ["C", "sc.code"],
      ["D", "sc.data"],
      ["A", "sc.string"],
      ["U", "sc.undefine"],
      ["P", "sc.function"],
      ["Y", "sc.prototype"],
      ["Alt+Q", "sc.struct"],
      ["Ctrl+Z", "sc.undo"],
      ["Ctrl+Y", "sc.redo"],
    ],
  },
  {
    title: "sc.search",
    items: [
      ["Alt+B", "sc.searchBytes"],
      ["Alt+T", "sc.searchText"],
      ["Alt+I", "sc.searchImmediate"],
      ["Alt+M", "sc.bookmark"],
      ["Ctrl+M", "sc.bookmarks"],
    ],
  },
  {
    title: "sc.debugger",
    items: [
      ["F9", "sc.dbg.start"],
      ["Shift+F5", "sc.dbg.stop"],
      ["F7", "sc.dbg.into"],
      ["F8", "sc.dbg.over"],
      ["F4", "sc.dbg.runTo"],
      ["F2", "sc.dbg.breakpoint"],
    ],
  },
];

export function effectiveKey(id: string, overrides?: Record<string, string>): string {
  const custom = overrides?.[id]?.trim();
  return custom || CUSTOMIZABLE_DEFAULTS[id] || "";
}

export function comboFromEvent(e: KeyPress): string | null {
  const k = keyOf(e);
  if (!k || ["Control", "Shift", "Alt", "Meta"].includes(k)) return null;
  const parts: string[] = [];
  if (e.ctrlKey || e.metaKey) parts.push("Ctrl");
  if (e.altKey) parts.push("Alt");
  if (e.shiftKey) parts.push("Shift");
  parts.push(k.length === 1 ? k.toUpperCase() : k);
  return parts.join("+");
}

export function eventMatchesBinding(e: KeyPress, binding: string): boolean {
  const want = binding.trim().toLowerCase();
  if (!want) return false;
  const parts = want.split("+").map((s) => s.trim());
  const keyPart = parts.pop() ?? "";
  const wantCtrl = parts.includes("ctrl") || parts.includes("meta");
  const wantAlt = parts.includes("alt");
  const wantShift = parts.includes("shift");
  const gotCtrl = Boolean(e.ctrlKey || e.metaKey);
  const gotAlt = Boolean(e.altKey);
  const gotShift = Boolean(e.shiftKey);
  if (wantCtrl !== gotCtrl || wantAlt !== gotAlt || wantShift !== gotShift) return false;
  const k = keyOf(e).toLowerCase();
  return k === keyPart || (keyPart === "`" && (e.code === "Backquote" || k === "`"));
}

/** The shortcut groups in the language of `t` (use with useT()). */
export function shortcutGroups(t: TFunction, overrides?: Record<string, string>): ShortcutGroup[] {
  return GROUPS.map((g) => ({
    title: t(g.title),
    items: g.items.map(([defKeys, what, id]) => ({
      id,
      defaultKeys: defKeys,
      keys: id ? effectiveKey(id, overrides) : defKeys,
      what: t(what),
    })),
  }));
}
