/**
 * The side panels: their widths and whether they are shown, remembered between starts in local storage. The widths are
 * the --col-left-set and --col-right-set custom properties of the page (app.css holds the defaults); layout.css limits
 * them to a share of the window as --col-left and --col-right.
 */
import { create } from "zustand";

const KEY = "paranoia.layout";

export const LIMITS = {
  left: { min: 200, max: 480, fallback: 256 },
  right: { min: 240, max: 520, fallback: 300 },
} as const;
export type Side = keyof typeof LIMITS;

export interface Layout {
  left: number;
  right: number;
  sidebarOpen: boolean;
  inspectorOpen: boolean;
}

/** A width within the limits of its side; anything that is not a finite number gives the default. */
export function clampWidth(side: Side, value: unknown): number {
  const { min, max, fallback } = LIMITS[side];
  if (typeof value !== "number" || !Number.isFinite(value)) return fallback;
  return Math.round(Math.min(max, Math.max(min, value)));
}

/** What is stored is untrusted: every field is checked on its own. */
export function readLayout(): Layout {
  let stored: Record<string, unknown> = {};
  try {
    const value: unknown = JSON.parse(localStorage.getItem(KEY) ?? "null");
    if (value && typeof value === "object" && (value as { v?: unknown }).v === 1) stored = value as Record<string, unknown>;
  } catch {
    /* defaults */
  }
  return {
    left: clampWidth("left", stored.left),
    right: clampWidth("right", stored.right),
    sidebarOpen: stored.sidebarOpen !== false,
    inspectorOpen: stored.inspectorOpen !== false,
  };
}

export function saveLayout(change: Partial<Layout>): void {
  try {
    localStorage.setItem(KEY, JSON.stringify({ v: 1, ...readLayout(), ...change }));
  } catch {
    /* not persisted */
  }
}

/**
 * The width to set when a divider asks for `to`. A small window shows a panel narrower than it was set (layout.css),
 * so a move starts from the width `shown`, and asking for more than fits keeps the stored width. A pixel of
 * difference is rounding.
 */
export function widthFromShown(set: number, shown: number, to: number): number {
  return shown < set - 1 && to >= shown ? set : to;
}

function applyWidths(widths: { left: number; right: number }): void {
  const root = document.documentElement;
  root.style.setProperty("--col-left-set", `${widths.left}px`);
  root.style.setProperty("--col-right-set", `${widths.right}px`);
}

export const useLayout = create<{ left: number; right: number; resize(side: Side, width: number): void; reset(side: Side): void }>((set, get) => ({
  left: readLayout().left,
  right: readLayout().right,
  resize(side, width) {
    const next = clampWidth(side, width);
    if (next === get()[side]) return;
    set(side === "left" ? { left: next } : { right: next });
    applyWidths(get());
    saveLayout({ [side]: next });
  },
  reset(side) {
    get().resize(side, LIMITS[side].fallback);
  },
}));

export function initLayout(): void {
  applyWidths(useLayout.getState());
}
