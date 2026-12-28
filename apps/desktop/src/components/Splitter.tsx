import { useRef } from "react";

import { useAppearance } from "../appearance";
import { isDesktop } from "../engine/client";
import { useT } from "../i18n";
import { LIMITS, useLayout, widthFromShown, type Side } from "../layout";

/** Pixels one arrow key moves the divider. */
const STEP = 16;

/**
 * The divider beside a side panel: drag it, or focus it and use the arrow keys; a double click or Home restores the
 * default width. It sits in the gap of the workspace grid and adds no column.
 */
export function Splitter({ side }: { side: Side }) {
  const t = useT();
  const width = useLayout((s) => s[side]);
  const resize = useLayout((s) => s.resize);
  const reset = useLayout((s) => s.reset);
  // On desktop, webFrame.setZoomFactor scales the whole viewport (pointer coordinates match CSS px).
  // In the browser fallback, CSS zoom scales the page while pointer moves stay in screen pixels.
  const prefScale = useAppearance((s) => s.prefs.scale);
  const scale = isDesktop ? 1 : prefScale;
  const drag = useRef<{ x: number; width: number } | null>(null);
  // The divider of the left panel widens it moving right, that of the right panel moving left.
  const sign = side === "left" ? 1 : -1;
  const end = () => (drag.current = null);
  // The width as it is now, not as last drawn: a held key repeats faster than the page is redrawn.
  const shown = (handle: HTMLElement) => handle.parentElement?.querySelector<HTMLElement>(side === "left" ? ":scope > .side" : ":scope > .insp")?.offsetWidth || useLayout.getState()[side];
  const move = (handle: HTMLElement, to: number) => resize(side, widthFromShown(useLayout.getState()[side], shown(handle), to));

  return (
    <div
      className={`splitter splitter-${side}`}
      role="separator"
      aria-orientation="vertical"
      aria-label={t(side === "left" ? "layout.resizeLeft" : "layout.resizeRight")}
      aria-valuenow={width}
      aria-valuemin={LIMITS[side].min}
      aria-valuemax={LIMITS[side].max}
      tabIndex={0}
      onPointerDown={(e) => {
        if (e.button !== 0) return;
        e.preventDefault();
        e.currentTarget.setPointerCapture(e.pointerId);
        drag.current = { x: e.clientX, width: Math.min(width, shown(e.currentTarget)) };
      }}
      onPointerMove={(e) => {
        if (drag.current) move(e.currentTarget, drag.current.width + (sign * (e.clientX - drag.current.x)) / scale);
      }}
      onPointerUp={end}
      onLostPointerCapture={end}
      onDoubleClick={() => reset(side)}
      onKeyDown={(e) => {
        if (e.altKey || e.ctrlKey || e.metaKey) return;
        const now = Math.min(useLayout.getState()[side], shown(e.currentTarget));
        if (e.key === "ArrowLeft") move(e.currentTarget, now - sign * STEP);
        else if (e.key === "ArrowRight") move(e.currentTarget, now + sign * STEP);
        else if (e.key === "Home") reset(side);
        else return;
        e.preventDefault();
        e.stopPropagation();
      }}
    />
  );
}
