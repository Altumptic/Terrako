import { useRef } from "react";

import { useAppearance } from "../appearance";
import { useT } from "../i18n";
import { LIMITS, useLayout, type Side } from "../layout";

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
  // The interface size is a CSS zoom: the pointer moves in screen pixels, the widths are in zoomed ones.
  const scale = useAppearance((s) => s.prefs.scale);
  const drag = useRef<{ x: number; width: number } | null>(null);
  // The divider of the left panel widens it moving right, that of the right panel moving left.
  const sign = side === "left" ? 1 : -1;
  const end = () => (drag.current = null);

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
        drag.current = { x: e.clientX, width };
      }}
      onPointerMove={(e) => {
        if (drag.current) resize(side, drag.current.width + (sign * (e.clientX - drag.current.x)) / scale);
      }}
      onPointerUp={end}
      onLostPointerCapture={end}
      onDoubleClick={() => reset(side)}
      onKeyDown={(e) => {
        if (e.altKey || e.ctrlKey || e.metaKey) return;
        // The width as it is now, not as last drawn: a held key repeats faster than the page is redrawn.
        const now = useLayout.getState()[side];
        if (e.key === "ArrowLeft") resize(side, now - sign * STEP);
        else if (e.key === "ArrowRight") resize(side, now + sign * STEP);
        else if (e.key === "Home") reset(side);
        else return;
        e.preventDefault();
        e.stopPropagation();
      }}
    />
  );
}
