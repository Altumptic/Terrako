// An empty state: a small embroidered rhomb over the words. The motif is decoration (aria-hidden); the words carry the
// meaning. Used where there is nothing to show, never over code.
import type { ReactNode } from "react";

import { PERIOD, tilePath } from "./band";
import { STITCH_ROWS } from "./patterns";

export function Empty({ small, children }: { small?: boolean; children: ReactNode }) {
  return (
    <div className={`empty${small ? " small" : ""}`}>
      <div className="empty-in">
        <Motif />
        {children}
      </div>
    </div>
  );
}

/** One whole rhomb, on its cloth. */
function Motif() {
  const width = PERIOD.rhomb * 10;
  const height = STITCH_ROWS.rhomb * 10;
  return (
    <svg className="stitch-motif" width={PERIOD.rhomb * 2} height={STITCH_ROWS.rhomb * 2} viewBox={`0 0 ${width} ${height}`} aria-hidden="true" focusable="false">
      <rect className="stitch-cloth" width={width} height={height} />
      <path className="stitch-one" d={tilePath("rhomb", 1)} />
      <path className="stitch-two" d={tilePath("rhomb", 2)} />
    </svg>
  );
}
