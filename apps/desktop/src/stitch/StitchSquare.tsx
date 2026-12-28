// The square of a hash. Ported from figures/Seal.tsx of the Altumptic website (altumptic.com, d42010f) at the owner's
// request; in Terrako it is under Apache-2.0.
import { useMemo } from "react";

import { crosses, dashes, SQUARE, weave } from "./weave";

/** Below this many pixels a cross cannot be seen, so each stitch is a solid dash. */
const CROSSES_FROM = 120;

/** Flat threads on their cloth (--stitch-* tokens). With a `label` it is a picture with that name; without, decoration. */
export function StitchSquare({ hash, size, label }: { hash: Uint8Array; size: number; label?: string }) {
  const square = useMemo(() => weave(hash), [hash]);
  const small = size < CROSSES_FROM;
  const side = small ? SQUARE : SQUARE * 10;
  const sew = small ? dashes : crosses;
  // A dash runs along the middle of its row, so the small square starts half a stitch higher.
  const top = small ? -0.5 : 0;
  return (
    <svg
      className={`stitch-square ${small ? "stitch-dashes" : "stitch-crosses"}`}
      width={size}
      height={size}
      viewBox={`0 ${top} ${side} ${side}`}
      {...(label ? { role: "img", "aria-label": label } : { "aria-hidden": true })}
      focusable="false"
    >
      <rect className="stitch-cloth" x={0} y={top} width={side} height={side} />
      <path className="stitch-one" d={sew(square, 1)} />
      <path className="stitch-two" d={sew(square, 2)} />
    </svg>
  );
}
