// A still band of embroidery. The motifs are those of the Altumptic website (see patterns.ts); unlike its animated
// canvas this is plain SVG, takes its colours from the --stitch-* tokens and is not redrawn when the theme changes.
import { useId } from "react";

import { PERIOD, tilePath } from "./band";
import { STITCH_ROWS, type StitchKind } from "./patterns";

/** Decoration as wide as its box, `cell` pixels a stitch, with the motif centred. Hidden from screen readers. */
export function StitchBand({ kind, cell = 4 }: { kind: StitchKind; cell?: number }) {
  // The kind and size are in the id, so that two React roots can never make one band draw another's motif.
  const id = `stitch-${kind}-${cell}-${useId().replace(/[^\w-]/g, "")}`;
  const width = PERIOD[kind] * cell;
  const height = STITCH_ROWS[kind] * cell;
  return (
    <svg className="stitch-band" width="100%" height={height} aria-hidden="true" focusable="false">
      <pattern id={id} x="50%" width={width} height={height} patternUnits="userSpaceOnUse">
        <g transform={`scale(${cell / 10})`}>
          <path className="stitch-one" d={tilePath(kind, 1)} />
          <path className="stitch-two" d={tilePath(kind, 2)} />
        </g>
      </pattern>
      <rect className="stitch-cloth" width="100%" height="100%" />
      <rect width="100%" height="100%" fill={`url(#${id})`} />
    </svg>
  );
}
