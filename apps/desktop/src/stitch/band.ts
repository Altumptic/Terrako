import { STITCH_ROWS, stitchAt, type StitchKind, type Thread } from "./patterns";

/** Columns after which each band repeats. The star motif is 30 wide, but the teeth of its hem come every 4 stitches: 60. */
export const PERIOD: Record<StitchKind, number> = { star: 60, rhomb: 24, fir: 16, wave: 14 };

/** One thread of one period of a band, as SVG crosses, ten units a cell. */
export function tilePath(kind: StitchKind, thread: Thread): string {
  let path = "";
  for (let y = 0; y < STITCH_ROWS[kind]; y++) {
    for (let x = 0; x < PERIOD[kind]; x++) {
      if (stitchAt(kind, x, y) === thread) path += `M${x * 10 + 2} ${y * 10 + 2}l6 6m0-6l-6 6`;
    }
  }
  return path;
}
