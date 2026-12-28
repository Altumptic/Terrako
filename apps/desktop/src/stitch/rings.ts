// The stitches of a square grouped by their ring, the centre first: the order in which the square is sewn on screen.
import { SQUARE, type Square } from "./weave";

export const RINGS = (SQUARE + 1) / 2;
const HALF = (SQUARE - 1) / 2;

/** One SVG path per ring for one thread: a cross per stitch (ten units a cell), or a dash (one unit a cell). */
export function ringPaths(square: Square, thread: 1 | 2, cross: boolean): string[] {
  const paths = Array.from({ length: RINGS }, () => "");
  square.forEach((row, y) =>
    row.forEach((value, x) => {
      if (value !== thread) return;
      const ring = Math.max(Math.abs(x - HALF), Math.abs(y - HALF));
      paths[ring] += cross ? `M${x * 10 + 2} ${y * 10 + 2}l6 6m0-6l-6 6` : `M${x} ${y}h1`;
    }),
  );
  return paths;
}
