// A QR code sewn as a vyshyvanka. Ported from the Altumptic website (altumptic.com, src/figures/sewnQr.ts and
// needle.ts at d42010f) at the owner's request; in Terrako it is under Apache-2.0. Changed from the original: white cloth
// only, without the landscape motif, the "own" motif is the square of the hash it is given (the file's), and the SVG
// writes each cross once, in a pattern, so that the picture stays small enough to sit inside a report.
import { qr } from "./qr";
import type { Thread } from "./patterns";
import { SQUARE, weave } from "./weave";

/**
 * A module is three stitches by three. On bare cloth a dark one is a small dark
 * cross; on the ornament a light one is a small bare cross. So the middle of
 * every module, and its average shade, still say dark or light, while a person
 * sees the ornament. The marks a reader looks for first, the corners and the
 * dotted lines, are sewn solid.
 */
export const MODULE = 3;
/** Bare cloth round the code, in stitches: the four modules the standard asks for. */
export const EDGE = 4 * MODULE;

export const MOTIFS = ["star", "rhomb", "own"] as const;
export type Motif = (typeof MOTIFS)[number];

type Paint = (x: number, y: number) => Thread;

/** The eight-pointed star, ruzha: eight petals, each parted along its middle, and a rhomb between the points. */
function star(half: number): Paint {
  const petal = Math.floor(half / 2) - 1;
  return (x, y) => {
    const [far, near] = [Math.max(Math.abs(x), Math.abs(y)), Math.min(Math.abs(x), Math.abs(y))];
    const lean = far - near;
    if (near >= 2 && lean >= 2 && near <= petal && lean <= petal) return Math.abs(near - lean) <= 1 ? 0 : 2;
    return Math.abs(far - (half - 7)) + near <= 6 ? 2 : 0;
  };
}

/** Rhombs inside rhombs. */
function rhomb(half: number): Paint {
  return (x, y) => {
    const d = Math.abs(x) + Math.abs(y);
    return d <= half && (d <= 6 || (half - d) % 11 < 5) ? 2 : 0;
  };
}

/** The square of the hash, as large as whole stitches allow. */
function own(half: number, hash: Uint8Array): Paint {
  const square = weave(hash);
  const scale = Math.floor((half * 2 + 1) / SQUARE);
  const from = Math.floor((SQUARE * scale) / 2);
  return (x, y) => (square[Math.floor((y + from) / scale)]?.[Math.floor((x + from) / scale)] ? 2 : 0);
}

const PAINT: Record<Motif, (half: number, hash: Uint8Array) => Paint> = { star, rhomb, own };

export type Sewn = { side: number; modules: number; rows: Thread[][] };

/** Every stitch of the cloth, edge included; `null` when the text is too long. Thread 1 is dark, thread 2 red. */
export function sewQr(text: string, motif: Motif, hash: Uint8Array): Sewn | null {
  const code = qr(text);
  if (!code) return null;
  const inside = code.size * MODULE;
  const half = (inside - 1) / 2;
  const side = inside + EDGE * 2;
  const paint = PAINT[motif](half, hash);
  // The heart of each corner mark is red, as the core of our mark is.
  const heart = (at: number) => at >= 2 && at <= 4;
  const far = (at: number) => heart(code.size - 1 - at);
  const rows = Array.from({ length: side }, (_, row) =>
    Array.from({ length: side }, (_, column): Thread => {
      const [x, y] = [column - EDGE, row - EDGE];
      if (x < 0 || y < 0 || x >= inside || y >= inside) return 0;
      const [mx, my] = [Math.floor(x / MODULE), Math.floor(y / MODULE)];
      const dark = code.dark[my][mx];
      if (code.fixed[my][mx]) return !dark ? 0 : (heart(mx) && (heart(my) || far(my))) || (far(mx) && heart(my)) ? 2 : 1;
      const thread = paint(x - half, y - half);
      const cross = x % MODULE === 1 || y % MODULE === 1;
      return dark ? thread || (cross ? 1 : 0) : cross ? 0 : thread;
    }),
  );
  return { side, modules: code.size, rows };
}

export type Threads = { cloth: string; one: string; two: string };

/**
 * A cross as an outline in a stitch ten units wide: full at the corners, with a shallow notch in every side. A file is
 * read sharper than a camera sees, so the stitches are dense.
 */
const CROSS = "M0 0H4.2L5 .8L5.8 0H10V4.2L9.2 5L10 5.8V10H5.8L5 9.2L4.2 10H0V5.8L.8 5L0 4.2Z";

/** Pixels a stitch at the picture's own size. */
const PIXELS = 3;

/**
 * The sewn rows as a standalone SVG: one cross per thread in a pattern, and for each thread the runs of stitches it
 * fills. `id` keeps the pattern names apart when the SVG sits inside a page with others; letters, digits and "-" only.
 */
export function rowsToSvg(rows: readonly (readonly Thread[])[], threads: Threads, id: string): string {
  const [w, h] = [rows[0].length * 10, rows.length * 10];
  const runs = (thread: Thread) => {
    let d = "";
    rows.forEach((row, y) => {
      for (let x = 0; x < row.length; x++) {
        if (row[x] !== thread) continue;
        const from = x;
        while (row[x + 1] === thread) x++;
        const length = (x - from + 1) * 10;
        d += `M${from * 10} ${y * 10}h${length}v10h-${length}z`;
      }
    });
    return d;
  };
  const pattern = (name: string, colour: string) => `<pattern id="${id}-${name}" width="10" height="10" patternUnits="userSpaceOnUse"><path fill="${colour}" d="${CROSS}"/></pattern>`;
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${w} ${h}" width="${rows[0].length * PIXELS}" height="${rows.length * PIXELS}">` +
    `${pattern("one", threads.one)}${pattern("two", threads.two)}<rect width="${w}" height="${h}" fill="${threads.cloth}"/>` +
    `<path fill="url(#${id}-one)" d="${runs(1)}"/><path fill="url(#${id}-two)" d="${runs(2)}"/></svg>`
  );
}
