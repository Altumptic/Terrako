// Ported from the Altumptic website (altumptic.com, src/figures/weave.ts at d42010f) at the owner's request; in Terrako it
// is under Apache-2.0. Copied as it is but for the import path. The order in which the
// hash is read must not change: the same SHA-256 has to give the same square here and on altumptic.com/stitch.

import type { Thread } from "./patterns";

/**
 * A hash, drawn as embroidery. SSH draws a key's fingerprint as a picture made
 * of characters, so that a changed key looks different at a glance; this does
 * the same with cross-stitch. The 32 bytes of a SHA-256 pick the figure in the
 * middle, the rings around it, the seeds between them and the corners, and
 * every choice is mirrored eight ways, as a square of cloth is.
 *
 * The same text always gives the same square. Different texts can share one,
 * so the picture is a signature, not a check: the check is the hash itself.
 */
export const SQUARE = 31;
export type Square = Thread[][];

const HALF = (SQUARE - 1) / 2;

/** Reads the hash a few bits at a time, from the first byte to the last. */
function reader(hash: Uint8Array) {
  let at = 0;
  return (n: number) => {
    const byte = hash[at++ % hash.length];
    return byte % n;
  };
}

export function weave(hash: Uint8Array): Square {
  const pick = reader(hash);
  const one = (pick(2) + 1) as Thread;
  const two = (3 - one) as Thread;

  const middle = pick(6);
  const petal = 5 + pick(3);
  const fill = pick(3);
  const ring = 11 + pick(3);
  const ringStep = 1 + pick(3);
  const second = pick(4);
  const corner = pick(6);
  const hook = pick(4);
  const edge = pick(5);
  const seeds = Array.from({ length: 19 }, () => pick(256));

  /** The colour at a distance from the centre; near is never above far, so eight mirrors come for free. */
  const cell = (far: number, near: number): Thread => {
    const d = far + near;
    const lean = far - near;

    // The hem, all round.
    if (far === HALF) return edge === 0 ? one : edge === 1 ? (near % 2 === 0 ? one : 0) : edge === 2 ? (near % 4 < 2 ? one : two) : edge === 3 ? (near % 3 === 0 ? two : one) : near % 4 === 0 ? two : one;
    if (far === HALF - 1) return edge > 2 && near % 4 === 0 ? two : 0;

    // The figure in the middle.
    if (d < ring - 1 || (middle < 2 && far <= petal && near <= petal)) {
      if (middle === 0 || middle === 1) {
        // The eight-pointed star.
        if (near >= 1 && near <= petal - 2 && lean >= 1 && lean <= petal - 1 && far <= petal + 2) {
          const rim = near === 1 || near === petal - 2 || lean === 1 || lean === petal - 1;
          return rim ? one : fill === 0 ? two : fill === 1 ? 0 : (far + near) % 2 === 0 ? two : 0;
        }
        if (far === 0) return two;
        if (near === far && middle === 1 && far <= petal) return two;
        return 0;
      }
      if (middle === 2) return d % 3 === fill % 3 ? one : d % 3 === (fill + 1) % 3 && far % 2 === 0 ? two : 0;
      if (middle === 3) return near === 0 && far <= petal + 1 ? one : near === 1 && far > 2 && far % 2 === 0 ? two : lean === 0 && far <= 4 ? two : near === 2 && far >= petal ? one : 0;
      if (middle === 4) return far <= petal - 1 && near % 2 === 0 && far % 2 === 0 ? one : far <= petal - 1 && (far + near) % 2 === 1 && fill > 0 ? two : d === petal + 2 ? one : 0;
      return lean === 0 && far <= petal ? one : near === 0 && far <= petal ? two : lean === 2 && far <= petal && near > 0 ? one : d <= 2 ? one : 0;
    }

    // Rhombs round it, a clear thread of cloth on each side.
    if (d === ring) return one;
    if (d === ring + 1) return ringStep === 1 ? one : ringStep === 2 && far % 2 === 0 ? two : 0;
    if (d === ring + 3 && second > 0) return second === 1 ? two : second === 2 ? (near % 2 === 0 ? two : 0) : near % 3 === 0 ? one : two;
    if (d === ring + 4 && second === 3) return near % 2 === 0 ? 0 : two;

    // Horns on the rhomb's points.
    if (near <= 3 && far >= ring + 1 && hook > 0) return hook === 1 ? (near === far - ring ? two : 0) : hook === 2 ? (near === 2 ? two : 0) : (far + near) % 2 === 0 ? two : 0;

    // The corners: a small figure of their own.
    const [cx, cy] = [Math.abs(far - 11), Math.abs(near - 11)];
    const c = cx + cy;
    if (corner === 0 && c <= 3) return c === 3 ? one : c <= 1 ? two : 0;
    if (corner === 1 && Math.max(cx, cy) <= 2) return cx === cy ? one : c === 1 ? two : 0;
    if (corner === 2 && c <= 2) return c === 0 ? two : one;
    if (corner === 3 && far >= 8 && far <= 12) return lean === 0 ? one : lean === 2 ? two : 0;
    if (corner === 4 && Math.max(cx, cy) <= 2) return cx === 0 || cy === 0 ? two : 0;
    if (corner === 5 && c <= 3) return c % 2 === 1 ? one : 0;

    // Seeds on the bare cloth between, on every second thread, so that they stay in rows.
    if (d > ring + 5 && far <= 12 && far % 2 === 0 && near % 2 === 0) return seeds[(far * 5 + near * 3) % seeds.length] % 3 === 0 ? (seeds[near] % 4 === 0 ? one : two) : 0;
    return 0;
  };

  return Array.from({ length: SQUARE }, (_, y) =>
    Array.from({ length: SQUARE }, (_, x) => {
      const [a, b] = [Math.abs(x - HALF), Math.abs(y - HALF)];
      return cell(Math.max(a, b), Math.min(a, b));
    }),
  );
}

/** The same thread as solid dashes, for squares too small to show a cross; a third of the length. */
export function dashes(square: Square, thread: Thread): string {
  let path = "";
  square.forEach((row, y) => {
    for (let x = 0; x < SQUARE; x++) {
      if (row[x] !== thread) continue;
      const from = x;
      while (row[x + 1] === thread) x++;
      path += `M${from} ${y}h${x - from + 1}`;
    }
  });
  return path;
}

/** One SVG path per thread: a cross in every stitched cell, ten units a cell. */
export function crosses(square: Square, thread: Thread): string {
  let path = "";
  square.forEach((row, y) =>
    row.forEach((value, x) => {
      if (value === thread) path += `M${x * 10 + 2} ${y * 10 + 2}l6 6m0-6l-6 6`;
    }),
  );
  return path;
}
