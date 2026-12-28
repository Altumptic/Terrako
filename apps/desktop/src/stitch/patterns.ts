// Ported from the Altumptic website (altumptic.com, src/figures/stitchPatterns.ts at d42010f) at the owner's request; in Terrako it
// is under Apache-2.0. Copied as it is: the motifs of the bands.

/**
 * Embroidery on a grid, one character a stitch. A cross-stitch is an x, so the
 * pattern and the characters are the same thing. Each motif answers, for a
 * column and a row: 0 bare cloth, 1 the first thread, 2 the second thread.
 */
export type StitchKind = "star" | "rhomb" | "fir" | "wave";
export type Thread = 0 | 1 | 2;

export const STITCH_ROWS: Record<StitchKind, number> = { star: 23, rhomb: 17, fir: 13, wave: 7 };

const mod = (a: number, n: number) => ((a % n) + n) % n;

/** The edge of a towel: a line and small teeth. */
function hem(x: number, fromEdge: number): Thread {
  if (fromEdge === 0) return 1;
  if (fromEdge === 1) return mod(x, 4) === 0 ? 2 : 0;
  return 0;
}

/** The eight-pointed star, its petals split along the diagonals. */
function star(x: number, y: number): Thread {
  const edge = Math.min(y, 22 - y);
  if (edge < 2) return hem(x, edge);
  const period = 30;
  const dx = mod(x, period) - 15;
  const dy = y - 11;
  const [a, b] = [Math.abs(dx), Math.abs(dy)];
  const [far, near] = [Math.max(a, b), Math.min(a, b)];
  // Eight petals, each a leaning rhomb, with bare cloth along the axes and diagonals.
  const lean = far - near;
  if (near >= 1 && near <= 4 && lean >= 1 && lean <= 5) return near === 1 || near === 4 || lean === 1 || lean === 5 ? 1 : 2;
  if (far === 0 || (near === far && far >= 6 && far <= 7)) return 2;
  // Between the stars: a small rhomb with a cross in it.
  const g = Math.min(mod(x, period), period - mod(x, period));
  const d = g + b;
  if (d === 5) return 2;
  if (d <= 1) return 1;
  if (g === 0 && (b === 7 || b === 8)) return 1;
  if (g === 1 && b === 7) return 2;
  return 0;
}

/** A chain of nested rhombs with hooks at the joints. */
function rhomb(x: number, y: number): Thread {
  const edge = Math.min(y, 16 - y);
  if (edge === 0) return mod(x, 2) === 0 ? 1 : 0;
  const m = mod(x, 24);
  const a = Math.abs(m - 12);
  const b = Math.abs(y - 8);
  const d = a + b;
  if (d === 12 || d === 11) return b <= 6 ? 1 : 0;
  if (d === 8) return 2;
  if (d <= 5) return d === 5 || d === 1 || d === 0 ? 1 : (a + y) % 2 === 0 ? 2 : 0;
  if (d === 15 && b <= 6) return 2;
  if (d >= 18 && b <= 6) return d === 18 ? 1 : 2;
  return 0;
}

/** Fir branches leaning together, a row of seeds between. */
function fir(x: number, y: number): Thread {
  if (y === 0 || y === 12) return 1;
  const m = mod(x, 16);
  const a = Math.abs(m - 8);
  const b = Math.abs(y - 6);
  if (b === 0) return a <= 6 ? 1 : a === 8 ? 2 : 0;
  if (b <= 4 && a >= b - 1 && a <= 6 + (b > 2 ? 0 : 1) && mod(a - b, 3) === 0) return b <= 2 ? 1 : 2;
  if (a === 8 && b === 4) return 1;
  return 0;
}

/** The endless wave. */
function wave(x: number, y: number): Thread {
  const m = mod(x, 14);
  const up = m < 7 ? m : 13 - m;
  if (y === 6 - up) return 1;
  if (m === 0 && y <= 1) return 2;
  if (m === 6 && y >= 4) return 2;
  if ((m === 13 || m === 1) && y === 1) return 2;
  if ((m === 5 || m === 7) && y === 5) return 2;
  return 0;
}

const MOTIFS: Record<StitchKind, (x: number, y: number) => Thread> = { star, rhomb, fir, wave };

export const stitchAt = (kind: StitchKind, x: number, y: number): Thread => MOTIFS[kind](x, y);
