// Ported from the Altumptic website (altumptic.com, src/figures/qr.ts at d42010f) at the owner's request; in Terrako it
// is under Apache-2.0. Copied as it is.

/**
 * A QR code (ISO/IEC 18004), made on this page from UTF-8 bytes. Only what the
 * stitch tool needs: byte mode, versions 3 to 15, levels M, Q and H. The code
 * holds the text itself, so there is no service in between and nothing expires.
 */
export type QrLevel = "M" | "Q" | "H";
export type Qr = {
  size: number;
  version: number;
  level: QrLevel;
  /** True is a dark module. */
  dark: boolean[][];
  /** Modules that are always in the same place: a reader finds the code by them. */
  fixed: boolean[][];
};

export const QR_SMALLEST = 3;
export const QR_LARGEST = 15;

/** Check bytes in each block, and how many blocks, by version from 1. */
const CHECK: Record<QrLevel, number[]> = {
  M: [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24],
  Q: [13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30],
  H: [17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24],
};
const BLOCKS: Record<QrLevel, number[]> = {
  M: [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10],
  Q: [1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12],
  H: [1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18],
};
const LEVEL_BITS: Record<QrLevel, number> = { M: 0, Q: 3, H: 2 };

/** How many data and check bytes fit, once the fixed modules are taken out. */
function room(version: number): number {
  let bits = (16 * version + 128) * version + 64;
  if (version >= 2) {
    const marks = Math.floor(version / 7) + 2;
    bits -= (25 * marks - 10) * marks - 55;
    if (version >= 7) bits -= 36;
  }
  return bits >> 3;
}
const dataRoom = (version: number, level: QrLevel) => room(version) - CHECK[level][version - 1] * BLOCKS[level][version - 1];
const lengthBits = (version: number) => (version < 10 ? 8 : 16);
const fits = (bytes: number, version: number, level: QrLevel) => 4 + lengthBits(version) + bytes * 8 <= dataRoom(version, level) * 8;

/** The most bytes the largest code here holds. */
export const QR_LONGEST = Math.floor((dataRoom(QR_LARGEST, "M") * 8 - 20) / 8);

/* Arithmetic in GF(256), modulus 0x11d. */
function times(a: number, b: number): number {
  let product = 0;
  for (let i = 7; i >= 0; i--) {
    product = (product << 1) ^ ((product >>> 7) * 0x11d);
    product ^= ((b >>> i) & 1) * a;
  }
  return product;
}

function divisor(degree: number): number[] {
  const out = Array.from({ length: degree }, (_, i): number => (i === degree - 1 ? 1 : 0));
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < degree; j++) out[j] = times(out[j], root) ^ (out[j + 1] ?? 0);
    root = times(root, 2);
  }
  return out;
}

function checkBytes(data: number[], by: number[]): number[] {
  const rest = by.map(() => 0);
  for (const byte of data) {
    const factor = byte ^ (rest.shift() ?? 0);
    rest.push(0);
    by.forEach((value, i) => (rest[i] ^= times(value, factor)));
  }
  return rest;
}

/** Splits the data into blocks, adds the check bytes and shuffles both. */
function interleave(data: number[], version: number, level: QrLevel): number[] {
  const blocks = BLOCKS[level][version - 1];
  const check = CHECK[level][version - 1];
  const all = room(version);
  const short = blocks - (all % blocks);
  const length = Math.floor(all / blocks);
  const by = divisor(check);
  const parts: { data: number[]; check: number[] }[] = [];
  for (let i = 0, at = 0; i < blocks; i++) {
    const part = data.slice(at, at + length - check + (i < short ? 0 : 1));
    at += part.length;
    parts.push({ data: part, check: checkBytes(part, by) });
  }
  const out: number[] = [];
  for (let i = 0; i <= length - check; i++) for (const part of parts) if (i < part.data.length) out.push(part.data[i]);
  for (let i = 0; i < check; i++) for (const part of parts) out.push(part.check[i]);
  return out;
}

const MASKS: ((x: number, y: number) => boolean)[] = [
  (x, y) => (x + y) % 2 === 0,
  (_, y) => y % 2 === 0,
  (x) => x % 3 === 0,
  (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
  (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
  (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
  (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
];

function marksAt(version: number): number[] {
  if (version === 1) return [];
  const count = Math.floor(version / 7) + 2;
  const step = Math.floor((version * 8 + count * 3 + 5) / (count * 4 - 4)) * 2;
  const out = [6];
  for (let at = version * 4 + 10; out.length < count; at -= step) out.splice(1, 0, at);
  return out;
}

/** The standard's four penalties: long runs, squares, shapes like a corner mark, and too much of one shade. */
function penalty(dark: boolean[][]): number {
  const size = dark.length;
  let score = 0;
  const lines = [dark, dark.map((_, x) => dark.map((row) => row[x]))];
  for (const lines_ of lines) {
    for (const line of lines_) {
      let run = 1;
      for (let i = 1; i <= size; i++) {
        if (i < size && line[i] === line[i - 1]) run++;
        else {
          if (run >= 5) score += run - 2;
          run = 1;
        }
      }
      const text = `0000${line.map(Number).join("")}0000`;
      for (let i = text.indexOf("1011101"); i >= 0; i = text.indexOf("1011101", i + 1))
        score += (text.slice(i - 4, i) === "0000" ? 40 : 0) + (text.slice(i + 7, i + 11) === "0000" ? 40 : 0);
    }
  }
  let count = 0;
  for (let y = 0; y < size; y++)
    for (let x = 0; x < size; x++) {
      count += Number(dark[y][x]);
      if (x && y && dark[y][x] === dark[y - 1][x] && dark[y][x] === dark[y][x - 1] && dark[y][x] === dark[y - 1][x - 1]) score += 3;
    }
  return score + Math.floor(Math.abs((count / size / size) * 20 - 10)) * 10;
}

function draw(version: number, level: QrLevel, codewords: number[]): Qr {
  const size = version * 4 + 17;
  const grid = () => Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const base = grid();
  const fixed = grid();
  const set = (x: number, y: number, on: boolean) => {
    base[y][x] = on;
    fixed[y][x] = true;
  };

  for (let i = 0; i < size; i++) {
    set(6, i, i % 2 === 0);
    set(i, 6, i % 2 === 0);
  }
  for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]])
    for (let dy = -4; dy <= 4; dy++)
      for (let dx = -4; dx <= 4; dx++) {
        const [x, y, far] = [cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy))];
        if (x >= 0 && x < size && y >= 0 && y < size) set(x, y, far !== 2 && far !== 4);
      }
  const marks = marksAt(version);
  marks.forEach((cx, i) =>
    marks.forEach((cy, j) => {
      if ((i === 0 && j === 0) || (i === 0 && j === marks.length - 1) || (i === marks.length - 1 && j === 0)) return;
      for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }),
  );
  if (version >= 7) {
    let rest = version;
    for (let i = 0; i < 12; i++) rest = (rest << 1) ^ ((rest >>> 11) * 0x1f25);
    const bits = (version << 12) | rest;
    for (let i = 0; i < 18; i++) {
      const [a, b, on] = [size - 11 + (i % 3), Math.floor(i / 3), ((bits >>> i) & 1) === 1];
      set(a, b, on);
      set(b, a, on);
    }
  }
  const format = (mask: number, to: (x: number, y: number, on: boolean) => void) => {
    const data = (LEVEL_BITS[level] << 3) | mask;
    let rest = data;
    for (let i = 0; i < 10; i++) rest = (rest << 1) ^ ((rest >>> 9) * 0x537);
    const bits = ((data << 10) | rest) ^ 0x5412;
    const bit = (i: number) => ((bits >>> i) & 1) === 1;
    for (let i = 0; i <= 5; i++) to(8, i, bit(i));
    to(8, 7, bit(6));
    to(8, 8, bit(7));
    to(7, 8, bit(8));
    for (let i = 9; i < 15; i++) to(14 - i, 8, bit(i));
    for (let i = 0; i < 8; i++) to(size - 1 - i, 8, bit(i));
    for (let i = 8; i < 15; i++) to(8, size - 15 + i, bit(i));
    to(8, size - 8, true);
  };
  format(0, set);

  // The bytes climb and descend in columns two modules wide, from the lower right corner.
  let at = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++)
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const y = ((right + 1) & 2) === 0 ? size - 1 - step : step;
        if (fixed[y][x] || at >= codewords.length * 8) continue;
        base[y][x] = ((codewords[at >>> 3] >>> (7 - (at & 7))) & 1) === 1;
        at++;
      }
  }

  let best = base;
  let least = Infinity;
  MASKS.forEach((mask, i) => {
    const dark = base.map((row, y) => row.map((on, x) => (fixed[y][x] ? on : on !== mask(x, y))));
    format(i, (x, y, on) => (dark[y][x] = on));
    const score = penalty(dark);
    if (score < least) [best, least] = [dark, score];
  });
  return { size, version, level, dark: best, fixed };
}

/** Up to this version a code takes the strongest level even if it grows by a few modules. Beyond it, small prints suffer more from size than from damage. */
const STRONGEST_TO = 8;

/** The smallest code, from version `least` up, that still reads with 30% of it damaged, or 25% for a long text; `null` when the text is too long. */
export function qr(text: string, least = QR_SMALLEST): Qr | null {
  const bytes = [...new TextEncoder().encode(text)];
  let version = least;
  let level: QrLevel = "Q";
  let strong = least;
  while (strong < STRONGEST_TO && !fits(bytes.length, strong, "H")) strong++;
  while (version <= QR_LARGEST && !fits(bytes.length, version, "Q")) version++;
  if (version > QR_LARGEST) {
    [version, level] = [QR_LARGEST, "M"];
    if (!fits(bytes.length, version, level)) return null;
  } else if (fits(bytes.length, strong, "H")) [version, level] = [strong, "H"];
  else if (fits(bytes.length, version, "H")) level = "H";

  const bits: number[] = [];
  const put = (value: number, length: number) => {
    for (let i = length - 1; i >= 0; i--) bits.push((value >>> i) & 1);
  };
  put(4, 4);
  put(bytes.length, lengthBits(version));
  for (const byte of bytes) put(byte, 8);
  const whole = dataRoom(version, level) * 8;
  put(0, Math.min(4, whole - bits.length));
  put(0, (8 - (bits.length % 8)) % 8);
  for (let pad = 0xec; bits.length < whole; pad ^= 0xec ^ 0x11) put(pad, 8);
  const data = Array.from({ length: bits.length / 8 }, (_, i) => bits.slice(i * 8, i * 8 + 8).reduce((byte, bit) => (byte << 1) | bit, 0));
  return draw(version, level, interleave(data, version, level));
}
