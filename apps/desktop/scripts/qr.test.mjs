// The sewn QR code (src/stitch/sewnQr.ts) read back by a reader written apart from the code that draws it: jsQR.
// The picture that is read is the SVG itself, filled into pixels here, not the module matrix it was made from.
// Run: node --test scripts/qr.test.mjs
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { rolldown } from "rolldown";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = (p) => JSON.stringify(join(root, "src/stitch", p).replaceAll("\\", "/"));
// A test-only dependency (Apache-2.0, no dependencies of its own); require() so that NODE_PATH can point at it too.
const loaded = createRequire(import.meta.url)("jsqr");
const jsQR = loaded.default ?? loaded;

const bundle = await rolldown({
  input: "entry",
  platform: "node",
  logLevel: "silent",
  plugins: [
    {
      name: "entry",
      resolveId: (id) => (id === "entry" ? "\0entry.ts" : null),
      load: (id) => (id === "\0entry.ts" ? ["qr.ts", "sewnQr.ts", "reportArt.ts", "svg.ts", "hash.ts"].map((f) => `export * from ${src(f)};`).join("\n") : null),
    },
  ],
});
const { output } = await bundle.generate({ format: "esm" });
await bundle.close();
const Q = await import(`data:text/javascript;base64,${Buffer.from(output[0].code).toString("base64")}`);

const hashOf = (data) => createHash("sha256").update(data).digest("hex");

/** The outline of a path made of absolute M, H, V, L and Z. */
function outline(d) {
  const points = [];
  let x = 0;
  let y = 0;
  for (const [, command, args] of d.matchAll(/([MHVLZ])([^MHVLZ]*)/g)) {
    const n = args.match(/\d*\.?\d+/g)?.map(Number) ?? [];
    if (command === "M" || command === "L") [x, y] = n;
    else if (command === "H") [x] = n;
    else if (command === "V") [y] = n;
    else continue;
    points.push([x, y]);
  }
  return points;
}
function inside(points, x, y) {
  let odd = false;
  for (let i = 0, j = points.length - 1; i < points.length; j = i++) {
    const [ax, ay] = points[i];
    const [bx, by] = points[j];
    if (ay > y !== by > y && x < ((bx - ax) * (y - ay)) / (by - ay) + ax) odd = !odd;
  }
  return odd;
}
const rgb = (hex) => [1, 3, 5].map((at) => parseInt(hex.slice(at, at + 2), 16));

/** Fills the SVG of rowsToSvg into RGBA pixels, `per` pixels a stitch, four samples a pixel. */
function raster(svg, per) {
  const [width, height] = /viewBox="0 0 (\d+) (\d+)"/.exec(svg).slice(1).map((n) => Number(n) / 10);
  const cloth = rgb(/<rect [^>]*fill="(#[0-9a-f]{6})"/.exec(svg)[1]);
  const patterns = new Map([...svg.matchAll(/<pattern id="([\w-]+)" width="10" height="10"[^>]*><path fill="(#[0-9a-f]{6})" d="([^"]+)"\/>/g)].map((m) => [m[1], { colour: rgb(m[2]), points: outline(m[3]) }]));
  const stitches = new Array(width * height).fill(null);
  for (const [, id, d] of svg.matchAll(/<path fill="url\(#([\w-]+)\)" d="([^"]*)"\/>/g)) {
    for (const run of d.matchAll(/M(\d+) (\d+)h(\d+)v10h-(\d+)z/g)) {
      const [x, y, length] = run.slice(1, 4).map((n) => Number(n) / 10);
      for (let i = 0; i < length; i++) stitches[y * width + x + i] = patterns.get(id);
    }
  }
  // Every stitch has the same outline, so how much of each pixel of a stitch a cross covers is worked out once.
  const masks = new Map();
  const mask = (stitch) => {
    if (!masks.has(stitch))
      masks.set(
        stitch,
        Array.from({ length: per * per }, (_, i) => {
          const [px, py] = [i % per, Math.floor(i / per)];
          return [[0.25, 0.25], [0.75, 0.25], [0.25, 0.75], [0.75, 0.75]].filter(([dx, dy]) => inside(stitch.points, ((px + dx) / per) * 10, ((py + dy) / per) * 10)).length / 4;
        }),
      );
    return masks.get(stitch);
  };
  const [w, h] = [width * per, height * per];
  const data = new Uint8ClampedArray(w * h * 4);
  for (let py = 0; py < h; py++)
    for (let px = 0; px < w; px++) {
      const stitch = stitches[Math.floor(py / per) * width + Math.floor(px / per)];
      const cover = stitch ? mask(stitch)[(py % per) * per + (px % per)] : 0;
      data.set([...cloth.map((value, i) => value * (1 - cover) + (stitch?.colour[i] ?? 0) * cover), 255], (py * w + px) * 4);
    }
  return { data, w, h };
}
const read = (svg, per) => {
  const { data, w, h } = raster(svg, per);
  return jsQR(data, w, h, { inversionAttempts: "dontInvert" })?.data;
};

test("every motif reads back as exactly the text, small and large", () => {
  const hex = hashOf("Terrako");
  const text = `sha256:${hex}`;
  for (const motif of Q.MOTIFS) {
    const svg = Q.rowsToSvg(Q.sewQr(text, motif, Q.fromHex(hex)).rows, Q.WHITE_CLOTH, motif);
    for (const per of [3, 6]) assert.equal(read(svg, per), text, `${motif} at ${per} pixels a stitch`);
  }
});

test("the report's code of twenty files reads back, in the strongest level", () => {
  for (let i = 0; i < 20; i++) {
    const hex = hashOf(randomBytes(32));
    const { qr, signature } = Q.reportArtSvg(hex.toUpperCase());
    assert.equal(read(qr, i % 2 ? 6 : 3), `sha256:${hex}`, hex);
    assert.equal(signature, Q.signatureSvg(hex));
    assert.ok(qr.length < 128 * 1024, `${qr.length} bytes`);
  }
  assert.equal(Q.qr(`sha256:${hashOf("x")}`).level, "H");
});

test("a code with a patch torn out of its middle still reads", () => {
  const hex = hashOf("torn");
  const text = `sha256:${hex}`;
  const { rows, side } = Q.sewQr(text, "own", Q.fromHex(hex));
  const torn = rows.map((row, y) => row.map((thread, x) => (Math.abs(x - side / 2) < side * 0.13 && Math.abs(y - side / 2) < side * 0.13 ? 0 : thread)));
  assert.equal(read(Q.rowsToSvg(torn, Q.WHITE_CLOTH, "torn"), 4), text);
});

test("the cloth keeps four modules bare all round, and the own motif is the file's square, not the text's", () => {
  const hex = hashOf("file");
  const own = Q.sewQr(`sha256:${hex}`, "own", Q.fromHex(hex));
  own.rows.forEach((row, y) =>
    row.forEach((thread, x) => {
      if (Math.min(x, y, own.side - 1 - x, own.side - 1 - y) < Q.EDGE) assert.equal(thread, 0);
    }),
  );
  const other = Q.sewQr(`sha256:${hex}`, "own", Q.fromHex(hashOf("another file")));
  assert.notDeepEqual(other.rows, own.rows);
});

test("text too long for the code gives nothing, and a wrong hash is refused", () => {
  assert.ok(Q.qr("a".repeat(Q.QR_LONGEST)));
  assert.equal(Q.qr("a".repeat(Q.QR_LONGEST + 1)), null);
  assert.equal(Q.sewQr("a".repeat(Q.QR_LONGEST + 1), "star", Q.fromHex(hashOf("x"))), null);
  for (const bad of ["", "zz", `${hashOf("x")}"><script>`]) assert.throws(() => Q.reportArtSvg(bad), /SHA-256/);
});

test("the picture loads nothing and names nothing outside itself", () => {
  const { qr } = Q.reportArtSvg(hashOf("x"));
  assert.deepEqual(qr.match(/https?:\/\/[^"]*/g), ["http://www.w3.org/2000/svg"]);
  assert.doesNotMatch(qr, /script|href|<image|onload/);
});
