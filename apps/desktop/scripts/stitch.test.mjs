// The embroidery core (src/stitch), ported from altumptic.com: its SHA-256, the square of a hash, the bands and the
// two components. The modules are bundled with rolldown; the components are rendered to static markup.
// Adapted from the website's tests/unit/stitch.test.mjs. Run: node --test scripts/stitch.test.mjs
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { rolldown } from "rolldown";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = (p) => JSON.stringify(join(root, "src/stitch", p).replaceAll("\\", "/"));

const bundle = await rolldown({
  input: "entry",
  platform: "node",
  logLevel: "silent",
  transform: { define: { "process.env.NODE_ENV": '"production"' }, jsx: "react-jsx" },
  plugins: [
    {
      name: "entry",
      resolveId: (id) => (id === "entry" ? "\0entry.tsx" : null),
      load: (id) =>
        id === "\0entry.tsx"
          ? ["sha256.ts", "weave.ts", "hash.ts", "text.ts", "patterns.ts", "band.ts", "StitchSquare.tsx", "StitchBand.tsx", "svg.ts", "FileSquare.tsx"].map((f) => `export * from ${src(f)};`).join("\n") +
            `\nexport { createElement } from "react";\nexport { renderToStaticMarkup } from "react-dom/server.edge";`
          : null,
    },
  ],
});
const { output } = await bundle.generate({ format: "esm" });
await bundle.close();
const S = await import(`data:text/javascript;base64,${Buffer.from(output[0].code).toString("base64")}`);

const node = (data) => createHash("sha256").update(data).digest("hex");
const squareOf = (word) => S.weave(S.sha256(word));
const render = (component, props) => S.renderToStaticMarkup(S.createElement(component, props));

test("SHA-256 matches Node's at every length from 0 to 200, and when cut into pieces", () => {
  for (let length = 0; length <= 200; length++) {
    const data = randomBytes(length);
    assert.equal(S.hex(new S.Sha256().update(data).digest()), node(data), `${length} bytes`);
  }
  const data = randomBytes(10_000);
  for (const size of [1, 63, 64, 65, 4096]) {
    const running = new S.Sha256();
    for (let at = 0; at < data.length; at += size) running.update(data.subarray(at, at + size));
    assert.equal(S.hex(running.digest()), node(data), `pieces of ${size}`);
  }
  assert.equal(S.hex(S.sha256("Львів · ALT-176")), node("Львів · ALT-176"));
});

test("the square is the same as on altumptic.com/stitch", () => {
  // SHA-256 of "Copy as text" of the square of each word, computed from the website's own weave.ts at d42010f.
  const golden = {
    Altumptic: "473b2e428f99995a99c2a94d6788da56d83b125ad0074cb6ef6c9ae22abd8f14",
    Terrako: "2d0234906f7247751cbbe13cdddbd6ddb004d502cf26241308da4988c25ad42b",
    Lviv: "aa2f51430a2ea8b82480a86a167112fddfcad14e175b2d35ab6e790964f2bdf7",
    "": "e6b14aff761338534e63e6c7afc9efa81680d66a223e09dc462f038c1a301899",
  };
  for (const [word, want] of Object.entries(golden)) assert.equal(node(S.asText(squareOf(word))), want, JSON.stringify(word));
});

test("a square is symmetric eight ways, and different hashes give different squares", () => {
  const seen = new Set(Array.from({ length: 300 }, (_, i) => S.asText(squareOf(`ALT-${i}`))));
  assert.equal(seen.size, 300);
  const square = squareOf("Lviv");
  assert.equal(square.length, S.SQUARE);
  for (const row of square) assert.deepEqual([...row].reverse(), row);
  assert.deepEqual([...square].reverse(), square);
  assert.deepEqual(
    square[0].map((_, x) => square.map((row) => row[x])),
    square,
  );
});

test("fromHex takes 64 hex characters and nothing else", () => {
  const h = node("x");
  assert.equal(S.hex(S.fromHex(h)), h);
  assert.equal(S.hex(S.fromHex(h.toUpperCase())), h);
  for (const bad of ["", h.slice(1), h + "0", "g".repeat(64), ` ${h.slice(1)}`, `${h}\n`, undefined, null, 42]) assert.throws(() => S.fromHex(bad), /SHA-256/, String(bad));
});

test("a band's tile is one whole period of its motif", () => {
  for (const [kind, period] of Object.entries(S.PERIOD)) {
    for (let y = 0; y < S.STITCH_ROWS[kind]; y++) for (let x = -period; x < period; x++) assert.equal(S.stitchAt(kind, x, y), S.stitchAt(kind, x + period, y), `${kind} ${x},${y}`);
    const stitches = [1, 2].map((thread) => S.tilePath(kind, thread).split("M").length - 1);
    assert.ok(stitches[0] > 0 && stitches[1] > 0, kind);
  }
});

test("the square is a named picture or hidden decoration, with dashes when small and crosses when large", () => {
  const hash = S.sha256("Terrako");
  const small = render(S.StitchSquare, { hash, size: 31 });
  assert.match(small, /aria-hidden="true"/);
  assert.match(small, /stitch-dashes/);
  assert.match(small, /viewBox="0 -0\.5 31 31"/);
  assert.doesNotMatch(small, /role="img"/);
  const large = render(S.StitchSquare, { hash, size: 160, label: "Відбиток <b>файлу</b>" });
  assert.match(large, /role="img"/);
  assert.match(large, /aria-label="Відбиток &lt;b&gt;файлу&lt;\/b&gt;"/);
  assert.match(large, /stitch-crosses/);
  assert.match(large, /viewBox="0 0 310 310"/);
  for (const markup of [small, large]) {
    assert.match(markup, /class="stitch-cloth"/);
    assert.match(markup, /class="stitch-one"/);
    assert.match(markup, /class="stitch-two"/);
    assert.doesNotMatch(markup, /style=|#[0-9a-f]{6}/i, "colours come from the tokens");
  }
});

test("a band is still, hidden decoration that takes its colours from the tokens", () => {
  const two = S.renderToStaticMarkup(S.createElement("div", null, S.createElement(S.StitchBand, { kind: "star" }), S.createElement(S.StitchBand, { kind: "wave", cell: 6 })));
  const ids = [...two.matchAll(/<pattern id="([\w-]+)"/g)].map((m) => m[1]);
  assert.equal(new Set(ids).size, 2, "each band has its own pattern");
  for (const id of ids) assert.ok(two.includes(`fill="url(#${id})"`), id);
  assert.equal(two.match(/aria-hidden="true"/g).length, 2);
  assert.match(two, /width="240" height="92"/); // star: 60 x 23 stitches of 4 px
  assert.match(two, /width="84" height="42"/); // wave: 14 x 7 stitches of 6 px
  assert.doesNotMatch(two, /canvas|style=|#[0-9a-f]{6}/i);
});

test("a file's saved signature is the square of its bytes' SHA-256, in the three brand colours", () => {
  // A file holding the eight bytes "Altumptic" hashes to the same square as the word on altumptic.com/stitch.
  const dir = mkdtempSync(join(tmpdir(), "sig-"));
  let hash;
  try {
    writeFileSync(join(dir, "fixture.bin"), "Altumptic");
    hash = node(readFileSync(join(dir, "fixture.bin")));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  assert.equal(node(S.asText(S.weave(S.fromHex(hash)))), "473b2e428f99995a99c2a94d6788da56d83b125ad0074cb6ef6c9ae22abd8f14");
  const svg = S.signatureSvg(hash);
  assert.equal(svg, S.signatureSvg(hash), "the same every time");
  assert.equal(svg, S.signatureSvg(hash.toUpperCase()));
  assert.deepEqual([...new Set(svg.match(/#[0-9a-f]{6}/g))].sort(), Object.values(S.BRAND_CLOTH).sort());
  for (const thread of [1, 2]) assert.ok(svg.includes(`d="${S.crosses(S.weave(S.fromHex(hash)), thread)}"`));
  assert.match(svg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" viewBox="-10 -10 330 330"/);
  assert.doesNotMatch(svg, /script|href|<image|onload/);
  for (const bad of ["", "abc", "<svg>", "g".repeat(64)]) assert.throws(() => S.signatureSvg(bad), /SHA-256/);
});

test("a file's square keeps the brand cloth on screen, and a broken stored hash draws nothing", () => {
  const css = readFileSync(join(root, "src/styles/app.css"), "utf8");
  const rule = /\.stitch-brand \{[^}]*\}/.exec(css)[0];
  for (const [name, value] of Object.entries(S.BRAND_CLOTH)) assert.ok(rule.includes(`--stitch-${name}: ${value};`), name);
  const good = render(S.FileSquare, { sha256: node("x"), size: 31 });
  assert.match(good, /^<span class="stitch-brand"><svg /);
  for (const bad of ["", "nonsense", undefined, null, 5]) assert.equal(render(S.FileSquare, { sha256: bad, size: 31 }), "", String(bad));
});

test("the fingerprint panel, the recent list and the comparison show the square of the file", () => {
  const use = (p) => readFileSync(join(root, p), "utf8");
  assert.match(use("src/components/Inspector.tsx"), /<FileSquare sha256=\{signed\}/);
  assert.match(use("src/components/Inspector.tsx"), /const signed = file\?\.sha256 \?\? info\.hashes\.sha256;/);
  assert.match(use("src/components/Welcome.tsx"), /<FileSquare sha256=\{r\.fileSha256 \?\? r\.sha256\}/);
  assert.match(use("src/components/CompareDialog.tsx"), /sha256: info\.source_sha256 \?\? info\.hashes\.sha256/);
  assert.match(use("src/store.ts"), /fileSha256: info\.source_sha256/);
});
