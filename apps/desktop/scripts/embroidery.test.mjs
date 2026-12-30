// Embroidery stays in the frame: the welcome screen, the dividers, the loading veil and the empty states, never
// under code. Static checks on the sources and stylesheets, and the components rendered to markup.
// Run: node --test scripts/embroidery.test.mjs
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { rolldown } from "rolldown";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => readFileSync(join(root, p), "utf8");
const walk = (dir) => readdirSync(join(root, dir)).flatMap((n) => (statSync(join(root, dir, n)).isDirectory() ? walk(`${dir}/${n}`) : [`${dir}/${n}`]));
/** The names of the modules under src/stitch a source file imports. */
const stitchImports = (file) => [...read(file).matchAll(/from\s+"(?:\.\.?\/)+stitch\/(\w+)"/g)].map((m) => m[1]);
/** Comments out, so that a rule's selector is what is left before its brace. */
const rules = (css) => [...read(css).replace(/\/\*[\s\S]*?\*\//g, "").matchAll(/([^{}]+)\{([^{}]*)\}/g)].map((m) => ({ selector: m[1].trim(), body: m[2] }));

test("the views that hold code import no embroidery, or only the empty state", () => {
  for (const file of ["src/components/views/Listing.tsx", "src/components/views/HexView.tsx", "src/components/Console.tsx", "src/components/views/CallsView.tsx"]) assert.deepEqual(stitchImports(file), [], file);
  for (const file of ["DisassemblyView", "GraphView", "PseudocodeView"].map((n) => `src/components/views/${n}.tsx`)) assert.deepEqual(stitchImports(file), ["Empty"], file);
});

test("no code container carries a background image or a band", () => {
  const code = /\.(listing|lrow|pseudo|hex|gb|console)(?![a-z])/;
  const found = [];
  for (const file of walk("src/styles")) for (const r of rules(file)) if (code.test(r.selector) && /background-image|stitch/.test(r.body + r.selector)) found.push(`${file}: ${r.selector}`);
  assert.deepEqual(found, []);
});

test("the welcome screen, the workspace, the dialogs, the loading veil and the empty states are embroidered", () => {
  const uses = {
    "src/components/Welcome.tsx": "Divider",
    "src/components/Workspace.tsx": "Divider",
    "src/components/AboutDialog.tsx": "Divider",
    "src/components/PreferencesDialog.tsx": "Divider",
    "src/components/Sidebar.tsx": "Empty",
    "src/App.tsx": "Sewing",
  };
  for (const [file, name] of Object.entries(uses)) assert.ok(stitchImports(file).includes(name), `${file} lacks ${name}`);
  assert.match(read("src/App.tsx"), /<Sewing [^>]*loop/, "the loading veil sews while it loads");
  assert.doesNotMatch(read("src/App.tsx"), /spinner big/);
  assert.equal(read("src/components/Welcome.tsx").match(/<StitchDivider/g).length, 2, "under the header and above the footer");
});

test("a sewn square is still when the system or the preference asks for less motion", () => {
  const app = read("src/styles/app.css");
  const reduced = app.slice(app.indexOf("@media (prefers-reduced-motion: reduce)"));
  assert.match(reduced, /\.sewing \.sew-ring \{\s*animation: none !important;/);
  assert.match(read("src/styles/layout.css"), /html\[data-motion="reduce"\] \*,[\s\S]*?animation: none !important;/);
});

// The components, bundled and rendered to static markup.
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
          ? ["Empty.tsx", "Sewing.tsx", "Divider.tsx", "rings.ts", "weave.ts", "sha256.ts"].map((f) => `export * from ${src(f)};`).join("\n") +
            `\nexport { createElement } from "react";\nexport { renderToStaticMarkup } from "react-dom/server.edge";`
          : null,
    },
  ],
});
const { output } = await bundle.generate({ format: "esm" });
await bundle.close();
const S = await import(`data:text/javascript;base64,${Buffer.from(output[0].code).toString("base64")}`);
const render = (component, props, ...children) => S.renderToStaticMarkup(S.createElement(component, props, ...children));

test("every stitch of the square is sewn, in a ring of its own distance from the middle", () => {
  const square = S.weave(S.sha256("Terrako"));
  for (const thread of [1, 2]) {
    const paths = S.ringPaths(square, thread, false);
    assert.equal(paths.length, 16);
    const stitches = paths.flatMap((d, ring) => [...d.matchAll(/M(\d+) (\d+)h1/g)].map((m) => ({ x: Number(m[1]), y: Number(m[2]), ring })));
    assert.equal(stitches.length, square.flat().filter((v) => v === thread).length);
    for (const { x, y, ring } of stitches) assert.ok(square[y][x] === thread && Math.max(Math.abs(x - 15), Math.abs(y - 15)) === ring, `${x},${y}`);
  }
});

test("the sewing square, the empty state and the divider are hidden decoration in token colours", () => {
  const sewing = render(S.Sewing, { size: 62, loop: true });
  const empty = render(S.Empty, { small: true }, "Нічого <b>тут</b>");
  const band = render(S.StitchDivider, { className: "dialog-band" });
  for (const markup of [sewing, empty, band]) {
    assert.match(markup, /aria-hidden="true"/);
    assert.doesNotMatch(markup, /#[0-9a-f]{6}|role="img"/i);
  }
  assert.match(sewing, /class="stitch-square sewing loop stitch-dashes"/);
  assert.match(sewing, /animation-delay:600ms/);
  assert.match(empty, /class="empty small"/);
  assert.match(empty, /class="stitch-motif"/);
  assert.match(empty, /Нічого &lt;b&gt;тут&lt;\/b&gt;/, "the words are text");
  assert.match(band, /class="stitch-divider dialog-band"/);
});
