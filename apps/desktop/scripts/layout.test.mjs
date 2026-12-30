// The side panels (src/layout.ts): clamping, what is stored and read back, and the dividers in the workspace.
// Run: node --test scripts/layout.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { rolldown } from "rolldown";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => readFileSync(join(root, p), "utf8");

const storage = new Map();
globalThis.localStorage = {
  getItem: (k) => storage.get(k) ?? null,
  setItem: (k, v) => void storage.set(k, String(v)),
  removeItem: (k) => void storage.delete(k),
};
const styles = new Map();
globalThis.document = { documentElement: { style: { setProperty: (k, v) => void styles.set(k, v) } } };

const bundle = await rolldown({ input: join(root, "src/layout.ts"), platform: "node", logLevel: "silent", transform: { define: { "process.env.NODE_ENV": '"production"' } } });
const { output } = await bundle.generate({ format: "esm" });
await bundle.close();
const L = await import(`data:text/javascript;base64,${Buffer.from(output[0].code).toString("base64")}`);

const DEFAULTS = { left: 256, right: 300, sidebarOpen: true, inspectorOpen: true };

test("a width is a whole number within its limits; anything else is the default", () => {
  assert.equal(L.clampWidth("left", 100), 200);
  assert.equal(L.clampWidth("left", -5), 200);
  assert.equal(L.clampWidth("left", 1e12), 480);
  assert.equal(L.clampWidth("left", 300.4), 300);
  assert.equal(L.clampWidth("right", 100), 240);
  assert.equal(L.clampWidth("right", 9999), 520);
  for (const bad of [NaN, Infinity, -Infinity, "400", "", null, undefined, {}, [400], true]) {
    assert.equal(L.clampWidth("left", bad), 256, String(bad));
    assert.equal(L.clampWidth("right", bad), 300, String(bad));
  }
});

test("the layout is stored and read back, and a broken store gives the defaults", () => {
  assert.deepEqual(L.readLayout(), DEFAULTS);
  L.saveLayout({ left: 320, inspectorOpen: false });
  assert.deepEqual(L.readLayout(), { ...DEFAULTS, left: 320, inspectorOpen: false });
  L.saveLayout({ sidebarOpen: false });
  assert.deepEqual(L.readLayout(), { left: 320, right: 300, sidebarOpen: false, inspectorOpen: false }, "a change keeps the rest");
  for (const broken of ["{", "null", "7", '"x"', "[1,2]", '{"left":300}', '{"v":9,"left":300}']) {
    storage.set("paranoia.layout", broken);
    assert.deepEqual(L.readLayout(), DEFAULTS, broken);
  }
  storage.set("paranoia.layout", JSON.stringify({ v: 1, left: "480", right: 1e9, sidebarOpen: "no", inspectorOpen: 0 }));
  assert.deepEqual(L.readLayout(), { ...DEFAULTS, right: 520 });
});

test("resizing sets the widths on the page and remembers them; reset restores the default", () => {
  storage.clear();
  L.useLayout.getState().resize("left", 1000);
  assert.equal(L.useLayout.getState().left, 480);
  assert.equal(styles.get("--col-left-set"), "480px");
  assert.equal(L.readLayout().left, 480);
  L.useLayout.getState().resize("right", 241);
  assert.equal(styles.get("--col-right-set"), "241px");
  L.useLayout.getState().reset("left");
  assert.equal(styles.get("--col-left-set"), "256px");
  assert.equal(L.readLayout().right, 241);
});

test("the page starts with the stored widths and panels, and the workspace has a focusable divider for each", () => {
  assert.match(read("src/main.tsx"), /initLayout\(\)/);
  const store = read("src/store.ts");
  assert.match(store, /sidebarOpen: readLayout\(\)\.sidebarOpen/);
  assert.match(store, /inspectorOpen: readLayout\(\)\.inspectorOpen/);
  assert.match(store, /saveLayout\(\{ sidebarOpen: s\.sidebarOpen, inspectorOpen: s\.inspectorOpen \}\)/);
  const workspace = read("src/components/Workspace.tsx");
  for (const side of ["left", "right"]) assert.match(workspace, new RegExp(`<Splitter side="${side}" />`));
  const splitter = read("src/components/Splitter.tsx");
  for (const part of ['role="separator"', 'aria-orientation="vertical"', "aria-valuenow={width}", "tabIndex={0}", "onDoubleClick", "/ scale"]) assert.ok(splitter.includes(part), part);
  // A divider of a hidden or fixed column is not shown.
  const css = read("src/styles/layout.css");
  // Each divider is placed in its column with both grid lines given: with "grid-column: 1" it would sit at the far edge.
  assert.match(css, /\.splitter-left \{\s*grid-column: 1 \/ 2;/);
  assert.match(css, /\.splitter-right \{\s*grid-column: -2 \/ -1;/);
  assert.match(css, /\.insp,\s*\.splitter-right \{\s*display: none;/);
  assert.match(css, /\.splitter-left \{\s*display: none;/);
});

test("in a small window a divider moves from the width on screen, not from the wider one that was set", () => {
  // Set to 480, shown 360: a step narrower must be seen at once.
  assert.equal(L.widthFromShown(480, 360, 344), 344);
  // Asking for more than fits keeps what was set, for the larger window.
  assert.equal(L.widthFromShown(480, 360, 376), 480);
  assert.equal(L.widthFromShown(480, 360, 360), 480);
  // A panel shown as set moves both ways; a pixel of rounding under zoom does not freeze it.
  assert.equal(L.widthFromShown(256, 256, 272), 272);
  assert.equal(L.widthFromShown(256, 255, 271), 271);
  const splitter = read("src/components/Splitter.tsx");
  assert.match(splitter, /offsetWidth/);
  assert.match(splitter, /widthFromShown\(/);
  // Tab goes list, its divider, the panel, the divider of the right column, the right column.
  const workspace = read("src/components/Workspace.tsx");
  const at = ["<Sidebar />", '<Splitter side="left" />', "<Stage ", '<Splitter side="right" />', "<Inspector "].map((part) => workspace.indexOf(part));
  assert.ok(at.every((n, i) => n > 0 && (i === 0 || n > at[i - 1])), at.join(" "));
});
