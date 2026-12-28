// The one appearance store (src/appearance.ts): the theme and the preferences have one copy that every control
// reads and writes, and `revision` tells canvases to redraw. The module is bundled with rolldown and run with a
// fake window, document and localStorage. Run: node --test scripts/appearance.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { rolldown } from "rolldown";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => readFileSync(join(root, p), "utf8");

const bundle = await rolldown({
  input: join(root, "src/appearance.ts"),
  platform: "node",
  logLevel: "silent",
  plugins: [
    {
      // No Electron bridge here: the store must not need one.
      name: "no-desktop",
      resolveId: (id) => (id === "./engine/client" ? "\0client" : null),
      load: (id) => (id === "\0client" ? "export const desktop = null;" : null),
    },
  ],
});
const { output } = await bundle.generate({ format: "esm" });
await bundle.close();

let copy = 0;
/** A fresh run of the app's appearance module over `stored` localStorage contents. */
async function start(stored = {}) {
  const storage = new Map(Object.entries(stored));
  const attrs = new Map();
  const style = new Map();
  const listeners = {};
  const media = (query) => ({ matches: false, addEventListener: (_t, fn) => (listeners[query] = fn) });
  const queries = new Map();
  globalThis.localStorage = { getItem: (k) => storage.get(k) ?? null, setItem: (k, v) => void storage.set(k, String(v)), removeItem: (k) => void storage.delete(k) };
  globalThis.window = {
    matchMedia: (q) => {
      if (!queries.has(q)) queries.set(q, media(q));
      return queries.get(q);
    },
  };
  globalThis.document = {
    documentElement: {
      lang: "",
      setAttribute: (k, v) => void attrs.set(k, v),
      removeAttribute: (k) => void attrs.delete(k),
      style: { setProperty: (k, v) => void style.set(k, v) },
    },
  };
  globalThis.getComputedStyle = () => ({ getPropertyValue: () => "" });
  const module = await import(`data:text/javascript;base64,${Buffer.from(`${output[0].code}\n// ${++copy}`).toString("base64")}`);
  module.initAppearance();
  const state = () => module.useAppearance.getState();
  const saved = () => JSON.parse(storage.get("paranoia.prefs"));
  return { state, saved, attrs, style, storage, queries, listeners };
}

test("a language set in one place survives a change made in another", async () => {
  const app = await start({ "paranoia.prefs": JSON.stringify({ lang: "en" }) });
  app.state().setPrefs({ lang: "uk" }); // the settings menu
  app.state().setPrefs({ reduceMotion: true }); // the Preferences dialog, open the whole time
  assert.equal(app.state().prefs.lang, "uk");
  assert.equal(app.saved().lang, "uk");
  assert.equal(app.saved().reduceMotion, true);
  assert.equal(app.attrs.get("data-motion"), "reduce");
});

test("the theme is one value, saved and applied to the page", async () => {
  const app = await start();
  assert.equal(app.state().themePref, "system");
  app.state().setTheme("dark");
  assert.equal(app.state().themePref, "dark");
  assert.equal(app.storage.get("paranoia.theme"), "dark");
  assert.equal(app.attrs.get("data-theme"), "dark");
  app.state().setTheme("system");
  assert.equal(app.attrs.has("data-theme"), false);
});

test("revision goes up on every apply, including a change of the system's settings", async () => {
  const app = await start();
  const seen = [app.state().revision];
  app.state().setTheme("light");
  seen.push(app.state().revision);
  app.state().setPrefs({ scale: 1.15 });
  seen.push(app.state().revision);
  for (const query of ["(prefers-color-scheme: dark)", "(prefers-contrast: more)"]) {
    app.queries.get(query).matches = true;
    app.listeners[query]();
    seen.push(app.state().revision);
  }
  assert.ok(seen.every((n, i) => i === 0 || n > seen[i - 1]), seen.join(" "));
  assert.equal(app.attrs.get("data-contrast"), "high");
});

test("corrupt stored JSON gives the defaults", async () => {
  const app = await start({ "paranoia.prefs": "{not json", "paranoia.theme": "<script>" });
  const { prefs, themePref } = app.state();
  assert.equal(themePref, "system");
  assert.deepEqual([prefs.scale, prefs.reduceMotion, prefs.codeSize, prefs.highContrast, prefs.defaultTab, prefs.defaultPseudoMode, prefs.showBytesDefault], [1, false, 13, null, "overview", "cssa", false]);
});

test("the controls and the canvas use the store, not copies of their own", () => {
  const prefs = read("src/components/PreferencesDialog.tsx");
  assert.doesNotMatch(prefs, /useState<Prefs>|savePrefs/);
  assert.match(prefs, /useAppearance/);
  assert.doesNotMatch(read("src/components/MenuBar.tsx"), /readPrefs|savePrefs/);
  assert.match(read("src/components/NavBand.tsx"), /\[layout, cursor, revision\]/);
});

test("recent files format their size in the interface language", () => {
  const welcome = read("src/components/Welcome.tsx");
  assert.match(welcome, /useFormatSize\(\)/);
  assert.doesNotMatch(welcome, /replace\("\.", ","\)/);
});
