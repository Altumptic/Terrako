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
  const selected = () => module.selectedCard(state().themePref, state().prefs);
  const cards = () => [...module.THEME_CARD_IDS];
  return { state, saved, selected, cards, attrs, style, storage, queries, listeners };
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
  app.state().pickTheme("dark");
  assert.equal(app.state().themePref, "dark");
  assert.equal(app.storage.get("paranoia.theme"), "dark");
  assert.equal(app.attrs.get("data-theme"), "dark");
  app.state().pickTheme("system");
  assert.equal(app.attrs.has("data-theme"), false);
});

test("revision goes up on every apply, including a change of the system's settings", async () => {
  const app = await start();
  const seen = [app.state().revision];
  app.state().pickTheme("system");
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

test("the picker's cards set theme and contrast together, and the matching card is selected", async () => {
  const app = await start({ "paranoia.prefs": JSON.stringify({ lang: "uk", scale: 1.15 }) });
  assert.equal(app.selected(), "system");
  const table = [
    // card, stored theme, data-theme, data-palette, data-contrast
    ["light", "light", "light", undefined, undefined],
    ["dark", "dark", "dark", undefined, undefined],
    ["hc-light", "light", "light", undefined, "high"],
    ["hc-dark", "dark", "dark", undefined, "high"],
    ["vyshyvanka", "vyshyvanka", "light", "vyshyvanka", undefined],
    ["vyshyvanka-night", "vyshyvanka-night", "dark", "vyshyvanka", undefined],
    ["system", "system", undefined, undefined, undefined],
  ];
  assert.deepEqual(app.cards().sort(), table.map((row) => row[0]).sort(), "System and six themes");
  for (const [card, stored, theme, palette, contrast] of table) {
    app.state().pickTheme(card);
    assert.equal(app.selected(), card);
    assert.equal(app.storage.get("paranoia.theme"), stored, card);
    assert.equal(app.attrs.get("data-theme"), theme, card);
    assert.equal(app.attrs.get("data-palette"), palette, card);
    assert.equal(app.attrs.get("data-contrast"), contrast, card);
  }
  assert.deepEqual([app.saved().lang, app.saved().scale], ["uk", 1.15], "the other preferences are kept");
});

test("a saved vyshyvanka theme comes back, and the system's contrast setting wins until a theme is picked", async () => {
  const app = await start({ "paranoia.theme": "vyshyvanka-night" });
  assert.equal(app.attrs.get("data-palette"), "vyshyvanka");
  assert.equal(app.attrs.get("data-theme"), "dark");
  assert.equal(app.selected(), "vyshyvanka-night");
  app.queries.get("(prefers-contrast: more)").matches = true;
  app.listeners["(prefers-contrast: more)"]();
  assert.equal(app.selected(), "hc-dark");
  app.state().pickTheme("vyshyvanka-night");
  assert.equal(app.selected(), "vyshyvanka-night");
  assert.equal(app.attrs.has("data-contrast"), false);
  app.state().pickTheme("system");
  assert.equal(app.selected(), "system");
  assert.equal(app.attrs.get("data-contrast"), "high");
});

test("Preferences and the settings menu offer the same themes, and the separate contrast switch is gone", () => {
  const prefs = read("src/components/PreferencesDialog.tsx");
  assert.match(prefs, /<ThemePicker /);
  assert.doesNotMatch(prefs, /pref-contrast/);
  assert.match(read("src/components/MenuBar.tsx"), /\.\.\.THEME_CARD_IDS\.map\(themeItem\)/);
});

test("keyboard focus shows on the chosen card: its ring is not the focus ring", () => {
  const css = read("src/styles/dialogs.css").replace(/\r/g, "");
  const chosen = css.indexOf("\n.theme-card.on {");
  const focus = css.indexOf("\n.theme-card:focus-visible {");
  // Both selectors weigh the same, so the focus rule has to come later to win.
  assert.ok(chosen > 0 && focus > chosen);
  const offset = (at) => /outline-offset: (-?\d+)px/.exec(css.slice(at, css.indexOf("}", at)))[1];
  assert.notEqual(offset(focus), offset(chosen));
});
