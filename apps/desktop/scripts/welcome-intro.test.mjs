// The first-run welcome: when it shows, when it is still, what it holds before and after the scene, and that the
// screenshot and smoke scripts know about it. Run: node --test scripts/welcome-intro.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { rolldown } from "rolldown";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => readFileSync(join(root, p), "utf8");
const src = (p) => JSON.stringify(join(root, "src", p).replaceAll("\\", "/"));

const storage = new Map();
globalThis.localStorage = {
  getItem: (k) => storage.get(k) ?? null,
  setItem: (k, v) => void storage.set(k, String(v)),
  removeItem: (k) => void storage.delete(k),
};
let lessMotion = false;
globalThis.window = { matchMedia: () => ({ matches: lessMotion, addEventListener() {} }), addEventListener() {} };
globalThis.document = { documentElement: { dataset: {} } };

const bundle = await rolldown({
  input: "entry",
  platform: "node",
  logLevel: "silent",
  transform: { define: { "process.env.NODE_ENV": '"production"', __APP_VERSION__: '"0"' }, jsx: "react-jsx" },
  plugins: [
    {
      name: "entry",
      resolveId: (id) => (id === "entry" ? "\0entry.tsx" : null),
      load: (id) =>
        id === "\0entry.tsx"
          ? `export * from ${src("welcomeIntro.ts")};\nexport { WelcomeIntro } from ${src("components/WelcomeIntro.tsx")};\nexport { createElement } from "react";\nexport { renderToStaticMarkup } from "react-dom/server.edge";`
          : null,
    },
  ],
});
const { output } = await bundle.generate({ format: "esm", codeSplitting: false });
await bundle.close();
const W = await import(`data:text/javascript;base64,${Buffer.from(output[0].code).toString("base64")}`);
const render = () => W.renderToStaticMarkup(W.createElement(W.WelcomeIntro, { onOpen() {} }));

test("shown until closed, and never over a loading or open file", () => {
  const base = { seen: false, loading: false, hasSession: false };
  assert.equal(W.shouldShow(base), true);
  for (const change of [{ seen: true }, { loading: true }, { hasSession: true }]) assert.equal(W.shouldShow({ ...base, ...change }), false, JSON.stringify(change));
});

test("still when the system or the preference asks for less motion", () => {
  assert.equal(W.isStill({ media: false, attr: undefined }), false);
  assert.equal(W.isStill({ media: true, attr: undefined }), true);
  assert.equal(W.isStill({ media: false, attr: "reduce" }), true);
});

test("closing it is remembered, and it can be shown again", () => {
  assert.equal(W.useIntro.getState().seen, false, "a first start");
  W.useIntro.getState().close();
  assert.equal(storage.get("paranoia.welcome.seen"), "1");
  assert.equal(W.useIntro.getState().seen, true);
  W.useIntro.getState().replay();
  assert.equal(W.useIntro.getState().seen, false);
});

test("during the scene only Skip is offered; the finished picture offers language, name, theme and opening a file", () => {
  lessMotion = false;
  const moving = render();
  assert.match(moving, /class="intro"/);
  assert.equal(moving.match(/<button/g).length, 1, "Skip");
  assert.doesNotMatch(moving, /intro-card|role="dialog"|aria-modal/);

  lessMotion = true;
  const still = render();
  assert.match(still, /class="intro done"/);
  assert.match(still, /class="intro-card"/);
  assert.match(still, /id="intro-nick"/);
  assert.equal(still.match(/class="theme-card/g).length >= 7, true);
  assert.match(still, /class="btn primary"/);
  assert.equal(still.match(/btn primary/g).length, 1, "one action colour");
  assert.doesNotMatch(still, /disabled/, "nothing is offered that does nothing");
});

test("a click or a key finishes the scene, and a file ends the welcome", () => {
  const intro = read("src/components/WelcomeIntro.tsx");
  for (const event of ["keydown", "click"]) assert.match(intro, new RegExp(`addEventListener\\("${event}", finish\\)`));
  // A press that finished the scene moved Skip from under the pointer, so the first click on it did nothing.
  assert.doesNotMatch(intro, /addEventListener\("(pointerdown|mousedown|touchstart)"/);
  assert.doesNotMatch(intro, /preventDefault|stopPropagation/, "Ctrl+O and the menu still get their keys");
  assert.match(read("src/components/Welcome.tsx"), /if \(loading && !seen\) useIntro\.getState\(\)\.close\(\);/);
  assert.match(read("src/components/MenuBar.tsx"), /t\("m\.welcomeAgain"\)/);
});

test("the screenshot script skips it and the smoke test checks it", () => {
  assert.match(read("../../scripts/screenshots.mjs"), /paranoia\.welcome\.seen/);
  assert.match(read("../../scripts/smoke-app.mjs"), /\.intro/);
});
