// The local profile (src/profile.ts): what a nickname may hold, what a broken store gives, and that the name stays on
// this computer. Run: node --test scripts/profile.test.mjs
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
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

const bundle = await rolldown({ input: join(root, "src/profile.ts"), platform: "node", logLevel: "silent", transform: { define: { "process.env.NODE_ENV": '"production"' } } });
const { output } = await bundle.generate({ format: "esm" });
await bundle.close();
const P = await import(`data:text/javascript;base64,${Buffer.from(output[0].code).toString("base64")}`);

test("a nickname is trimmed, NFC and free of control and reordering characters", () => {
  assert.equal(P.cleanNick("  Оксана  "), "Оксана");
  assert.equal(P.cleanNick("ab\u202ecd\u2066ef\u200f\u061c"), "abcdef", "no bidi overrides, isolates or marks");
  assert.equal(P.cleanNick("a\u0000b\tc\nd\u007fe\u0085f\u2028g"), "abcdefg");
  assert.equal(P.cleanNick("\u200b\ufeff "), "", "a name of invisible characters is none");
  assert.equal(P.cleanNick("и\u0306"), "й");
  assert.equal(P.cleanNick("x\ud800y\udc00"), "xy", "lone surrogates");
  assert.equal(P.cleanNick("👩‍💻"), "👩‍💻", "a joined emoji stays");
  for (const none of [undefined, null, 5, {}, ["a"]]) assert.equal(P.cleanNick(none), "");
});

test("a nickname is at most 32 code points", () => {
  assert.equal(P.NICK_MAX, 32);
  assert.equal(P.cleanNick("я".repeat(33)), "я".repeat(32));
  assert.equal(P.cleanNick("🧵".repeat(40)), "🧵".repeat(32), "a surrogate pair is one, and is not cut in half");
  assert.equal(P.cleanNick(`${"a".repeat(31)} b`), "a".repeat(31), "no space left at the end");
  assert.equal(Array.from(P.cleanNick("a".repeat(1e6))).length, 32);
});

test("the name is stored as given, an empty one removes it, and a broken store gives no profile", () => {
  P.useProfile.getState().setNick("  Lviv ");
  assert.equal(storage.get("paranoia.profile"), JSON.stringify({ v: 1, nick: "Lviv" }));
  assert.equal(P.useProfile.getState().nick, "Lviv");
  assert.equal(P.readNick(), "Lviv");
  P.useProfile.getState().setNick("   ");
  assert.equal(storage.has("paranoia.profile"), false);
  assert.equal(P.useProfile.getState().nick, "");
  for (const broken of ["{", "null", "7", '"Lviv"', '{"nick":"a"}', '{"v":2,"nick":"a"}', '{"v":1,"nick":{"a":1}}', "[1]"]) {
    storage.set("paranoia.profile", broken);
    assert.equal(P.readNick(), "", broken);
  }
  storage.set("paranoia.profile", JSON.stringify({ v: 1, nick: "a\u202eb".repeat(100) }));
  assert.equal(P.readNick(), "ab".repeat(16), "what is read back is cleaned too");
});

test("the nickname never leaves the profile: the assistant, the store and reports do not read it", () => {
  const walk = (dir) => readdirSync(join(root, dir)).flatMap((n) => (statSync(join(root, dir, n)).isDirectory() ? walk(`${dir}/${n}`) : [`${dir}/${n}`]));
  const users = [...walk("src"), ...walk("electron")].filter((f) => /\.(tsx?|cjs)$/.test(f) && /from\s+"[./]+\/profile"|require\("\.\/profile|paranoia\.profile/.test(read(f)));
  assert.deepEqual(users.sort(), ["src/components/ProfileBadge.tsx", "src/components/ProfileDialog.tsx", "src/components/WelcomeIntro.tsx", "src/profile.ts"]);
  assert.doesNotMatch(read("electron/ai.cjs"), /nick|profile\./i);
});

test("the profile is in the settings menu after Preferences, and its dialog blocks the workspace keys", () => {
  const menu = read("src/components/MenuBar.tsx");
  assert.ok(menu.indexOf('t("m.profile")') > menu.indexOf('t("m.prefs")'), "Preferences stays the first item");
  assert.match(read("src/App.tsx"), /st\.profileOpen \|\|/);
  assert.match(read("src/App.tsx"), /<ProfileDialog \/>/);
  for (const file of ["src/components/Welcome.tsx", "src/components/Workspace.tsx"]) assert.match(read(file), /<ProfileBadge/, file);
});
