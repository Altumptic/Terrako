// Shortcuts on any keyboard layout (src/keys.ts), and the handlers that use it. Run: node --test scripts/keys.test.mjs
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { transformSync } from "rolldown/utils";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => readFileSync(join(root, p), "utf8");
const code = transformSync("keys.ts", read("src/keys.ts"), { lang: "ts" }).code;
const { keyOf } = await import("data:text/javascript;base64," + Buffer.from(code).toString("base64"));

const altGr = () => true;

test("the key meant, on the Ukrainian layout, with Caps Lock and on other Latin layouts", () => {
  const table = [
    // Ukrainian: the character is Cyrillic, the physical key decides.
    [{ key: "т", code: "KeyN" }, "n"],
    [{ key: "Т", code: "KeyN", shiftKey: true }, "n"],
    [{ key: "ч", code: "KeyX" }, "x"],
    [{ key: "с", code: "KeyC" }, "c"],
    [{ key: "л", code: "KeyK", ctrlKey: true }, "k"],
    [{ key: "щ", code: "KeyO", ctrlKey: true }, "o"],
    [{ key: "ь", code: "KeyM", altKey: true }, "m"],
    [{ key: "ж", code: "Semicolon" }, ";"],
    [{ key: "1", code: "Digit1" }, "1"],
    [{ key: "№", code: "Digit3", shiftKey: true }, "№"],
    [{ key: "№", code: "Digit3", shiftKey: true, ctrlKey: true }, "3"],
    // Caps Lock and Shift.
    [{ key: "B", code: "KeyB", ctrlKey: true }, "b"],
    [{ key: "J", code: "KeyJ", ctrlKey: true }, "j"],
    // Latin layouts keep their own letters: the Dvorak E sits where QWERTY has D; AZERTY digits need Shift.
    [{ key: "e", code: "KeyD" }, "e"],
    [{ key: "a", code: "KeyQ" }, "a"],
    [{ key: "1", code: "Digit1", shiftKey: true }, "1"],
    [{ key: ":", code: "Semicolon", shiftKey: true }, ":"],
    [{ key: "+", code: "Equal", shiftKey: true }, "+"],
    // macOS Option.
    [{ key: "∫", code: "KeyB", altKey: true }, "b"],
    [{ key: "Dead", code: "KeyN", altKey: true }, "n"],
    // Named keys and Space pass through.
    [{ key: "Escape", code: "Escape" }, "Escape"],
    [{ key: "ArrowLeft", code: "ArrowLeft", altKey: true }, "ArrowLeft"],
    [{ key: "F5", code: "F5" }, "F5"],
    [{ key: "Tab", code: "Tab" }, "Tab"],
    [{ key: " ", code: "Space" }, " "],
    [{ key: "Dead", code: "Backquote" }, "Dead"],
    // AltGr types text («ґ»): it is not a shortcut of the key under it.
    [{ key: "ґ", code: "KeyU", ctrlKey: true, altKey: true, getModifierState: altGr }, "ґ"],
    // No physical key known.
    [{ key: "т" }, "т"],
  ];
  for (const [event, want] of table) assert.equal(keyOf(event), want, JSON.stringify(event));
  // Autofill's "keydown" has no key: every window listener runs keyOf on it, so it must not throw.
  assert.equal(keyOf({}), "");
});

const handlers = ["src/App.tsx", ...readdirSync(join(root, "src/components/views")).map((f) => `src/components/views/${f}`)];

test("no shortcut compares the typed character: every handler goes through keyOf", () => {
  const bad = [];
  for (const file of handlers) {
    read(file)
      .split("\n")
      .forEach((line, i) => {
        // e.key === "n" / ";", e.key.toLowerCase(), switch (e.key), [..].includes(e.key), Number(e.key)
        if (/\be\.key\s*[=!]==\s*["'][^"']["']|\be\.key\.to(Lower|Upper)Case|switch\s*\(\s*e\.key\b|includes\(e\.key\b/.test(line)) bad.push(`${file}:${i + 1}: ${line.trim()}`);
      });
  }
  assert.deepEqual(bad, []);
  for (const file of ["src/App.tsx", "src/components/views/DisassemblyView.tsx", "src/components/views/GraphView.tsx", "src/components/views/PseudocodeView.tsx"]) assert.match(read(file), /keyOf\(e\)/, file);
});

test("a Ctrl or Cmd combination does not also run the letter's command in a view", () => {
  for (const file of ["DisassemblyView", "GraphView", "PseudocodeView"]) {
    assert.match(read(`src/components/views/${file}.tsx`), /if \(\(e\.ctrlKey \|\| e\.metaKey\) && \/\^\[a-z[;:]*\]\$\/\.test\(key\)\) return;/, file);
  }
});

test("Ctrl+` is found by its physical key too (the Ukrainian layout types an apostrophe there)", () => {
  assert.match(read("src/App.tsx"), /mod && \(key === "`" \|\| e\.code === "Backquote"\)/);
});

test("a key a view has used does not also run the app's shortcut for it", () => {
  // Bytes: the digits of a patched byte are not the tab shortcuts 1-6, on any layout, and Cmd+C copies.
  const hexView = read("src/components/views/HexView.tsx");
  assert.match(hexView, /const key = keyOf\(e\);\s*if \(\/\^\[0-9a-f\]\$\/\.test\(key\) && !e\.ctrlKey && !e\.metaKey && !e\.altKey\) \{\s*e\.preventDefault\(\);[^}]*?e\.stopPropagation\(\);/);
  assert.doesNotMatch(hexView, /test\(e\.key\)|parseInt\(e\.key/);
  // C view: F5 goes to Code; without this the app's F5 brought the C view straight back.
  assert.match(read("src/components/views/PseudocodeView.tsx"), /key === "F5"\) \{\s*e\.preventDefault\(\);[^}]*?e\.stopPropagation\(\);/);
});
