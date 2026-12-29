// Unit tests for the zero-dependency VT100/ANSI screen buffer (src/terminal/vt.ts).
import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { rolldown } from "rolldown";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const bundle = await rolldown({ input: join(root, "src/terminal/vt.ts"), platform: "node", logLevel: "silent" });
const { output } = await bundle.generate({ format: "esm" });
await bundle.close();
const VT = await import(`data:text/javascript;base64,${Buffer.from(output[0].code).toString("base64")}`);

test("TerminalBuffer handles ANSI SGR colours, cursor moves, erase, OSC titles and Ukrainian UTF-8", () => {
  const buf = new VT.TerminalBuffer(40, 10);
  buf.write("\x1b]0;Window Title\x07\x1b[1;32mПривіт\x1b[0m Terrako\r\nline2");
  assert.equal(buf.plainText(), "Привіт Terrako\nline2");
  const rendered = buf.renderLines();
  assert.equal(rendered[0].spans[0].text, "Привіт");
  assert.match(rendered[0].spans[0].cls, /vt-c2/);
  assert.match(rendered[0].spans[0].cls, /vt-bold/);

  // Alt-screen (used by claude / codex TUIs) preserves main screen on exit.
  buf.write("\x1b[?1049hALT SCREEN\x1b[?1049l");
  assert.equal(buf.plainText(), "Привіт Terrako\nline2");
});

test("keyToVt translates navigation and control keys to VT100 sequences", () => {
  const ev = (key, ctrlKey = false) => VT.keyToVt({ key, ctrlKey, altKey: false, metaKey: false });
  assert.equal(ev("Enter"), "\r");
  assert.equal(ev("Backspace"), "\x7f");
  assert.equal(ev("ArrowUp"), "\x1b[A");
  assert.equal(ev("c", true), "\x03");
  assert.equal(ev("l", true), "\x0c");
  assert.equal(ev("a"), "a");
});
