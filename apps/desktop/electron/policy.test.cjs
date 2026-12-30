const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");

const policy = require("./policy.cjs");

const app = policy.appUrl();

test("only the app's own page is trusted", () => {
  assert.equal(app, "app://terrako/index.html");
  assert.ok(policy.isAppPage(app, app));
  assert.ok(policy.isAppPage(`${app}#/overview`, app));
  assert.ok(policy.isAppPage(`${app}?x=1`, app));
  // Another page on the same origin, another host, or a file:// page is not the app.
  assert.ok(!policy.isAppPage("app://terrako/other.html", app));
  assert.ok(!policy.isAppPage("app://evil/index.html", app));
  assert.ok(!policy.isAppPage("file:///app/dist/index.html", app));
  assert.ok(!policy.isAppPage("https://example.com/", app));
  assert.ok(!policy.isAppPage(undefined, app));
});

test("app:// asset resolver stays strictly inside dist and rejects traversal", () => {
  const dist = path.resolve("/app/dist");
  const idx = policy.resolveAppAsset("app://terrako/", dist);
  assert.equal(idx.filePath, path.join(dist, "index.html"));
  assert.match(idx.mime, /^text\/html/);
  const js = policy.resolveAppAsset("app://terrako/assets/index.js", dist);
  assert.equal(js.filePath, path.join(dist, "assets", "index.js"));
  assert.match(js.mime, /^text\/javascript/);
  const wasm = policy.resolveAppAsset("app://terrako/assets/paranoia.wasm", dist);
  assert.equal(wasm.mime, "application/wasm");
  for (const bad of [
    "app://evil/index.html",
    "https://terrako/index.html",
    "app://terrako/../package.json",
    "app://terrako/%2e%2e/package.json",
    "app://terrako/..\\package.json",
    "app://terrako/assets/foo.exe",
    "app://terrako/index.html%00.js",
    "not a url",
  ]) {
    assert.equal(policy.resolveAppAsset(bad, dist), null, bad);
  }
});

test("external links are limited to a few https hosts", () => {
  assert.ok(policy.externalAllowed("https://github.com/Altumptic/Terrako"));
  assert.ok(policy.externalAllowed("https://altumptic.com/security"));
  assert.ok(policy.externalAllowed("https://reverseapi.dev/"));
  assert.ok(policy.externalAllowed("https://bloodbrowser.context.dev/"));
  for (const u of [
    "http://github.com/",
    "https://github.com.evil.com/",
    "https://user:pw@github.com/",
    "file:///C:/Windows/System32/calc.exe",
    "ms-settings:",
    "javascript:alert(1)",
    "not a url",
  ]) {
    assert.ok(!policy.externalAllowed(u), u);
  }
});

test("the page may use a fixed set of store methods", () => {
  for (const m of ["annotations_get", "annotations_set", "recent_list", "recent_add", "recent_remove"]) assert.ok(policy.storeMethodAllowed(m));
  for (const m of ["", "drop_all", "__proto__", undefined, 42]) assert.ok(!policy.storeMethodAllowed(m));
});

test("the page gets a fixed set of knowledge-base methods", () => {
  for (const m of ["stats", "learn", "recall", "forget"]) assert.ok(policy.memoryMethodAllowed(m));
  for (const m of ["export", "import", "", "constructor", undefined, null]) assert.ok(!policy.memoryMethodAllowed(m));
});

test("recent_add cannot smuggle a path into the allow-list", () => {
  const opened = new Set(["c:\\samples\\a.exe"]);
  const isAllowed = (p) => opened.has(p.toLowerCase());
  assert.ok(policy.recentAddAllowed({ entry: { path: "C:\\Samples\\a.exe" } }, isAllowed));
  assert.ok(!policy.recentAddAllowed({ entry: { path: "C:\\Users\\me\\.ssh\\id_rsa" } }, isAllowed));
  assert.ok(!policy.recentAddAllowed({ entry: { path: 42 } }, isAllowed));
  // Browser-style entries without a path add nothing.
  assert.ok(policy.recentAddAllowed({ entry: { name: "x" } }, isAllowed));
});

test("the debug confirmation names the program and its arguments", () => {
  const d = policy.debugDetail("C:\\samples\\a.exe", "--wipe C:\\");
  assert.match(d, /Program: C:\\samples\\a\.exe/);
  assert.match(d, /Arguments: --wipe C:\\/);
  assert.match(policy.debugDetail(null, ""), /Arguments: \(none\)/);
});

test("the title-bar overlay is only updated where the method exists", () => {
  assert.ok(policy.titleBarOverlaySupported("win32"));
  assert.ok(policy.titleBarOverlaySupported("linux"));
  // macOS has no `setTitleBarOverlay`; calling it throws inside the IPC handler.
  for (const platform of ["darwin", "freebsd", undefined]) assert.ok(!policy.titleBarOverlaySupported(platform));
});

test("GDB server targets: a plain host and port, loopback told apart, nothing else passes", () => {
  const t = policy.gdbTarget({ host: "127.0.0.1", port: 1234, base: 0x400000, breakpoints: [16, 32], break_on_entry: true, extra: "x" });
  assert.deepEqual(t, { host: "127.0.0.1", port: 1234, breakpoints: [16, 32], loopback: true, base: 0x400000, break_on_entry: true });
  assert.equal(policy.gdbTarget({ port: 3333 }).host, "127.0.0.1");
  assert.ok(policy.gdbTarget({ host: "localhost", port: 1 }).loopback);
  assert.ok(!policy.gdbTarget({ host: "192.168.1.5", port: 1234 }).loopback);
  assert.ok(!policy.gdbTarget({ host: "10.0.0.1.evil.example", port: 1234 }).loopback);
  assert.ok(!policy.gdbTarget({ host: "127.evil.example", port: 1234 }).loopback);
  for (const bad of [null, [], {}, { port: 0 }, { port: 65536 }, { port: "1234" }, { host: "-oProxyCommand=x", port: 1 }, { host: "a b", port: 1 }, { host: "h/x", port: 1 }, { host: "x".repeat(300), port: 1 }, { port: 1, base: -1 }, { port: 1, breakpoints: "x" }, { port: 1, breakpoints: [1.5] }, { port: 1, break_on_entry: "yes" }]) {
    assert.equal(policy.gdbTarget(bad), null, JSON.stringify(bad));
  }
  assert.match(policy.gdbDetail(policy.gdbTarget({ host: "8.8.8.8", port: 1 })), /NOT on this computer.*not encrypted/s);
  assert.doesNotMatch(policy.gdbDetail(policy.gdbTarget({ host: "127.0.0.1", port: 1 })), /NOT on this computer/);
});

test("raw image options: a known CPU and plain integers only, nothing else passes", () => {
  assert.deepEqual(policy.rawOptions({ arch: "thumb", base: 0x08000000, entry: 0x08000101, big_endian: false, extra: "<script>" }), { arch: "thumb", base: 0x08000000, entry: 0x08000101, big_endian: false });
  assert.deepEqual(policy.rawOptions({ arch: "arm64" }), { arch: "arm64" });
  for (const bad of [null, undefined, [], "thumb", {}, { arch: "z80" }, { arch: "thumb", base: -1 }, { arch: "thumb", base: 1.5 }, { arch: "thumb", base: "0x1000" }, { arch: "thumb", entry: 2 ** 60 }, { arch: "thumb", big_endian: "yes" }, { arch: "__proto__" }]) {
    assert.equal(policy.rawOptions(bad), null, JSON.stringify(bad));
  }
  // Every CPU the page may name is one the engine knows.
  assert.ok(policy.RAW_ARCHES.has("riscv64") && policy.RAW_ARCHES.has("x86-64"));
});

test("saved window colours: two #rrggbb strings and nothing else", () => {
  const good = { color: "#161917", symbolColor: "#A9ACA4" };
  assert.deepEqual(policy.windowColors({ ...good, height: 1e9, extra: "<script>" }), good);
  assert.deepEqual(policy.parseWindowColors(JSON.stringify(good)), good);
  for (const bad of [null, undefined, [], "#161917", {}, { color: "#161917" }, { color: ["#161917"], symbolColor: "#161917" }, { color: "#161917", symbolColor: "red" }, { color: "#1619170", symbolColor: "#161917" }, { color: "#161917\n", symbolColor: "#161917" }]) {
    assert.equal(policy.windowColors(bad), null, JSON.stringify(bad));
  }
  for (const bad of [undefined, "", "{", "null", "[]", "1", `{"color":"#161917","symbolColor":"#161917","pad":"${"x".repeat(400)}"}`]) {
    assert.equal(policy.parseWindowColors(bad), null, String(bad).slice(0, 40));
  }
});

test("the colours used before a theme is applied are the tokens of the light and dark themes", () => {
  const css = require("node:fs").readFileSync(path.join(__dirname, "..", "src", "styles", "app.css"), "utf8");
  const token = (block, name) => new RegExp(`${name}: (#[0-9a-f]{6});`).exec(css.slice(css.indexOf(block)))[1];
  for (const [theme, block] of [["light", ":root {"], ["dark", ':root[data-theme="dark"] {']]) {
    assert.deepEqual(policy.WINDOW_COLORS[theme], { color: token(block, "--bg-window"), symbolColor: token(block, "--text-2") }, theme);
  }
  const main = require("node:fs").readFileSync(path.join(__dirname, "main.cjs"), "utf8");
  assert.doesNotMatch(main, /#[0-9a-f]{6}\b/i, "main.cjs takes its colours from policy.cjs");
});
