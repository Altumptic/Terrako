const test = require("node:test");
const assert = require("node:assert/strict");
const { buildFridaTraceScript, runFridaTrace } = require("./fridaRunner.cjs");

test("fridaRunner builds safe hook script and rejects non-identifier names", () => {
  const js = buildFridaTraceScript(["CreateFileW", "bad();alert(1)", "connect"]);
  assert.match(js, /CreateFileW/);
  assert.match(js, /connect/);
  assert.doesNotMatch(js, /alert\(1\)/);
});

test("fridaRunner invokes frida with windowsHide and returns output", async () => {
  let seenOpts = null;
  const fakeExec = (_cmd, _args, opts, cb) => {
    seenOpts = opts;
    cb(null, '{"api":"CreateFileW"}', "");
  };
  const res = await runFridaTrace("sample.exe", "trace.js", fakeExec);
  assert.equal(seenOpts.windowsHide, true);
  assert.equal(res.ok, true);
  assert.match(res.output, /CreateFileW/);
});
