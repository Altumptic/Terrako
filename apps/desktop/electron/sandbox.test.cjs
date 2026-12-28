const test = require("node:test");
const assert = require("node:assert/strict");
const { runInSandbox } = require("./sandbox.cjs");

test("sandbox.runInSandbox refuses when no sandbox is present", async () => {
  const prev = process.env.PARANOIA_SANDBOX_CMD;
  delete process.env.PARANOIA_SANDBOX_CMD;
  try {
    const res = await runInSandbox("C:\\samples\\test.exe", async () => ({
      git: false,
      jadx: false,
      ilspycmd: false,
      diec: false,
      frida: false,
      sandbox: false,
    }));
    assert.equal(res.ok, false);
    assert.equal(res.refused, true);
    assert.match(res.reason, /sandbox/i);
  } finally {
    if (prev !== undefined) process.env.PARANOIA_SANDBOX_CMD = prev;
  }
});
