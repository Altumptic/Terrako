const test = require("node:test");
const assert = require("node:assert/strict");
const { runInSandbox, buildBwrapArgs, buildFirejailArgs } = require("./sandbox.cjs");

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

test("sandbox.buildBwrapArgs avoids binding root / and isolates namespaces", () => {
  const args = buildBwrapArgs("/tmp/sample.bin", (p) => p === "/usr" || p === "/lib");
  assert.ok(args.includes("--unshare-all"));
  assert.ok(args.includes("--die-with-parent"));
  assert.ok(!args.includes("/"), "must not ro-bind full /");
  assert.ok(args.includes("/usr"));
  assert.ok(args.includes("/lib"));
});

test("sandbox.runInSandbox selects firejail when bwrap is absent", async () => {
  const prev = process.env.PARANOIA_SANDBOX_CMD;
  delete process.env.PARANOIA_SANDBOX_CMD;
  let calledCmd = null;
  let calledArgs = null;
  try {
    const res = await runInSandbox(
      "/tmp/sample.bin",
      async () => ({ git: false, jadx: false, ilspycmd: false, diec: false, frida: false, bwrap: false, firejail: true, sandbox: true, winSandbox: false }),
      (cmd, args, _opts, cb) => {
        calledCmd = cmd;
        calledArgs = args;
        cb(null, "ok", "");
      },
    );
    assert.equal(res.ok, true);
    assert.equal(calledCmd, "firejail");
    assert.deepEqual(calledArgs, buildFirejailArgs("/tmp/sample.bin"));
    assert.ok(calledArgs.includes("--net=none"));
    assert.ok(calledArgs.includes("--private"));
  } finally {
    if (prev !== undefined) process.env.PARANOIA_SANDBOX_CMD = prev;
  }
});
