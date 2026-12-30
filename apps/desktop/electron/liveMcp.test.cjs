// Tests for the opt-in loopback live MCP bridge (electron/liveMcp.cjs).
// Run: node --test electron/liveMcp.test.cjs
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const http = require("node:http");

const { createLiveMcpServer } = require("./liveMcp.cjs");

function postJson(port, token, body) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(body);
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        path: "/mcp-bridge",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(data),
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode, json: JSON.parse(Buffer.concat(chunks).toString("utf8")) }));
      },
    );
    req.on("error", reject);
    req.write(data);
    req.end();
  });
}

test("liveMcp enforces bearer token, read-only mode, write allowlist, and cleans up live-app.json", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "terrako-livemcp-"));
  const writes = [];
  const srv = createLiveMcpServer({
    dataDir: dir,
    getState: () => ({ handle: 1, path: "C:\\sample.exe" }),
    applyWrite: async (method, args) => {
      writes.push({ method, args });
      return null;
    },
    onUpdated: () => {},
  });
  assert.equal(srv.status().enabled, false);

  const started = await srv.start({ writes: false });
  assert.equal(started.enabled, true);
  assert.ok(started.port > 0);
  const cfg = JSON.parse(fs.readFileSync(path.join(dir, "live-app.json"), "utf8"));
  assert.equal(cfg.port, started.port);

  // Missing token -> 401
  const unauth = await postJson(cfg.port, "", { op: "current" });
  assert.equal(unauth.status, 401);

  // Valid token read -> 200
  const cur = await postJson(cfg.port, cfg.token, { op: "current" });
  assert.equal(cur.status, 200);
  assert.equal(cur.json.value.path, "C:\\sample.exe");

  // Writes disabled -> 403
  const blocked = await postJson(cfg.port, cfg.token, { op: "write", args: { method: "rename", args: { va: 1, text: "foo" } } });
  assert.equal(blocked.status, 403);
  assert.equal(writes.length, 0);

  await srv.stop();
  assert.equal(fs.existsSync(path.join(dir, "live-app.json")), false);

  // With writes enabled: allowed write succeeds, disallowed method is rejected
  await srv.start({ writes: true });
  const cfg2 = JSON.parse(fs.readFileSync(path.join(dir, "live-app.json"), "utf8"));
  const okWrite = await postJson(cfg2.port, cfg2.token, { op: "write", args: { method: "rename", args: { va: 4096, text: "main" } } });
  assert.equal(okWrite.status, 200);
  assert.equal(writes.length, 1);

  const badMethod = await postJson(cfg2.port, cfg2.token, { op: "write", args: { method: "exec_shell", args: {} } });
  assert.equal(badMethod.status, 400);

  await srv.stop();
  fs.rmSync(dir, { recursive: true, force: true });
});
