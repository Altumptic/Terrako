const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const { gitStatus, gitLog } = require("./gitSync.cjs");

test("gitSync.gitStatus reports status and branch inside a git repository without throwing", async () => {
  const repoRoot = path.resolve(__dirname, "..", "..", "..");
  const res = await gitStatus(repoRoot);
  assert.equal(typeof res.ok, "boolean");
  assert.equal(typeof res.available, "boolean");
  if (res.ok) assert.equal(typeof res.branch, "string");
});

test("gitSync.gitLog returns recent commits inside a git repository without throwing", async () => {
  const repoRoot = path.resolve(__dirname, "..", "..", "..");
  const res = await gitLog(repoRoot, 3);
  assert.equal(typeof res.ok, "boolean");
  assert.ok(Array.isArray(res.commits));
});
