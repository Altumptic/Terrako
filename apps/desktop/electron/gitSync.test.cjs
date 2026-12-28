const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const { gitStatus } = require("./gitSync.cjs");

test("gitSync.gitStatus reports status inside a git repository without throwing", async () => {
  const repoRoot = path.resolve(__dirname, "..", "..", "..");
  const res = await gitStatus(repoRoot);
  assert.equal(typeof res.ok, "boolean");
  assert.equal(typeof res.available, "boolean");
});
