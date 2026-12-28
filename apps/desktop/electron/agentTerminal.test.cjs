const test = require("node:test");
const assert = require("node:assert/strict");
const { isAllowedAgent, startAgentSession } = require("./agentTerminal.cjs");

test("agentTerminal allows only known agent CLIs", () => {
  assert.equal(isAllowedAgent("claude"), true);
  assert.equal(isAllowedAgent("codex"), true);
  assert.equal(isAllowedAgent("cmd.exe"), false);
  assert.equal(isAllowedAgent("powershell"), false);
  assert.throws(() => startAgentSession("powershell", process.cwd(), () => {}, () => {}), /Unsupported agent/);
});
