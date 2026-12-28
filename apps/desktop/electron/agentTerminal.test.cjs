const test = require("node:test");
const assert = require("node:assert/strict");
const { isAllowedAgent, isAiCli, buildPromptArgs, startAgentSession, runAgentPrompt } = require("./agentTerminal.cjs");

test("agentTerminal allows only known agent CLIs and shells", () => {
  assert.equal(isAllowedAgent("claude"), true);
  assert.equal(isAllowedAgent("codex"), true);
  assert.equal(isAllowedAgent("opencode"), true);
  assert.equal(isAllowedAgent("gemini"), true);
  assert.equal(isAllowedAgent("powershell"), true);
  assert.equal(isAllowedAgent("cmd"), true);
  assert.equal(isAllowedAgent("bash"), true);
  assert.equal(isAllowedAgent("regedit.exe"), false);
  assert.equal(isAllowedAgent("wscript"), false);
  assert.throws(() => startAgentSession("regedit.exe", process.cwd(), () => {}, () => {}), /Unsupported agent/);
});

test("agentTerminal maps AI CLI prompts to non-interactive flags", () => {
  assert.equal(isAiCli("claude"), true);
  assert.equal(isAiCli("powershell"), false);
  assert.deepEqual(buildPromptArgs("claude", "hi"), ["-p", "hi"]);
  assert.deepEqual(buildPromptArgs("gemini", "hi"), ["-p", "hi"]);
  assert.deepEqual(buildPromptArgs("codex", "hi"), ["exec", "hi"]);
  assert.deepEqual(buildPromptArgs("opencode", "hi"), ["run", "hi"]);
  assert.equal(buildPromptArgs("powershell", "dir"), null);
  assert.throws(() => runAgentPrompt("powershell", "dir", process.cwd(), () => {}, () => {}), /Unsupported AI prompt/);
});
