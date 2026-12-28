/**
 * Allowlisted agent CLI runner (`claude`, `codex`, `opencode`, `gemini`) for the in-app
 * terminal, pre-configured for Terrako's MCP server. Uses `windowsHide: true` (no popup windows)
 * and requires no native C++ addons.
 */

const { spawn } = require("node:child_process");

const ALLOWED_AGENTS = new Set(["claude", "codex", "opencode", "gemini"]);

function isAllowedAgent(cmd) {
  return typeof cmd === "string" && ALLOWED_AGENTS.has(cmd.trim());
}

function startAgentSession(cmd, cwd, onData, onExit) {
  if (!isAllowedAgent(cmd)) {
    throw new Error(`Unsupported agent command: ${cmd}`);
  }
  const child = spawn(cmd.trim(), [], {
    cwd,
    windowsHide: true,
    shell: false,
    stdio: ["pipe", "pipe", "pipe"],
  });
  child.stdout?.on("data", (d) => onData(String(d)));
  child.stderr?.on("data", (d) => onData(String(d)));
  child.on("close", (code) => onExit(code ?? 0));
  return {
    write: (text) => child.stdin?.write(String(text)),
    stop: () => child.kill(),
  };
}

module.exports = { ALLOWED_AGENTS, isAllowedAgent, startAgentSession };
