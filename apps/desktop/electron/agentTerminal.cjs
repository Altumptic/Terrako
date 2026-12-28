/**
 * Allowlisted agent CLI and local shell runner (`claude`, `codex`, `opencode`, `gemini`,
 * `powershell`, `cmd`, `bash`) for the in-app terminal. Uses `windowsHide: true` (no popup windows),
 * `shell: false`, and requires no native C++ addons.
 */

const { spawn } = require("node:child_process");

const AI_CLIS = new Set(["claude", "codex", "opencode", "gemini"]);
const SHELL_CLIS = new Set(["powershell", "cmd", "bash"]);
const ALLOWED_AGENTS = new Set([...AI_CLIS, ...SHELL_CLIS]);

function isAllowedAgent(cmd) {
  return typeof cmd === "string" && ALLOWED_AGENTS.has(cmd.trim());
}

function isAiCli(cmd) {
  return typeof cmd === "string" && AI_CLIS.has(cmd.trim());
}

function buildPromptArgs(cmd, prompt) {
  const c = String(cmd || "").trim();
  const p = String(prompt ?? "");
  if (c === "claude" || c === "gemini") return ["-p", p];
  if (c === "codex") return ["exec", p];
  if (c === "opencode") return ["run", p];
  return null;
}

function buildShellArgs(cmd) {
  const c = String(cmd || "").trim();
  if (c === "powershell") return ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "-"];
  if (c === "cmd") return ["/Q", "/K", "prompt $G"];
  if (c === "bash") return [];
  return [];
}

function resolveExecutable(cmd) {
  const c = String(cmd || "").trim();
  if (process.platform === "win32" && c === "powershell") return "powershell.exe";
  if (process.platform === "win32" && c === "cmd") return "cmd.exe";
  return c;
}

function startAgentSession(cmd, cwd, onData, onExit) {
  if (!isAllowedAgent(cmd)) {
    throw new Error(`Unsupported agent command: ${cmd}`);
  }
  const c = cmd.trim();
  const args = SHELL_CLIS.has(c) ? buildShellArgs(c) : [];
  const child = spawn(resolveExecutable(c), args, {
    cwd,
    windowsHide: true,
    shell: false,
    stdio: ["pipe", "pipe", "pipe"],
  });
  child.stdout?.on("data", (d) => onData(String(d)));
  child.stderr?.on("data", (d) => onData(String(d)));
  child.on("error", (err) => onData(`\n[error: ${err.message}]\n`));
  child.on("close", (code) => onExit(code ?? 0));
  return {
    write: (text) => child.stdin?.write(String(text)),
    stop: () => child.kill(),
  };
}

function runAgentPrompt(cmd, prompt, cwd, onData, onExit) {
  const c = String(cmd || "").trim();
  if (!isAiCli(c)) {
    throw new Error(`Unsupported AI prompt command: ${cmd}`);
  }
  const args = buildPromptArgs(c, prompt);
  const child = spawn(resolveExecutable(c), args, {
    cwd,
    windowsHide: true,
    shell: false,
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout?.on("data", (d) => onData(String(d)));
  child.stderr?.on("data", (d) => onData(String(d)));
  child.on("error", (err) => onData(`\n[error: ${err.message}]\n`));
  child.on("close", (code) => onExit(code ?? 0));
  return {
    write: () => false,
    stop: () => child.kill(),
  };
}

module.exports = {
  AI_CLIS,
  SHELL_CLIS,
  ALLOWED_AGENTS,
  isAllowedAgent,
  isAiCli,
  buildPromptArgs,
  buildShellArgs,
  startAgentSession,
  runAgentPrompt,
};
