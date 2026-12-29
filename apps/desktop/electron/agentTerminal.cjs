/**
 * Allowlisted agent CLI and local shell runner (`claude`, `codex`, `opencode`, `gemini`,
 * `powershell`, `cmd`, `bash`) for the in-app terminal. Uses `windowsHide: true` (no popup windows),
 * `shell: false`, strips ANSI escape noise cleanly, and wires `--mcp-config` when live MCP is on.
 */

const { spawn } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const AI_CLIS = new Set(["claude", "codex", "opencode", "gemini"]);
const SHELL_CLIS = new Set(["powershell", "cmd", "bash"]);
const ALLOWED_AGENTS = new Set([...AI_CLIS, ...SHELL_CLIS]);

// eslint-disable-next-line no-control-regex
const ANSI_RE = /\x1B(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*\x07)/g;

function stripAnsi(s) {
  return String(s || "").replace(ANSI_RE, "");
}

function isAllowedAgent(cmd) {
  return typeof cmd === "string" && ALLOWED_AGENTS.has(cmd.trim());
}

function isAiCli(cmd) {
  return typeof cmd === "string" && AI_CLIS.has(cmd.trim());
}

function buildPromptArgs(cmd, prompt, opts = {}) {
  const c = String(cmd || "").trim();
  const raw = String(prompt ?? "");
  const p =
    opts.samplePath && !raw.includes(opts.samplePath) && c !== "claude"
      ? `[Open sample in Terrako: ${opts.samplePath}] ${raw}`
      : raw;
  const extra = [];
  if (c === "claude") {
    if (opts.continueSession) extra.push("--continue");
    if (opts.mcpConfigPath) extra.push("--mcp-config", opts.mcpConfigPath);
    return [...extra, "-p", p];
  }
  if (c === "gemini") return ["-p", p];
  if (c === "codex") return ["exec", p];
  if (c === "opencode") return ["run", p];
  return null;
}

function buildShellArgs(cmd) {
  const c = String(cmd || "").trim();
  if (c === "powershell") {
    return [
      "-NoLogo",
      "-NoProfile",
      "-NoExit",
      "-Command",
      "[Console]::InputEncoding=[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; function prompt { 'PS ' + (Get-Location) + '> ' }",
    ];
  }
  if (c === "cmd") return ["/Q", "/K", "chcp 65001 >nul && prompt $P$G"];
  if (c === "bash") return [];
  return [];
}

function findExeOnPath(names) {
  const dirs = String(process.env.PATH ?? "")
    .split(path.delimiter)
    .filter(Boolean);
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      try {
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) return candidate;
      } catch {
        /* ignore unreadable PATH entries */
      }
    }
  }
  return null;
}

function detectAvailableClis(paranoiaCliPath) {
  const isWin = process.platform === "win32";
  const check = (cmd) => {
    if (isWin && cmd === "powershell") return Boolean(findExeOnPath(["powershell.exe"]));
    if (isWin && cmd === "cmd") return Boolean(findExeOnPath(["cmd.exe"]));
    const names = isWin ? [`${cmd}.exe`, `${cmd}.cmd`, `${cmd}.ps1`] : [cmd];
    return Boolean(findExeOnPath(names));
  };
  const out = {};
  for (const cmd of ALLOWED_AGENTS) out[cmd] = check(cmd);
  out.paranoia = Boolean(paranoiaCliPath && fs.existsSync(paranoiaCliPath)) || check("paranoia");
  out.rea = check("rea");
  return out;
}

function buildChildEnv(opts = {}) {
  const env = { ...process.env };
  if (opts.cliDir) {
    env.PATH = `${opts.cliDir}${path.delimiter}${env.PATH ?? ""}`;
  }
  if (opts.samplePath) env.TERRAKO_SAMPLE = opts.samplePath;
  if (opts.liveMcp) env.TERRAKO_MCP_LIVE = "1";
  return env;
}

function resolveExecutable(cmd) {
  const c = String(cmd || "").trim();
  if (process.platform === "win32" && c === "powershell") return "powershell.exe";
  if (process.platform === "win32" && c === "cmd") return "cmd.exe";
  return c;
}

function startAgentSession(cmd, cwd, onData, onExit, opts = {}) {
  if (!isAllowedAgent(cmd)) {
    throw new Error(`Unsupported agent command: ${cmd}`);
  }
  const c = cmd.trim();
  const args = SHELL_CLIS.has(c) ? buildShellArgs(c) : [];
  const env = buildChildEnv(opts);
  const child = spawn(resolveExecutable(c), args, {
    cwd,
    env,
    windowsHide: true,
    shell: false,
    stdio: ["pipe", "pipe", "pipe"],
  });
  child.stdout?.on("data", (d) => onData(stripAnsi(d)));
  child.stderr?.on("data", (d) => onData(stripAnsi(d)));
  child.on("error", (err) => onData(`\n[error: ${err.message}]\n`));
  child.on("close", (code) => onExit(code ?? 0));
  return {
    write: (text) => child.stdin?.write(String(text)),
    stop: () => child.kill(),
  };
}

function runAgentPrompt(cmd, prompt, cwd, onData, onExit, opts = {}) {
  const c = String(cmd || "").trim();
  if (!isAiCli(c)) {
    throw new Error(`Unsupported AI prompt command: ${cmd}`);
  }
  const args = buildPromptArgs(c, prompt, opts);
  const env = buildChildEnv(opts);
  const child = spawn(resolveExecutable(c), args, {
    cwd,
    env,
    windowsHide: true,
    shell: false,
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout?.on("data", (d) => onData(stripAnsi(d)));
  child.stderr?.on("data", (d) => onData(stripAnsi(d)));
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
  stripAnsi,
  isAllowedAgent,
  isAiCli,
  buildPromptArgs,
  buildShellArgs,
  buildChildEnv,
  detectAvailableClis,
  startAgentSession,
  runAgentPrompt,
};
