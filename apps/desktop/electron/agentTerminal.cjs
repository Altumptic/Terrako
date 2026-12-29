/**
 * Allowlisted agent CLI and local shell runner (`claude`, `codex`, `opencode`, `gemini`,
 * `powershell`, `cmd`, `bash`) for the in-app terminal. Uses `paranoia-engine --pty`
 * (native ConPTY on Windows, POSIX PTY on Linux/macOS) for full interactive sessions,
 * `windowsHide: true` (no popup windows), `shell: false`, and wires `--mcp-config` when live MCP is on.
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

function buildShellArgs(cmd, interactivePty = false) {
  const c = String(cmd || "").trim();
  if (c === "powershell") {
    if (interactivePty) return ["-NoLogo", "-NoProfile"];
    return [
      "-NoLogo",
      "-NoProfile",
      "-NoExit",
      "-Command",
      "[Console]::InputEncoding=[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; function prompt { 'PS ' + (Get-Location) + '> ' }",
    ];
  }
  if (c === "cmd") return interactivePty ? ["/K", "chcp 65001 >nul"] : ["/Q", "/K", "chcp 65001 >nul && prompt $P$G"];
  if (c === "bash") return [];
  return [];
}

function buildInteractiveArgs(cmd, opts = {}) {
  const c = String(cmd || "").trim();
  if (SHELL_CLIS.has(c)) return buildShellArgs(c, true);
  if (c === "claude" && opts.mcpConfigPath) return ["--mcp-config", opts.mcpConfigPath];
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

function detectAvailableClis(terrakoCliPath) {
  const isWin = process.platform === "win32";
  const check = (cmd) => {
    if (isWin && cmd === "powershell") return Boolean(findExeOnPath(["powershell.exe"]));
    if (isWin && cmd === "cmd") return Boolean(findExeOnPath(["cmd.exe"]));
    const names = isWin ? [`${cmd}.exe`, `${cmd}.cmd`, `${cmd}.ps1`] : [cmd];
    return Boolean(findExeOnPath(names));
  };
  const out = {};
  for (const cmd of ALLOWED_AGENTS) out[cmd] = check(cmd);
  const foundCli = Boolean(terrakoCliPath && fs.existsSync(terrakoCliPath)) || check("terrako") || check("paranoia");
  out.terrako = foundCli;
  out.paranoia = foundCli;
  out.rea = check("rea");
  return out;
}

function buildChildEnv(opts = {}) {
  const env = { ...process.env, TERM: "xterm-256color", COLORTERM: "truecolor" };
  if (opts.cliDir) {
    env.PATH = `${opts.cliDir}${path.delimiter}${env.PATH ?? ""}`;
  }
  if (opts.samplePath) env.TERRAKO_SAMPLE = opts.samplePath;
  if (opts.liveMcp) env.TERRAKO_MCP_LIVE = "1";
  return env;
}

function resolveExecutable(cmd) {
  const c = String(cmd || "").trim();
  if (process.platform === "win32") {
    if (c === "powershell") return "powershell.exe";
    if (c === "cmd") return "cmd.exe";
    return findExeOnPath([`${c}.exe`, `${c}.cmd`, `${c}.bat`]) ?? c;
  }
  return c;
}

/**
 * Resolves the executable + arguments for ConPTY/Unix PTY launch.
 * On Windows, npm-installed agent CLIs are `.cmd` shims, which ConPTY launches via `cmd.exe /d /s /c`.
 */
function resolvePtyCommand(cmd, args) {
  const exe = resolveExecutable(cmd);
  if (process.platform === "win32" && /\.(cmd|bat)$/i.test(exe)) {
    return { program: "cmd.exe", args: ["/d", "/c", exe, ...args] };
  }
  return { program: exe, args };
}

function startAgentSession(cmd, cwd, onData, onExit, opts = {}) {
  if (!isAllowedAgent(cmd)) {
    throw new Error(`Unsupported agent command: ${cmd}`);
  }
  const c = cmd.trim();
  const env = buildChildEnv(opts);
  const cols = Number.isInteger(opts.cols) ? Math.max(20, Math.min(400, opts.cols)) : 96;
  const rows = Number.isInteger(opts.rows) ? Math.max(5, Math.min(200, opts.rows)) : 26;

  // Prefer real native PTY via `paranoia-engine --pty` (ConPTY on Windows, POSIX PTY on Unix).
  if (opts.ptyHelperPath && fs.existsSync(opts.ptyHelperPath)) {
    const target = resolvePtyCommand(c, buildInteractiveArgs(c, opts));
    const helperArgs = ["--pty", "--cols", String(cols), "--rows", String(rows), "--cwd", cwd, "--", target.program, ...target.args];
    const child = spawn(opts.ptyHelperPath, helperArgs, {
      cwd,
      env,
      windowsHide: true,
      shell: false,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let buf = "";
    let exited = false;
    const finish = (code) => {
      if (exited) return;
      exited = true;
      onExit(code ?? 0);
    };
    child.stdout?.on("data", (d) => {
      buf += d.toString("utf8");
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        try {
          const msg = JSON.parse(line);
          if (msg.ev === "data" && typeof msg.data === "string") onData(msg.data);
          else if (msg.ev === "error" && typeof msg.message === "string") onData(`\r\n[error: ${msg.message}]\r\n`);
          else if (msg.ev === "exit") finish(msg.code ?? 0);
        } catch {
          onData(line + "\r\n");
        }
      }
    });
    child.stderr?.on("data", (d) => onData(d.toString("utf8")));
    child.on("error", (err) => onData(`\r\n[error: ${err.message}]\r\n`));
    child.on("close", (code) => finish(code ?? 0));
    const sendCmd = (obj) => {
      try {
        if (child.stdin && !child.stdin.destroyed) {
          child.stdin.write(`${JSON.stringify(obj)}\n`);
          return true;
        }
      } catch {
        /* ignore closed pipe */
      }
      return false;
    };
    return {
      pty: true,
      write: (text) => sendCmd({ op: "input", data: String(text) }),
      resize: (c2, r2) => sendCmd({ op: "resize", cols: Math.max(20, Math.min(400, Number(c2) || 96)), rows: Math.max(5, Math.min(200, Number(r2) || 26)) }),
      stop: () => {
        sendCmd({ op: "kill" });
        setTimeout(() => {
          try { child.kill(); } catch { /* ignore */ }
        }, 250);
      },
    };
  }

  // Fallback pipe mode (used only when native helper is absent, e.g., unit tests).
  const args = SHELL_CLIS.has(c) ? buildShellArgs(c, false) : [];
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
    pty: false,
    write: (text) => Boolean(child.stdin?.write(String(text))),
    resize: () => false,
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
  const target = resolvePtyCommand(c, args);
  const child = spawn(target.program, target.args, {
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
    pty: false,
    write: () => false,
    resize: () => false,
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
  buildInteractiveArgs,
  resolvePtyCommand,
  buildChildEnv,
  detectAvailableClis,
  startAgentSession,
  runAgentPrompt,
};
