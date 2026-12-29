/**
 * Availability checks and bounded runners for optional external tools (`git`, `jadx`, `ilspycmd`,
 * `diec`, `frida`) and local sandbox runners (`bwrap`, `firejail`, Windows Sandbox).
 * Always uses `windowsHide: true` and `execFile` (no shell, no popup console windows).
 */

const { execFile } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const ALLOWED_TOOLS = new Set(["diec", "ilspycmd", "jadx"]);
const MAX_OUTPUT = 64 * 1024;
const WIN_SANDBOX_EXE = "C:\\Windows\\System32\\WindowsSandbox.exe";

function probe(cmd, args = ["--version"]) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: 2500, windowsHide: true }, (err) => {
      resolve(!err);
    });
  });
}

async function detectExternalTools() {
  const [git, jadx, ilspycmd, diec, frida, bwrap, firejail] = await Promise.all([
    probe("git", ["--version"]),
    probe("jadx", ["--version"]),
    probe("ilspycmd", ["--version"]),
    probe("diec", ["--version"]),
    probe("frida", ["--version"]),
    probe("bwrap", ["--version"]),
    probe("firejail", ["--version"]),
  ]);
  const winSandbox = process.platform === "win32" && fs.existsSync(WIN_SANDBOX_EXE);
  return {
    git,
    jadx,
    ilspycmd,
    diec,
    frida,
    bwrap,
    firejail,
    sandbox: bwrap || firejail || winSandbox,
    winSandbox,
  };
}

function listFilesPreview(dir, max = 40) {
  const out = [];
  const walk = (cur) => {
    if (out.length >= max) return;
    let items;
    try {
      items = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      return;
    }
    for (const item of items) {
      if (out.length >= max) break;
      const full = path.join(cur, item.name);
      if (item.isDirectory()) walk(full);
      else out.push(path.relative(dir, full));
    }
  };
  walk(dir);
  return out;
}

function runExternalTool(tool, filePath, runner = execFile) {
  if (!ALLOWED_TOOLS.has(tool)) {
    return Promise.resolve({ ok: false, error: `Unsupported tool: ${tool}` });
  }
  if (typeof filePath !== "string" || !filePath.trim()) {
    return Promise.resolve({ ok: false, error: "Missing file path." });
  }
  if (tool === "diec") {
    return new Promise((resolve) => {
      runner("diec", ["-j", filePath], { timeout: 15000, maxBuffer: 2 * 1024 * 1024, windowsHide: true }, (err, stdout, stderr) => {
        if (err) return resolve({ ok: false, error: String(stderr || err.message || "diec failed").slice(0, 2000) });
        resolve({ ok: true, tool, output: String(stdout || "").slice(0, MAX_OUTPUT) });
      });
    });
  }
  if (tool === "ilspycmd") {
    return new Promise((resolve) => {
      runner("ilspycmd", [filePath], { timeout: 25000, maxBuffer: 4 * 1024 * 1024, windowsHide: true }, (err, stdout, stderr) => {
        if (err) return resolve({ ok: false, error: String(stderr || err.message || "ilspycmd failed").slice(0, 2000) });
        resolve({ ok: true, tool, output: String(stdout || "").slice(0, MAX_OUTPUT) });
      });
    });
  }
  // jadx: decompile into a temp directory without resources and return a summary + first source file preview.
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "terrako-jadx-"));
  return new Promise((resolve) => {
    runner("jadx", ["-d", tmpOut, "--no-res", "--show-bad-code", filePath], { timeout: 45000, maxBuffer: 2 * 1024 * 1024, windowsHide: true }, (err, stdout, stderr) => {
      try {
        const files = listFilesPreview(tmpOut, 40);
        if (err && files.length === 0) {
          return resolve({ ok: false, error: String(stderr || err.message || "jadx failed").slice(0, 2000) });
        }
        let preview = "";
        const firstJava = files.find((f) => f.endsWith(".java"));
        if (firstJava) {
          try {
            preview = fs.readFileSync(path.join(tmpOut, firstJava), "utf8").slice(0, 16000);
          } catch {
            /* ignore */
          }
        }
        const summary = [
          `jadx output files (${files.length} shown):`,
          ...files.map((f) => `  ${f}`),
          stdout ? `\n${String(stdout).slice(0, 2000)}` : "",
          preview ? `\n--- ${firstJava} ---\n${preview}` : "",
        ].filter(Boolean).join("\n");
        resolve({ ok: true, tool, output: summary.slice(0, MAX_OUTPUT) });
      } finally {
        try { fs.rmSync(tmpOut, { recursive: true, force: true }); } catch { /* ignore */ }
      }
    });
  });
}

module.exports = { detectExternalTools, runExternalTool, ALLOWED_TOOLS, WIN_SANDBOX_EXE };
