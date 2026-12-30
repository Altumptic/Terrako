/**
 * Sandbox guard for live sample execution (Roadmap 6.3).
 * Refuses to execute an analysed sample unless an isolated sandbox (`bwrap`, `firejail`,
 * Windows Sandbox, or an explicit `PARANOIA_SANDBOX_CMD`) is available.
 */

const { execFile } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { detectExternalTools, WIN_SANDBOX_EXE } = require("./externalTools.cjs");

function buildWsbConfig(samplePath) {
  const folder = path.dirname(path.resolve(samplePath));
  const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  return [
    "<Configuration>",
    "  <Networking>Disable</Networking>",
    "  <VGpu>Disable</VGpu>",
    "  <MappedFolders>",
    "    <MappedFolder>",
    `      <HostFolder>${esc(folder)}</HostFolder>`,
    "      <SandboxFolder>C:\\Users\\WDAGUtilityAccount\\Desktop\\sample</SandboxFolder>",
    "      <ReadOnly>true</ReadOnly>",
    "    </MappedFolder>",
    "  </MappedFolders>",
    "</Configuration>",
  ].join("\n");
}

function buildBwrapArgs(samplePath, existsFn = fs.existsSync) {
  const abs = path.resolve(samplePath);
  const args = ["--unshare-all", "--die-with-parent", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"];
  for (const sysDir of ["/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache", "/etc/alternatives"]) {
    if (existsFn(sysDir)) args.push("--ro-bind", sysDir, sysDir);
  }
  args.push("--ro-bind", abs, abs, abs);
  return args;
}

function buildFirejailArgs(samplePath) {
  const abs = path.resolve(samplePath);
  return ["--quiet", "--net=none", "--private", `--read-only=${abs}`, abs];
}

async function runInSandbox(samplePath, probeFn = detectExternalTools, execFn = execFile) {
  if (typeof samplePath !== "string" || !samplePath.trim()) {
    return { ok: false, refused: true, reason: "Missing sample path." };
  }
  const custom = process.env.PARANOIA_SANDBOX_CMD?.trim();
  const tools = await probeFn();
  if (!custom && !tools.sandbox) {
    return {
      ok: false,
      refused: true,
      reason: "No isolated sandbox (bwrap / firejail / Windows Sandbox) detected; refusing to run the sample.",
    };
  }
  if (!custom && tools.winSandbox) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "terrako-wsb-"));
    const wsbPath = path.join(tmpDir, "sample.wsb");
    fs.writeFileSync(wsbPath, buildWsbConfig(samplePath), "utf8");
    return new Promise((resolve) => {
      execFn(WIN_SANDBOX_EXE, [wsbPath], { timeout: 10000, windowsHide: true }, (err) => {
        if (err) {
          try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch { /* ignore */ }
          resolve({ ok: false, refused: false, reason: String(err.message || "Windows Sandbox failed to launch") });
        } else {
          resolve({ ok: true, refused: false, stdout: `Launched Windows Sandbox (network disabled, read-only) with ${wsbPath}` });
        }
      });
    });
  }
  if (!custom && !tools.bwrap && tools.firejail) {
    return new Promise((resolve) => {
      execFn("firejail", buildFirejailArgs(samplePath), { timeout: 5000, windowsHide: true }, (err, stdout, stderr) => {
        if (err) {
          resolve({ ok: false, refused: false, reason: String(stderr || err.message || "Firejail execution failed") });
        } else {
          resolve({ ok: true, refused: false, stdout: String(stdout || "") });
        }
      });
    });
  }
  const runner = custom || "bwrap";
  const args = custom ? [path.resolve(samplePath)] : buildBwrapArgs(samplePath);
  return new Promise((resolve) => {
    execFn(runner, args, { timeout: 5000, windowsHide: true }, (err, stdout, stderr) => {
      if (err) {
        resolve({ ok: false, refused: false, reason: String(stderr || err.message || "Sandbox execution failed") });
      } else {
        resolve({ ok: true, refused: false, stdout: String(stdout || "") });
      }
    });
  });
}

module.exports = { runInSandbox, buildWsbConfig, buildBwrapArgs, buildFirejailArgs };
