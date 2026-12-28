/**
 * Sandbox guard for live sample execution (Roadmap 6.3).
 * Refuses to execute an analysed sample unless an isolated sandbox (`bwrap` or `firejail`,
 * or an explicit `PARANOIA_SANDBOX_CMD`) is available.
 */

const { execFile } = require("node:child_process");
const { detectExternalTools } = require("./externalTools.cjs");

async function runInSandbox(samplePath, probeFn = detectExternalTools) {
  if (typeof samplePath !== "string" || !samplePath.trim()) {
    return { ok: false, refused: true, reason: "Missing sample path." };
  }
  const custom = process.env.PARANOIA_SANDBOX_CMD?.trim();
  const tools = await probeFn();
  if (!custom && !tools.sandbox) {
    return {
      ok: false,
      refused: true,
      reason: "No isolated sandbox (bwrap / firejail) detected; refusing to run the sample.",
    };
  }
  const runner = custom || "bwrap";
  return new Promise((resolve) => {
    execFile(runner, ["--ro-bind", "/", "/", "--unshare-net", samplePath], { timeout: 5000, windowsHide: true }, (err, stdout, stderr) => {
      if (err) {
        resolve({ ok: false, refused: false, reason: String(stderr || err.message || "Sandbox execution failed") });
      } else {
        resolve({ ok: true, refused: false, stdout: String(stdout || "") });
      }
    });
  });
}

module.exports = { runInSandbox };
