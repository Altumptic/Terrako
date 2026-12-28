/**
 * Optional local-first Git helper for sharing knowledge-base / workspace exports.
 * Always uses `execFile("git", ..., { windowsHide: true })` (no shell, no popup windows).
 */

const { execFile } = require("node:child_process");

function runGit(dir, args) {
  return new Promise((resolve) => {
    execFile("git", args, { cwd: dir, timeout: 5000, windowsHide: true }, (err, stdout, stderr) => {
      if (err) {
        resolve({ ok: false, stdout: String(stdout || ""), stderr: String(stderr || err.message || "") });
      } else {
        resolve({ ok: true, stdout: String(stdout || ""), stderr: String(stderr || "") });
      }
    });
  });
}

async function gitStatus(dir) {
  const res = await runGit(dir, ["status", "--short"]);
  if (!res.ok) return { ok: false, available: !res.stderr.includes("ENOENT"), error: res.stderr.trim() };
  return { ok: true, available: true, changes: res.stdout.trim().split(/\r?\n/).filter(Boolean) };
}

module.exports = { runGit, gitStatus };
