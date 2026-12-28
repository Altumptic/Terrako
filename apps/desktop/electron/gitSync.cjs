/**
 * Optional local-first Git helper for sharing knowledge-base / workspace exports.
 * Always uses `execFile("git", ..., { windowsHide: true })` (no shell, no popup windows).
 */

const { execFile } = require("node:child_process");

function runGit(dir, args) {
  return new Promise((resolve) => {
    execFile("git", args, { cwd: dir, timeout: 8000, windowsHide: true }, (err, stdout, stderr) => {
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

async function gitInit(dir) {
  const res = await runGit(dir, ["init"]);
  if (!res.ok) return { ok: false, error: res.stderr.trim() || res.stdout.trim() };
  return { ok: true, output: res.stdout.trim() };
}

async function gitCommit(dir, message) {
  const msg = String(message || "Update Terrako knowledge base").trim().slice(0, 200) || "Update Terrako knowledge base";
  const add = await runGit(dir, ["add", "-A"]);
  if (!add.ok) return { ok: false, error: add.stderr.trim() || add.stdout.trim() };
  const com = await runGit(dir, ["commit", "-m", msg]);
  if (!com.ok) return { ok: false, error: (com.stderr.trim() || com.stdout.trim()) };
  return { ok: true, output: com.stdout.trim() };
}

module.exports = { runGit, gitStatus, gitInit, gitCommit };
