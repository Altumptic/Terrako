/**
 * Read-only availability checks for optional external tools (`git`, `jadx`, `ilspycmd`, `diec`, `frida`)
 * and local sandbox runners (`bwrap`, `firejail`). Always uses `windowsHide: true` and `execFile` (no shell).
 */

const { execFile } = require("node:child_process");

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
  return {
    git,
    jadx,
    ilspycmd,
    diec,
    frida,
    sandbox: bwrap || firejail,
  };
}

module.exports = { detectExternalTools };
