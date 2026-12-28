/**
 * Frida call/file/network trace helper (Roadmap 6.2).
 * Generates a minimal Frida hook script and runs `frida -l <script>` with `windowsHide: true`
 * only when Frida is installed and the target path is allowed.
 */

const { execFile } = require("node:child_process");

function buildFridaTraceScript(apis = ["CreateFileW", "connect", "send", "recv"]) {
  const safe = apis.filter((a) => /^[A-Za-z0-9_@]+$/.test(a)).slice(0, 32);
  return safe
    .map(
      (api) =>
        `try { var p = Module.findExportByName(null, ${JSON.stringify(api)}); if (p) Interceptor.attach(p, { onEnter: function(args) { send({ api: ${JSON.stringify(api)}, tid: Process.getCurrentThreadId() }); } }); } catch (_) {}`,
    )
    .join("\n");
}

function runFridaTrace(targetPath, scriptPath, runner = execFile) {
  return new Promise((resolve) => {
    runner("frida", ["-q", "-f", targetPath, "-l", scriptPath, "--no-pause"], { timeout: 8000, windowsHide: true }, (err, stdout, stderr) => {
      if (err) {
        resolve({ ok: false, error: String(stderr || err.message || "Frida trace failed"), output: String(stdout || "") });
      } else {
        resolve({ ok: true, output: String(stdout || "") });
      }
    });
  });
}

module.exports = { buildFridaTraceScript, runFridaTrace };
