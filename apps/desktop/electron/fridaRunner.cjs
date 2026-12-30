/**
 * Frida call/file/network trace helper (Roadmap 6.2).
 * Generates a Frida hook script capturing API name, thread id, and safe string/pointer arguments,
 * and runs `frida -l <script>` with `windowsHide: true` only when allowed.
 */

const { execFile } = require("node:child_process");

function buildFridaTraceScript(apis = ["CreateFileW", "CreateFileA", "RegOpenKeyExW", "connect", "send", "recv", "CreateProcessW"]) {
  const safe = apis.filter((a) => /^[A-Za-z0-9_@]+$/.test(a)).slice(0, 32);
  return safe
    .map((api) => {
      const wide = api.endsWith("W");
      const readExpr = wide ? "args[0].isNull() ? '' : args[0].readUtf16String(120)" : "args[0].isNull() ? '' : args[0].readCString(120)";
      return `try { var p = Module.findExportByName(null, ${JSON.stringify(api)}); if (p) Interceptor.attach(p, { onEnter: function(args) { var s = ''; try { s = ${readExpr} || ''; } catch (_) {} console.log(JSON.stringify({ api: ${JSON.stringify(api)}, tid: Process.getCurrentThreadId(), arg0: String(args[0]), text: s })); } }); } catch (_) {}`;
    })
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
