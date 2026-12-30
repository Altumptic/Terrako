/**
 * Opt-in loopback-only live MCP bridge for the open Terrako desktop app (Roadmap 3.3).
 * Off by default. When enabled by the user, binds 127.0.0.1:0 with a random 32-byte bearer token
 * and writes `live-app.json` (mode 0o600) inside `dataDir`. Removes it cleanly on stop.
 */

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");

const MAX_BODY_BYTES = 128 * 1024;
const ALLOWED_WRITES = new Set(["rename", "setComment", "setVarName", "setPrototype", "setVarType"]);

function safeTokenEqual(header, token) {
  const expected = Buffer.from(`Bearer ${token}`, "utf8");
  const actual = Buffer.from(String(header || ""), "utf8");
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

function createLiveMcpServer({ dataDir, getState, applyWrite, onUpdated }) {
  let server = null;
  let port = 0;
  let token = "";
  let allowWrites = false;
  const cfgPath = () => path.join(dataDir, "live-app.json");

  const removeConfig = () => {
    try {
      if (fs.existsSync(cfgPath())) fs.unlinkSync(cfgPath());
    } catch {
      /* ignore */
    }
  };

  const stop = async () => {
    removeConfig();
    if (!server) return;
    const srv = server;
    server = null;
    port = 0;
    token = "";
    await new Promise((res) => srv.close(() => res()));
  };

  const start = async ({ writes = false } = {}) => {
    allowWrites = Boolean(writes);
    if (server) {
      return { enabled: true, port, allowWrites, configPath: cfgPath() };
    }
    token = crypto.randomBytes(32).toString("hex");
    server = http.createServer((req, res) => {
      const send = (code, obj) => {
        res.writeHead(code, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        res.end(JSON.stringify(obj));
      };
      if (req.method !== "POST" || req.url !== "/mcp-bridge") return send(404, { ok: false, error: "not found" });
      if (!safeTokenEqual(req.headers.authorization, token)) return send(401, { ok: false, error: "unauthorized" });

      let size = 0;
      const chunks = [];
      req.on("data", (c) => {
        size += c.length;
        if (size > MAX_BODY_BYTES) {
          send(413, { ok: false, error: "request too large" });
          req.destroy();
          return;
        }
        chunks.push(c);
      });
      req.on("end", async () => {
        if (res.writableEnded) return;
        let msg;
        try {
          msg = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        } catch {
          return send(400, { ok: false, error: "invalid JSON" });
        }
        try {
          if (msg.op === "current") {
            const st = getState();
            return send(200, { ok: true, value: st });
          }
          if (msg.op === "write") {
            if (!allowWrites) return send(403, { ok: false, error: "writes are disabled in the live bridge" });
            const method = String(msg.args?.method || "");
            if (!ALLOWED_WRITES.has(method)) return send(400, { ok: false, error: `disallowed write method: ${method}` });
            const value = await applyWrite(method, msg.args?.args ?? {});
            onUpdated?.({ method, count: 1 });
            return send(200, { ok: true, value });
          }
          if (msg.op === "batch") {
            if (!allowWrites) return send(403, { ok: false, error: "writes are disabled in the live bridge" });
            const ops = Array.isArray(msg.args?.ops) ? msg.args.ops.slice(0, 32) : [];
            let applied = 0;
            for (const item of ops) {
              const method = String(item?.method || "");
              if (!ALLOWED_WRITES.has(method)) continue;
              await applyWrite(method, item?.args ?? {});
              applied += 1;
            }
            if (applied > 0) onUpdated?.({ method: "batch", count: applied });
            return send(200, { ok: true, value: { applied } });
          }
          return send(400, { ok: false, error: "unknown op" });
        } catch (err) {
          return send(500, { ok: false, error: String(err?.message || err) });
        }
      });
    });

    await new Promise((res, rej) => {
      server.once("error", rej);
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address();
        port = addr && typeof addr === "object" ? addr.port : 0;
        res();
      });
    });

    fs.mkdirSync(dataDir, { recursive: true });
    fs.writeFileSync(cfgPath(), JSON.stringify({ port, token, allowWrites }), { encoding: "utf8", mode: 0o600 });
    return { enabled: true, port, allowWrites, configPath: cfgPath() };
  };

  const status = () => ({ enabled: Boolean(server), port, allowWrites, configPath: cfgPath() });

  return { start, stop, status };
}

module.exports = { createLiveMcpServer, ALLOWED_WRITES };
