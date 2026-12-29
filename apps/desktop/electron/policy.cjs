// Security rules for the main process, kept free of Electron so they can be unit-tested
// (policy.test.cjs). main.cjs applies them to every IPC request.

const path = require("node:path");

const APP_SCHEME = "app";
const APP_HOST = "terrako";
const APP_ORIGIN = `${APP_SCHEME}://${APP_HOST}`;
const APP_PAGE_URL = `${APP_ORIGIN}/index.html`;

const ASSET_MIMES = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".wasm": "application/wasm",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
  ".ttf": "font/ttf",
  ".json": "application/json; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
});

/** The URL of the packaged page, without hash or query. */
function appUrl() {
  return APP_PAGE_URL;
}

/**
 * Resolves a custom `app://terrako/...` request strictly inside `distDir`.
 * Refuses traversal, backslashes, NUL bytes, other hosts, and unknown file types.
 */
function resolveAppAsset(requestUrl, distDir) {
  if (typeof requestUrl !== "string") return null;
  if (/(?:^|[\\/])\.\.(?:[\\/]|$)|%2e%2e|%5c|\\|\0/i.test(requestUrl)) return null;
  let u;
  try {
    u = new URL(requestUrl);
  } catch {
    return null;
  }
  if (u.protocol !== `${APP_SCHEME}:` || u.hostname !== APP_HOST) return null;
  let pathname;
  try {
    pathname = decodeURIComponent(u.pathname);
  } catch {
    return null;
  }
  if (pathname.includes("\0") || pathname.includes("\\")) return null;
  const rel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
  if (!rel || rel.split("/").some((seg) => seg === "" || seg === "." || seg === "..")) return null;
  const root = path.resolve(distDir);
  const filePath = path.resolve(root, rel);
  const prefix = root.endsWith(path.sep) ? root : root + path.sep;
  if (!filePath.startsWith(prefix)) return null;
  const mime = ASSET_MIMES[path.extname(filePath).toLowerCase()];
  if (!mime) return null;
  return { filePath, mime };
}

/** Whether `url` is the app's own page (any hash or query), and nothing else on disk. */
function isAppPage(url, app) {
  if (typeof url !== "string") return false;
  const bare = url.split("#")[0].split("?")[0];
  return bare === app;
}

/** Links the app may hand to the system browser. Everything else is dropped. */
const EXTERNAL_HOSTS = new Set(["github.com", "altumptic.com", "www.altumptic.com", "reverseapi.dev", "bloodbrowser.context.dev"]);

function externalAllowed(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  return u.protocol === "https:" && !u.username && !u.password && EXTERNAL_HOSTS.has(u.hostname);
}

/** Store methods the page may call. `recent_add` is checked separately (see recentAddAllowed). */
const STORE_METHODS = new Set(["annotations_get", "annotations_set", "recent_list", "recent_add", "recent_remove"]);

// Function knowledge base. Export and import take file paths and stay in the CLI.
const MEMORY_METHODS = new Set(["stats", "learn", "recall", "forget"]);

function memoryMethodAllowed(method) {
  return typeof method === "string" && MEMORY_METHODS.has(method);
}

function storeMethodAllowed(method) {
  return typeof method === "string" && STORE_METHODS.has(method);
}

/**
 * The recent-files list also works as an allow-list (files opened before can be opened again),
 * so the page may only add a path the user really opened in this session.
 */
function recentAddAllowed(args, isAllowed) {
  const p = args && typeof args === "object" && args.entry && typeof args.entry === "object" ? args.entry.path : undefined;
  // Entries without a path (files opened from bytes in the browser build) add nothing to the allow-list.
  if (p === undefined || p === null || p === "") return true;
  return typeof p === "string" && isAllowed(p);
}

/**
 * Whether `BrowserWindow.setTitleBarOverlay` exists. It is documented for Windows and Linux
 * only: on macOS the method is missing, and calling it throws inside the IPC handler, which
 * Electron reports as "A JavaScript error occurred in the main process" on every theme change.
 */
function titleBarOverlaySupported(platform) {
  return platform === "win32" || platform === "linux";
}

/** The window and title-bar colours before any theme was applied: --bg-window and --text-2 of the light and dark themes. */
const WINDOW_COLORS = Object.freeze({
  light: Object.freeze({ color: "#e9e0cb", symbolColor: "#3d403b" }),
  dark: Object.freeze({ color: "#161917", symbolColor: "#a9aca4" }),
});

/** The window colours the page may set: two #rrggbb strings. Returns the cleaned pair, or null when anything is off. */
function windowColors(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const hex = (v) => typeof v === "string" && /^#[0-9a-f]{6}$/i.test(v);
  if (!hex(value.color) || !hex(value.symbolColor)) return null;
  return { color: value.color, symbolColor: value.symbolColor };
}

/** The saved window colours (window-colors.json). The file is read back as untrusted: small, JSON, two colours, else null. */
function parseWindowColors(text) {
  if (typeof text !== "string" || text.length > 200) return null;
  try {
    return windowColors(JSON.parse(text));
  } catch {
    return null;
  }
}

/** CPU names the engine accepts for a header-less image (paranoia_core::firmware::parse_arch). */
const RAW_ARCHES = new Set(["x86", "x86-64", "arm", "thumb", "arm64", "mips", "mips64", "ppc", "ppc64", "riscv32", "riscv64"]);

/**
 * The options the page may pass to open a firmware or raw image: a known CPU name, a base and an
 * entry that are plain non-negative integers, and a byte-order flag. Returns the cleaned object
 * (nothing else gets through) or null when anything is off.
 */
function rawOptions(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const addr = (v) => v === undefined || v === null || (Number.isSafeInteger(v) && v >= 0);
  if (typeof raw.arch !== "string" || !RAW_ARCHES.has(raw.arch)) return null;
  if (!addr(raw.base) || !addr(raw.entry)) return null;
  if (raw.big_endian !== undefined && raw.big_endian !== null && typeof raw.big_endian !== "boolean") return null;
  const out = { arch: raw.arch };
  if (raw.base != null) out.base = raw.base;
  if (raw.entry != null) out.entry = raw.entry;
  if (raw.big_endian != null) out.big_endian = raw.big_endian;
  return out;
}

/**
 * A GDB server the page asks to connect to: a host name or address, a port, and plain options. Returns the
 * cleaned request (nothing else gets through) with `loopback` saying whether the server is on this computer,
 * or null when anything is off. The main process confirms with the user before the engine connects.
 */
function gdbTarget(args) {
  if (!args || typeof args !== "object" || Array.isArray(args)) return null;
  const host = args.host === undefined || args.host === null || args.host === "" ? "127.0.0.1" : args.host;
  if (typeof host !== "string" || host.length > 253 || !/^[A-Za-z0-9._-]+$/.test(host) || host.startsWith("-")) return null;
  if (!Number.isInteger(args.port) || args.port < 1 || args.port > 65535) return null;
  const addr = (v) => v === undefined || v === null || (Number.isSafeInteger(v) && v >= 0);
  if (!addr(args.base)) return null;
  const bps = args.breakpoints === undefined || args.breakpoints === null ? [] : args.breakpoints;
  if (!Array.isArray(bps) || bps.length > 1000 || !bps.every((b) => Number.isSafeInteger(b) && b >= 0)) return null;
  if (args.break_on_entry !== undefined && typeof args.break_on_entry !== "boolean") return null;
  const loopback = host === "localhost" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
  const out = { host, port: args.port, breakpoints: bps, loopback };
  if (args.base != null) out.base = args.base;
  if (args.break_on_entry !== undefined) out.break_on_entry = args.break_on_entry;
  return out;
}

/** Text shown in the native confirmation before the engine connects to a GDB server. */
function gdbDetail(t) {
  const where = t.loopback ? "on this computer" : "NOT on this computer: it is another machine on your network or the internet";
  return (
    `Server: ${t.host}:${t.port} (${where})\n\n` +
    "The server decides what runs and what Terrako can see of it. Terrako sends only debugger packets to this one address. " +
    (t.loopback ? "" : "Traffic to a remote server is not encrypted. ") +
    "Connect only to a server you started or trust."
  );
}

/** Text shown in the native confirmation before a debuggee starts. */
function debugDetail(file, cmdline) {
  const args = typeof cmdline === "string" && cmdline.trim() ? cmdline.trim().slice(0, 500) : "(none)";
  return (
    `Program: ${file ?? "unknown"}\nArguments: ${args}\n\n` +
    "Only debug files you trust, or do it inside a virtual machine. Malware will run with your user's permissions."
  );
}

module.exports = { APP_SCHEME, APP_HOST, APP_ORIGIN, APP_PAGE_URL, appUrl, resolveAppAsset, isAppPage, externalAllowed, storeMethodAllowed, memoryMethodAllowed, recentAddAllowed, titleBarOverlaySupported, debugDetail, rawOptions, RAW_ARCHES, gdbTarget, gdbDetail, WINDOW_COLORS, windowColors, parseWindowColors };
