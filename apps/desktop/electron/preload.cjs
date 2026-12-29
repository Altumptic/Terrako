// The only surface the renderer gets: a handful of explicit functions.

const { contextBridge, ipcRenderer, webFrame, webUtils } = require("electron");

contextBridge.exposeInMainWorld("paranoia", {
  setZoom: (factor) => {
    if (typeof factor === "number" && Number.isFinite(factor) && factor >= 0.5 && factor <= 2.5) {
      webFrame.setZoomFactor(factor);
    }
  },
  onLiveUpdated: (cb) => {
    const h = (_e, p) => cb(p);
    ipcRenderer.on("live:updated", h);
    return () => ipcRenderer.removeListener("live:updated", h);
  },
  trainingSamplePath: () => ipcRenderer.invoke("app:training-sample"),
  runExternalTool: (tool, filePath) => ipcRenderer.invoke("tools:run", tool, filePath),
  kbSync: {
    pickDir: () => ipcRenderer.invoke("kb:pickDir"),
    exportAll: (dir, extraFiles) => ipcRenderer.invoke("kb:export", dir, extraFiles),
    importAll: (dir, sha256) => ipcRenderer.invoke("kb:import", dir, sha256),
    gitInit: (dir) => ipcRenderer.invoke("git:init", dir),
    gitStatus: (dir) => ipcRenderer.invoke("git:statusDir", dir),
    gitCommit: (dir, message) => ipcRenderer.invoke("git:commit", dir, message),
    gitLog: (dir, limit) => ipcRenderer.invoke("git:log", dir, limit),
  },
  liveMcp: {
    status: () => ipcRenderer.invoke("liveMcp:status"),
    setEnabled: (enabled, allowWrites) => ipcRenderer.invoke("liveMcp:set", enabled, allowWrites),
  },
  engine: (req) => ipcRenderer.invoke("engine:request", req),
  openDialog: () => ipcRenderer.invoke("dialog:open"),
  pdbDialog: () => ipcRenderer.invoke("dialog:pdb"),
  svdDialog: () => ipcRenderer.invoke("dialog:svd"),
  info: () => ipcRenderer.invoke("app:info"),
  welcomeSeen: () => ipcRenderer.invoke("welcome:seen"),
  markWelcomeSeen: () => ipcRenderer.send("welcome:mark-seen"),
  checkForUpdates: () => ipcRenderer.invoke("update:check"),
  checkCves: (libs) => ipcRenderer.invoke("osv:check", libs),
  externalTools: () => ipcRenderer.invoke("tools:external"),
  gitPickStatus: () => ipcRenderer.invoke("git:pickStatus"),
  sandboxRun: (filePath) => ipcRenderer.invoke("sandbox:run", filePath),
  agentAllowed: (cmd) => ipcRenderer.invoke("agent:allowed", cmd),
  fridaTrace: (filePath, apis) => ipcRenderer.invoke("frida:trace", filePath, apis),
  agentTerm: {
    detect: () => ipcRenderer.invoke("agent:detect"),
    start: (cmd, cols, rows) => ipcRenderer.invoke("agent:start", cmd, cols, rows),
    prompt: (cmd, text) => ipcRenderer.invoke("agent:prompt", cmd, text),
    write: (text) => ipcRenderer.invoke("agent:write", text),
    resize: (cols, rows) => ipcRenderer.invoke("agent:resize", cols, rows),
    stop: () => ipcRenderer.invoke("agent:stop"),
    on: (cb) => {
      const hData = (_e, chunk) => cb("data", chunk);
      const hExit = (_e, code) => cb("exit", code);
      ipcRenderer.on("agent:data", hData);
      ipcRenderer.on("agent:exit", hExit);
      return () => {
        ipcRenderer.removeListener("agent:data", hData);
        ipcRenderer.removeListener("agent:exit", hExit);
      };
    },
  },
  // Known before the first paint, so the title bar can reserve room for the traffic lights.
  platform: process.platform,
  saveDialog: (name, filters) => ipcRenderer.invoke("dialog:save", name, filters),
  writeText: (p, text) => ipcRenderer.invoke("file:write-text", p, text),
  setTitleBar: (color, symbolColor) => ipcRenderer.send("app:titlebar", { color, symbolColor }),
  pathForFile: (file) => {
    try {
      const p = webUtils.getPathForFile(file) || null;
      // Only files dropped from disk have a path; let the main process open this one.
      if (p) ipcRenderer.send("path:allow", p);
      return p;
    } catch {
      return null;
    }
  },
  onOpenPath: (cb) => {
    const h = (_e, p) => cb(p);
    ipcRenderer.on("app:open-path", h);
    return () => ipcRenderer.removeListener("app:open-path", h);
  },
  python: {
    status: () => ipcRenderer.invoke("python:status"),
    run: (code, handle, cursor) => ipcRenderer.invoke("python:run", code, handle, cursor),
    stop: () => ipcRenderer.invoke("python:stop"),
    /** Output, exit, goto and refresh events from the running script. */
    on: (cb) => {
      const channels = ["python:output", "python:exit", "python:goto", "python:refresh"];
      const hs = channels.map((ch) => {
        const h = (_e, p) => cb(ch.slice(7), p);
        ipcRenderer.on(ch, h);
        return [ch, h];
      });
      return () => hs.forEach(([ch, h]) => ipcRenderer.removeListener(ch, h));
    },
  },
  ai: {
    get: () => ipcRenderer.invoke("ai:get"),
    set: (s) => ipcRenderer.invoke("ai:set", s),
    ask: (req) => ipcRenderer.invoke("ai:ask", req),
    cancel: () => ipcRenderer.invoke("ai:cancel"),
    models: () => ipcRenderer.invoke("ai:models"),
    test: () => ipcRenderer.invoke("ai:test"),
    ledger: () => ipcRenderer.invoke("ai:ledger"),
    clearLedger: (lang) => ipcRenderer.invoke("ai:ledgerClear", lang),
  },
  agent: {
    status: () => ipcRenderer.invoke("agent:status"),
  },
  plugins: {
    list: () => ipcRenderer.invoke("plugins:list"),
    folder: () => ipcRenderer.invoke("plugins:folder"),
    run: (id, commandId) => ipcRenderer.invoke("plugins:run", id, commandId),
    hook: (id, event, data) => ipcRenderer.invoke("plugins:hook", id, event, data),
  },
  onEngineRestarted: (cb) => {
    const h = (_e, r) => cb(r);
    ipcRenderer.on("engine:restarted", h);
    return () => ipcRenderer.removeListener("engine:restarted", h);
  },
});
