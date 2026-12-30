import { useEffect, useState } from "react";

import { CommandPalette } from "./components/CommandPalette";
import { EditDialog } from "./components/EditDialog";
import { SearchDialog } from "./components/SearchDialog";
import { AboutDialog } from "./components/AboutDialog";
import { PreferencesDialog } from "./components/PreferencesDialog";
import { ProfileDialog } from "./components/ProfileDialog";
import { ShortcutsDialog } from "./components/ShortcutsDialog";
import { LearnDialog } from "./components/LearnDialog";
import { AgentTerminalDialog } from "./components/AgentTerminalDialog";
import { GitSyncDialog } from "./components/GitSyncDialog";
import { SpotlightTour } from "./components/SpotlightTour";
import { BatchNameDialog } from "./components/BatchNameDialog";
import { RawOpenDialog } from "./components/RawOpenDialog";
import { UpdateDialog } from "./components/UpdateDialog";
import { AiSettingsDialog, AssistantDialog } from "./components/AssistantDialog";
import { AgentConnectDialog } from "./components/AgentConnectDialog";
import { LedgerDialog } from "./components/LedgerDialog";
import { CompareDialog } from "./components/CompareDialog";
import { MemoryDialog } from "./components/MemoryDialog";
import { ContextMenu } from "./components/ContextMenu";
import { XrefsDialog } from "./components/XrefsDialog";
import { Toasts } from "./components/Toasts";
import { Welcome } from "./components/Welcome";
import { Sewing } from "./stitch/Sewing";
import { Workspace } from "./components/Workspace";
import { desktop } from "./engine/client";
import { debug } from "./debug";
import { fromFile, pickFile } from "./files";
import { t, useT } from "./i18n";
import { keyOf } from "./keys";
import { effectiveKey, eventMatchesBinding } from "./shortcuts";
import { useAppearance } from "./appearance";
import { SCALES } from "./prefs";
import { useStore } from "./store";

/** The plugin command bound to this key press, if any: `[plugin id, command id]`. */
function pluginHotkey(e: KeyboardEvent, list: { id: string; commands: { id: string; key?: string | null }[] }[]): [string, string] | null {
  if (!(e.ctrlKey || e.metaKey || e.altKey) || e.repeat) return null;
  const k = keyOf(e).toUpperCase();
  if (!/^([A-Z0-9]|F([1-9]|1[0-2]))$/.test(k)) return null;
  const combo = [e.ctrlKey || e.metaKey ? "Ctrl" : null, e.altKey ? "Alt" : null, e.shiftKey ? "Shift" : null, k].filter(Boolean).join("+");
  for (const p of list) for (const c of p.commands) if (c.key === combo) return [p.id, c.id];
  return null;
}

export function App() {
  const tr = useT();
  const session = useStore((s) => s.session);
  const loading = useStore((s) => s.loading);
  const [dragging, setDragging] = useState(false);

  useEffect(() => {
    useStore.getState().loadRecent();
    useStore.getState().loadPlugins();
    if (!desktop) return;
    const offOpen = desktop.onOpenPath((path) => useStore.getState().open({ kind: "path", path }));
    const offRestart = desktop.onEngineRestarted(() => {
      // Sessions lived in the engine process; return to the start screen cleanly.
      useStore.setState({ session: null, info: null, stats: null, functions: [], cursor: null, loading: null });
      useStore.getState().toast(t("app.engineRestarted"), "error");
    });
    const offLive = desktop.onLiveUpdated(() => {
      void useStore.getState().refreshLive();
    });
    return () => {
      offOpen();
      offRestart();
      offLive();
    };
  }, []);

  // Drag & drop (desktop resolves dropped files to paths in fromFile).
  useEffect(() => {
    let depth = 0;
    const enter = (e: DragEvent) => {
      if (!e.dataTransfer?.types.includes("Files")) return;
      e.preventDefault();
      depth++;
      setDragging(true);
    };
    const over = (e: DragEvent) => e.preventDefault();
    const leave = () => {
      depth = Math.max(0, depth - 1);
      if (depth === 0) setDragging(false);
    };
    const drop = async (e: DragEvent) => {
      e.preventDefault();
      depth = 0;
      setDragging(false);
      const f = e.dataTransfer?.files[0];
      if (f) useStore.getState().open(await fromFile(f));
    };
    window.addEventListener("dragenter", enter);
    window.addEventListener("dragover", over);
    window.addEventListener("dragleave", leave);
    window.addEventListener("drop", drop);
    return () => {
      window.removeEventListener("dragenter", enter);
      window.removeEventListener("dragover", over);
      window.removeEventListener("dragleave", leave);
      window.removeEventListener("drop", drop);
    };
  }, []);

  // Global shortcuts. View-specific keys live in the views themselves.
  useEffect(() => {
    const onKey = async (e: KeyboardEvent) => {
      const st = useStore.getState();
      const mod = e.ctrlKey || e.metaKey;
      const key = keyOf(e);
      const typing = (e.target as HTMLElement)?.closest?.("input, textarea");
      const kb = useAppearance.getState().prefs.keybindings;
      if (eventMatchesBinding(e, effectiveKey("open", kb))) {
        e.preventDefault();
        const src = await pickFile();
        if (src) st.open(src);
      } else if (eventMatchesBinding(e, effectiveKey("palette", kb)) || (mod && key === "p")) {
        e.preventDefault();
        st.set("paletteOpen", !st.paletteOpen);
      // The key left of 1 types an apostrophe on the Ukrainian layout: Ctrl with it is still Ctrl+`.
      } else if ((!kb.console && mod && (key === "`" || e.code === "Backquote")) || eventMatchesBinding(e, effectiveKey("console", kb))) {
        e.preventDefault();
        st.set("consoleOpen", !st.consoleOpen);
      } else if (desktop && mod && !e.altKey && !e.shiftKey && key === "j") {
        e.preventDefault();
        st.set("agentTermOpen", !st.agentTermOpen);
      } else if (mod && !e.altKey && (key === "=" || key === "+" || e.code === "Equal" || e.code === "NumpadAdd")) {
        e.preventDefault();
        const cur = useAppearance.getState().prefs.scale;
        const idx = SCALES.findIndex((s) => s >= cur - 0.001);
        const next = SCALES[Math.min(SCALES.length - 1, Math.max(0, idx) + 1)];
        useAppearance.getState().setPrefs({ scale: next });
      } else if (mod && !e.altKey && (key === "-" || e.code === "Minus" || e.code === "NumpadSubtract")) {
        e.preventDefault();
        const cur = useAppearance.getState().prefs.scale;
        let idx = 0;
        for (let i = 0; i < SCALES.length; i++) if (SCALES[i] <= cur + 0.001) idx = i;
        const next = SCALES[Math.max(0, idx - 1)];
        useAppearance.getState().setPrefs({ scale: next });
      } else if (mod && !e.altKey && (key === "0" || e.code === "Digit0" || e.code === "Numpad0")) {
        e.preventDefault();
        useAppearance.getState().setPrefs({ scale: 1 });
      } else if ((e.target as HTMLElement)?.closest?.('[aria-modal="true"]')) {
        // Keys pressed inside a dialog belong to the dialog, not to the workspace behind it.
        return;
      } else if (!typing && !st.dialog && st.session && pluginHotkey(e, st.plugins.list)) {
        const [pid, cid] = pluginHotkey(e, st.plugins.list)!;
        e.preventDefault();
        void st.runPlugin(pid, cid);
      } else if (typing || st.dialog || st.paletteOpen || st.search || st.xrefsFor != null || st.memoryOpen || st.rawOpen || st.batchName || st.compare || st.agentConnectOpen || st.ledgerOpen || st.profileOpen || st.gitSyncOpen || !st.session) {
        return;
      } else if (mod && !e.shiftKey && key === "z") {
        e.preventDefault();
        st.undo();
      } else if (mod && (key === "y" || (e.shiftKey && key === "z"))) {
        e.preventDefault();
        st.redo();
      } else if (e.altKey && ["b", "t", "i"].includes(key)) {
        e.preventDefault();
        st.set("search", ({ b: "bytes", t: "text", i: "immediate" } as const)[key as "b" | "t" | "i"]);
      } else if (e.altKey && key === "m" && st.cursor != null) {
        e.preventDefault();
        const cur = st.annotations.bookmarks?.[String(st.cursor)];
        st.set("dialog", { kind: "bookmark", va: st.cursor, initial: cur ?? "" });
      } else if (mod && key === "m") {
        e.preventDefault();
        st.set("sidebarOpen", true);
        st.set("sidebarTab", "bookmarks");
      } else if (key === "F9" && desktop) {
        e.preventDefault();
        st.set("debugOpen", true);
        debug.cmd("continue");
      } else if (key === "F7" && st.debug) {
        e.preventDefault();
        debug.cmd("step_into");
      } else if (key === "F8" && st.debug) {
        e.preventDefault();
        debug.cmd("step_over");
      } else if (key === "F4" && st.debug && st.cursor != null) {
        e.preventDefault();
        debug.runTo(st.cursor);
      } else if (key === "F2" && st.cursor != null) {
        e.preventDefault();
        debug.toggleBreakpoint(st.cursor);
      } else if (key === "F5" && e.shiftKey && st.debug) {
        e.preventDefault();
        debug.cmd("stop");
      } else if (key === "F5") {
        e.preventDefault();
        st.set("centerTab", st.centerTab === "pseudo" ? "disasm" : "pseudo");
      } else if (key === "g" && !mod) {
        e.preventDefault();
        st.set("paletteOpen", true);
      } else if (key === "Escape" && st.highlight) {
        st.set("highlight", null);
      } else if ((e.altKey && key === "ArrowLeft") || (key === "Escape" && !st.paletteOpen && !st.menuOpen && !st.contextMenu)) {
        e.preventDefault();
        st.back();
      } else if (e.altKey && key === "ArrowRight") {
        e.preventDefault();
        st.forward();
      } else if (eventMatchesBinding(e, effectiveKey("sidebar", kb))) {
        e.preventDefault();
        st.set("sidebarOpen", !st.sidebarOpen);
      } else if (eventMatchesBinding(e, effectiveKey("inspector", kb))) {
        e.preventDefault();
        st.set("inspectorOpen", !st.inspectorOpen);
      } else if (!mod && !e.altKey && ["1", "2", "3", "4", "5", "6"].includes(key)) {
        st.set("centerTab", (["overview", "disasm", "graph", "pseudo", "calls", "hex"] as const)[Number(key) - 1]);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <>
      {session ? <Workspace /> : <Welcome />}
      {loading && (
        <div className="loading-veil">
          <div className="loading-card" role="status" aria-live="polite" aria-label={tr("common.loading")}>
            <div className="loading-sew">
              <Sewing size={62} loop />
            </div>
            <div className="loading-name mono">{loading.name}</div>
            <div className="loading-phase">{loading.phase}</div>
          </div>
        </div>
      )}
      {dragging && (
        <div className="drop-veil">
          <div className="drop-card">
            <div className="drop-ring" />
            <div>{tr("app.drop")}</div>
            <small>{tr("app.drop.sub")}</small>
          </div>
        </div>
      )}
      <CommandPalette />
      <EditDialog />
      <SearchDialog />
      <XrefsDialog />
      <ContextMenu />
      <AboutDialog />
      <PreferencesDialog />
      <ProfileDialog />
      <ShortcutsDialog />
      <LearnDialog />
      <AgentTerminalDialog />
      <GitSyncDialog />
      <SpotlightTour />
      <UpdateDialog />
      <RawOpenDialog />
      <BatchNameDialog />
      <AssistantDialog />
      <AiSettingsDialog />
      <AgentConnectDialog />
      <LedgerDialog />
      <MemoryDialog />
      <CompareDialog />
      <Toasts />
    </>
  );
}
