import { useEffect, useRef, useState } from "react";

import { desktop } from "../engine/client";
import { useT } from "../i18n";
import { useStore } from "../store";
import { StitchDivider } from "../stitch/Divider";
import { useModal } from "./useModal";

const AI_CLIS = ["claude", "codex", "opencode", "gemini"] as const;
const SHELL_CLIS_WIN = ["powershell", "cmd"] as const;
const SHELL_CLIS_UNIX = ["bash"] as const;
type CliId = (typeof AI_CLIS)[number] | (typeof SHELL_CLIS_WIN)[number] | (typeof SHELL_CLIS_UNIX)[number];

/** Assistant → Agent terminal: runs allowlisted AI CLIs (prompt mode) and local PowerShell/cmd/bash sessions. */
export function AgentTerminalDialog() {
  const t = useT();
  const open = useStore((s) => s.agentTermOpen);
  const samplePath = useStore((s) => s.path);
  const cursor = useStore((s) => s.cursor);
  const toast = useStore((s) => s.toast);
  const isWin = desktop?.platform === "win32";
  const cliList: readonly CliId[] = [...AI_CLIS, ...(isWin ? SHELL_CLIS_WIN : SHELL_CLIS_UNIX)];
  const [cli, setCli] = useState<CliId>("claude");
  const isShell = (AI_CLIS as readonly string[]).indexOf(cli) === -1;
  const [running, setRunning] = useState(false);
  const [input, setInput] = useState("");
  const [history, setHistory] = useState<string[]>([]);
  const [histIdx, setHistIdx] = useState(-1);
  const [output, setOutput] = useState("");
  const [detected, setDetected] = useState<Record<string, boolean>>({});
  const ref = useRef<HTMLDivElement>(null);
  const outRef = useRef<HTMLPreElement>(null);
  useModal(ref, open);

  useEffect(() => {
    if (!open || !desktop) return;
    let alive = true;
    void desktop.agentTerm
      .detect()
      .then((d) => alive && setDetected(d))
      .catch(() => {});
    const off = desktop.agentTerm.on((ev, payload) => {
      if (ev === "data") setOutput((prev) => (prev + String(payload)).slice(-24000));
      if (ev === "exit") {
        setRunning(false);
        setOutput((prev) => `${prev}\n[exit ${String(payload)}]\n`);
      }
    });
    const key = (e: KeyboardEvent) => e.key === "Escape" && useStore.getState().set("agentTermOpen", false);
    window.addEventListener("keydown", key);
    return () => {
      alive = false;
      off();
      window.removeEventListener("keydown", key);
    };
  }, [open]);

  useEffect(() => {
    if (outRef.current) outRef.current.scrollTop = outRef.current.scrollHeight;
  }, [output]);

  if (!open || !desktop) return null;
  const close = () => useStore.getState().set("agentTermOpen", false);
  const sampleDir = samplePath ? samplePath.replace(/[\\/][^\\/]+$/, "") : "";
  const copyOutput = async () => {
    if (!output) return;
    try {
      await navigator.clipboard.writeText(output);
      toast(t("common.copied"), "success");
    } catch {
      toast(t("common.copyFailed"), "error");
    }
  };

  const start = async () => {
    setOutput("");
    const res = await desktop!.agentTerm.start(cli);
    if (res.ok) setRunning(true);
    else setOutput(res.error ?? t("dlg.agentTerm.err"));
  };

  const stop = async () => {
    await desktop!.agentTerm.stop();
    setRunning(false);
  };

  const send = async () => {
    const text = input.trim();
    if (!text) return;
    setHistory((h) => [text, ...h.filter((x) => x !== text)].slice(0, 30));
    setHistIdx(-1);
    if (isShell) {
      if (!running) return;
      await desktop!.agentTerm.write(`${text}\n`);
      setOutput((prev) => `${prev}> ${text}\n`);
      setInput("");
      return;
    }
    setOutput((prev) => `${prev}${prev ? "\n" : ""}> ${text}\n`);
    setInput("");
    setRunning(true);
    const res = await desktop!.agentTerm.prompt(cli, text);
    if (!res.ok) {
      setRunning(false);
      setOutput((prev) => `${prev}${res.error ?? t("dlg.agentTerm.err")}\n`);
    }
  };

  const canSend = isShell ? running && Boolean(input.trim()) : !running && Boolean(input.trim());

  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal agent-term-modal" role="dialog" aria-modal="true" aria-labelledby="agent-term-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="agent-term-title">
          {t("dlg.agentTerm.title")}
        </h2>
        <StitchDivider kind="fir" className="dialog-band" />
        <div className="term-meta">
          <span className="mono">{sampleDir ? t("dlg.agentTerm.cwd", { dir: sampleDir }) : ""}</span>
          <span>
            <span className={`term-cli-dot${detected.paranoia ? " ok" : ""}`} aria-hidden="true" />
            {t(detected.paranoia ? "dlg.agentTerm.cliOk" : "dlg.agentTerm.cliMissing")}
          </span>
        </div>
        <div className="pref-buttons">
          <div className="pref-seg" role="radiogroup" aria-label={t("dlg.agentTerm.cli")}>
            {cliList.map((c) => (
              <button key={c} role="radio" aria-checked={cli === c} className={`pref-seg-btn${cli === c ? " on" : ""}`} onClick={() => setCli(c)} disabled={running}>
                <span className={`term-cli-dot${detected[c] ? " ok" : ""}`} aria-hidden="true" />
                {c}
              </button>
            ))}
          </div>
          {running ? (
            <button type="button" className="btn sm" onClick={() => void stop()}>
              {t("dlg.agentTerm.stop")}
            </button>
          ) : isShell ? (
            <button type="button" className="btn sm primary" onClick={() => void start()}>
              {t("dlg.agentTerm.start")}
            </button>
          ) : null}
          <button type="button" className="btn sm" onClick={() => setOutput("")} disabled={!output}>
            {t("dlg.agentTerm.clear")}
          </button>
          <button type="button" className="btn sm" onClick={() => void copyOutput()} disabled={!output}>
            {t("common.copy")}
          </button>
        </div>
        {!isShell && (
          <div className="pref-buttons">
            <button type="button" className="btn sm" disabled={running} onClick={() => setInput(samplePath ? `paranoia triage "${samplePath}"` : "Summarize this binary")}>
              {t("dlg.agentTerm.quickTriage")}
            </button>
            <button type="button" className="btn sm" disabled={running} onClick={() => setInput(samplePath ? `paranoia weaknesses "${samplePath}"` : "Review potential vulnerabilities")}>
              {t("dlg.agentTerm.quickWeak")}
            </button>
            {cursor != null && (
              <button type="button" className="btn sm" disabled={running} onClick={() => setInput(`Explain function at 0x${cursor.toString(16)}`)}>
                {t("dlg.agentTerm.quickFn")}
              </button>
            )}
          </div>
        )}
        <pre ref={outRef} className="mono small term-out">{output || t(isShell ? "dlg.agentTerm.emptyShell" : "dlg.agentTerm.emptyPrompt")}</pre>
        <div className="term-prompt-row">
          <input
            className="input"
            aria-label={t("dlg.agentTerm.input")}
            placeholder={t(isShell ? "dlg.agentTerm.inputShell" : "dlg.agentTerm.inputPrompt")}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && canSend) void send();
              else if (e.key === "ArrowUp" && history.length > 0) {
                e.preventDefault();
                const next = Math.min(history.length - 1, histIdx + 1);
                setHistIdx(next);
                setInput(history[next] ?? "");
              } else if (e.key === "ArrowDown") {
                e.preventDefault();
                const next = histIdx - 1;
                setHistIdx(next);
                setInput(next >= 0 ? (history[next] ?? "") : "");
              }
            }}
            disabled={isShell ? !running : running}
          />
          <button type="button" className="btn sm primary" onClick={() => void send()} disabled={!canSend}>
            {t("dlg.agentTerm.send")}
          </button>
        </div>
        <div className="modal-actions">
          <span className="muted small">{t("dlg.escClose")}</span>
          <button type="button" className="btn sm" onClick={close}>
            {t("dlg.done")}
          </button>
        </div>
      </div>
    </div>
  );
}
