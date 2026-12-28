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
  const isWin = desktop?.platform === "win32";
  const cliList: readonly CliId[] = [...AI_CLIS, ...(isWin ? SHELL_CLIS_WIN : SHELL_CLIS_UNIX)];
  const [cli, setCli] = useState<CliId>("claude");
  const isShell = (AI_CLIS as readonly string[]).indexOf(cli) === -1;
  const [running, setRunning] = useState(false);
  const [input, setInput] = useState("");
  const [history, setHistory] = useState<string[]>([]);
  const [histIdx, setHistIdx] = useState(-1);
  const [output, setOutput] = useState("");
  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, open);

  useEffect(() => {
    if (!open || !desktop) return;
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
      off();
      window.removeEventListener("keydown", key);
    };
  }, [open]);

  if (!open || !desktop) return null;
  const close = () => useStore.getState().set("agentTermOpen", false);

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
      <div ref={ref} className="modal shortcuts-dialog" role="dialog" aria-modal="true" aria-labelledby="agent-term-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="agent-term-title">
          {t("dlg.agentTerm.title")}
        </h2>
        <StitchDivider kind="fir" className="dialog-band" />
        <div className="pref-buttons">
          <div className="pref-seg" role="radiogroup" aria-label={t("dlg.agentTerm.cli")}>
            {cliList.map((c) => (
              <button key={c} role="radio" aria-checked={cli === c} className={`pref-seg-btn${cli === c ? " on" : ""}`} onClick={() => setCli(c)} disabled={running}>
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
        </div>
        <pre className="mono small shortcuts-scroll">{output || t(isShell ? "dlg.agentTerm.emptyShell" : "dlg.agentTerm.emptyPrompt")}</pre>
        <div className="pref-buttons">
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
