import { useEffect, useRef, useState } from "react";

import { desktop } from "../engine/client";
import { useT } from "../i18n";
import { useStore } from "../store";
import { StitchDivider } from "../stitch/Divider";
import { keyToVt, TerminalBuffer } from "../terminal/vt";
import { useModal } from "./useModal";

const AI_CLIS = ["claude", "codex", "opencode", "gemini"] as const;
const SHELL_CLIS_WIN = ["powershell", "cmd"] as const;
const SHELL_CLIS_UNIX = ["bash"] as const;
type CliId = (typeof AI_CLIS)[number] | (typeof SHELL_CLIS_WIN)[number] | (typeof SHELL_CLIS_UNIX)[number];

/** Assistant → Agent terminal: real interactive PTY (ConPTY/POSIX PTY) for claude, codex, opencode, gemini, PowerShell, cmd and bash. */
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
  const [isPty, setIsPty] = useState(false);
  const [input, setInput] = useState("");
  const [history, setHistory] = useState<string[]>([]);
  const [histIdx, setHistIdx] = useState(-1);
  const [rev, setRev] = useState(0);
  const [hasOutput, setHasOutput] = useState(false);
  const [detected, setDetected] = useState<Record<string, boolean>>({});
  const vtRef = useRef<TerminalBuffer>(new TerminalBuffer(96, 26));
  const ref = useRef<HTMLDivElement>(null);
  const outRef = useRef<HTMLDivElement>(null);
  useModal(ref, open);

  useEffect(() => {
    if (!open || !desktop) return;
    let alive = true;
    void desktop.agentTerm
      .detect()
      .then((d) => {
        if (!alive) return;
        setDetected(d);
        setCli((cur) => {
          if (d[cur]) return cur;
          const fallback = (isWin ? ["powershell", "cmd", ...AI_CLIS] : ["bash", ...AI_CLIS]).find((id) => d[id]);
          return (fallback as CliId | undefined) ?? cur;
        });
      })
      .catch(() => {});
    const off = desktop.agentTerm.on((ev, payload) => {
      if (ev === "data") {
        vtRef.current.write(String(payload));
        setHasOutput(true);
        setRev((r) => r + 1);
      }
      if (ev === "exit") {
        setRunning(false);
        vtRef.current.write(`\r\n[exit ${String(payload)}]\r\n`);
        setHasOutput(true);
        setRev((r) => r + 1);
      }
    });
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape" && document.activeElement !== outRef.current) {
        useStore.getState().set("agentTermOpen", false);
      }
    };
    window.addEventListener("keydown", key);
    return () => {
      alive = false;
      off();
      window.removeEventListener("keydown", key);
    };
  }, [open]);

  // Measure terminal surface and inform the PTY of column/row resizes.
  useEffect(() => {
    if (!open || !running || !isPty || !outRef.current || !desktop) return;
    const el = outRef.current;
    const measure = () => {
      const cols = Math.max(40, Math.min(200, Math.floor((el.clientWidth - 24) / 7.8)));
      const rows = Math.max(12, Math.min(60, Math.floor((el.clientHeight - 20) / 18)));
      vtRef.current.resize(cols, rows);
      void desktop!.agentTerm.resize(cols, rows);
      setRev((r) => r + 1);
    };
    measure();
    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(measure) : null;
    ro?.observe(el);
    return () => ro?.disconnect();
  }, [open, running, isPty]);

  useEffect(() => {
    if (outRef.current) outRef.current.scrollTop = outRef.current.scrollHeight;
  }, [rev]);

  if (!open || !desktop) return null;
  const close = () => useStore.getState().set("agentTermOpen", false);
  const sampleDir = samplePath ? samplePath.replace(/[\\/][^\\/]+$/, "") : "";

  const copyOutput = async () => {
    const text = vtRef.current.plainText();
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      toast(t("common.copied"), "success");
    } catch {
      toast(t("common.copyFailed"), "error");
    }
  };

  const clearOutput = () => {
    vtRef.current.clear();
    setHasOutput(false);
    setRev((r) => r + 1);
  };

  const start = async () => {
    vtRef.current.clear();
    setHasOutput(false);
    setRev((r) => r + 1);
    const cols = outRef.current ? Math.max(40, Math.min(200, Math.floor((outRef.current.clientWidth - 24) / 7.8))) : 96;
    const rows = outRef.current ? Math.max(12, Math.min(60, Math.floor((outRef.current.clientHeight - 20) / 18))) : 26;
    vtRef.current.resize(cols, rows);
    const res = await desktop!.agentTerm.start(cli, cols, rows);
    if (res.ok) {
      setRunning(true);
      setIsPty(Boolean(res.pty));
      requestAnimationFrame(() => outRef.current?.focus({ preventScroll: true }));
    } else {
      vtRef.current.write(`${res.error ?? t("dlg.agentTerm.err")}\r\n`);
      setHasOutput(true);
      setRev((r) => r + 1);
    }
  };

  const stop = async () => {
    await desktop!.agentTerm.stop();
    setRunning(false);
  };

  const sendLine = async () => {
    const text = input.trim();
    if (!text) return;
    setHistory((h) => [text, ...h.filter((x) => x !== text)].slice(0, 30));
    setHistIdx(-1);
    if (running) {
      await desktop!.agentTerm.write(`${text}\r`);
      if (!isPty) {
        vtRef.current.write(`> ${text}\r\n`);
        setHasOutput(true);
        setRev((r) => r + 1);
      }
      setInput("");
      return;
    }
    if (isShell) return;
    // Quick one-shot AI prompt mode when no interactive PTY session is running.
    vtRef.current.write(`> ${text}\r\n`);
    setHasOutput(true);
    setRev((r) => r + 1);
    setInput("");
    setRunning(true);
    setIsPty(false);
    const res = await desktop!.agentTerm.prompt(cli, text);
    if (!res.ok) {
      setRunning(false);
      vtRef.current.write(`${res.error ?? t("dlg.agentTerm.err")}\r\n`);
      setRev((r) => r + 1);
    }
  };

  const onScreenKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (!running) return;
    // Allow Ctrl+V paste into PTY
    if (e.ctrlKey && e.key.toLowerCase() === "v") {
      e.preventDefault();
      void navigator.clipboard.readText().then((txt) => {
        if (txt) void desktop!.agentTerm.write(txt.replace(/\r?\n/g, "\r"));
      });
      return;
    }
    // Allow Ctrl+C to copy when text is selected; otherwise send SIGINT (\x03)
    if (e.ctrlKey && e.key.toLowerCase() === "c") {
      const sel = window.getSelection()?.toString();
      if (sel) return;
    }
    const seq = keyToVt(e);
    if (seq != null) {
      e.preventDefault();
      e.stopPropagation();
      void desktop!.agentTerm.write(seq);
    }
  };

  const canSend = running ? Boolean(input.trim()) : !isShell && Boolean(input.trim());
  const lines = hasOutput ? vtRef.current.renderLines() : [];

  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal agent-term-modal" role="dialog" aria-modal="true" aria-labelledby="agent-term-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="agent-term-title">
          {t("dlg.agentTerm.title")}
        </h2>
        <StitchDivider kind="fir" className="dialog-band" />
        <div className="term-meta">
          <span className="mono">{sampleDir ? t("dlg.agentTerm.cwd", { dir: sampleDir }) : ""}</span>
          <span className="term-meta-badges">
            {running && isPty && (
              <span className="badge accent">{t("dlg.agentTerm.pty")}</span>
            )}
            <span>
              <span className={`term-cli-dot${detected.terrako ? " ok" : ""}`} aria-hidden="true" />
              {t(detected.terrako ? "dlg.agentTerm.cliOk" : "dlg.agentTerm.cliMissing")}
            </span>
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
            <>
              <button type="button" className="btn sm" onClick={() => void desktop!.agentTerm.write("\x03")}>
                {t("dlg.agentTerm.interrupt")}
              </button>
              <button type="button" className="btn sm" onClick={() => void stop()}>
                {t("dlg.agentTerm.stop")}
              </button>
            </>
          ) : (
            <button type="button" className="btn sm primary" onClick={() => void start()}>
              {t("dlg.agentTerm.start")}
            </button>
          )}
          <button type="button" className="btn sm" onClick={clearOutput} disabled={!hasOutput}>
            {t("dlg.agentTerm.clear")}
          </button>
          <button type="button" className="btn sm" onClick={() => void copyOutput()} disabled={!hasOutput}>
            {t("common.copy")}
          </button>
        </div>
        {!isShell && (
          <div className="pref-buttons term-quick">
            <button type="button" className="btn sm" onClick={() => setInput(samplePath ? `terrako triage "${samplePath}"` : "Summarize this binary")}>
              {t("dlg.agentTerm.quickTriage")}
            </button>
            <button type="button" className="btn sm" onClick={() => setInput(samplePath ? `terrako info "${samplePath}"` : "Review potential vulnerabilities")}>
              {t("dlg.agentTerm.quickWeak")}
            </button>
            {cursor != null && (
              <button type="button" className="btn sm" onClick={() => setInput(`Explain function at 0x${cursor.toString(16)}`)}>
                {t("dlg.agentTerm.quickFn")}
              </button>
            )}
          </div>
        )}
        <div
          ref={outRef}
          tabIndex={0}
          role="region"
          aria-label={t("dlg.agentTerm.screenLabel")}
          className={`mono small term-out term-screen${running ? " live" : ""}`}
          onKeyDown={onScreenKeyDown}
          onPaste={(e) => {
            if (!running) return;
            const txt = e.clipboardData.getData("text");
            if (txt) {
              e.preventDefault();
              void desktop!.agentTerm.write(txt.replace(/\r?\n/g, "\r"));
            }
          }}
        >
          {hasOutput ? (
            lines.map((line, idx) => (
              <div key={idx} className="term-line">
                {line.spans.length === 0
                  ? "\u00A0"
                  : line.spans.map((sp, j) => (
                      <span key={j} className={sp.cls || undefined}>
                        {sp.text}
                      </span>
                    ))}
              </div>
            ))
          ) : (
            <span className="muted">{t(isShell ? "dlg.agentTerm.emptyShell" : "dlg.agentTerm.emptyPrompt")}</span>
          )}
        </div>
        <div className="term-prompt-row">
          <input
            className="input"
            aria-label={t("dlg.agentTerm.input")}
            placeholder={t(isShell ? "dlg.agentTerm.inputShell" : "dlg.agentTerm.inputPrompt")}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && canSend) void sendLine();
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
            disabled={isShell && !running}
          />
          <button type="button" className="btn sm primary" onClick={() => void sendLine()} disabled={!canSend}>
            {t("dlg.agentTerm.send")}
          </button>
        </div>
        <div className="modal-actions">
          <span className="muted small">{running ? t("dlg.agentTerm.typeHint") : t("dlg.escClose")}</span>
          <button type="button" className="btn sm" onClick={close}>
            {t("dlg.done")}
          </button>
        </div>
      </div>
    </div>
  );
}
