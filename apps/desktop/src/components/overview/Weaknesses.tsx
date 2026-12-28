import { useEffect, useState } from "react";

import { useAppearance } from "../../appearance";
import { desktop } from "../../engine/client";
import type { DetectedLibrary, ExternalFormatHint, HarLink, ProgramVerdict, TraceEvent, WeaknessReport } from "../../engine/types";
import { useT } from "../../i18n";
import { readPrefs } from "../../prefs";
import { buildHtmlReport } from "../../reportHtml";
import { fmtAddr, useStore } from "../../store";

/** Overview section: program verdict, dangerous code sites, OSV CVE check, SBOM export, external format runners, live call tracing, HAR link, and bilingual report export. */
export function Weaknesses() {
  const t = useT();
  const info = useStore((s) => s.info);
  const session = useStore((s) => s.session);
  const goto = useStore((s) => s.goto);
  const toast = useStore((s) => s.toast);
  const lang = useAppearance((s) => s.prefs.lang);
  const [report, setReport] = useState<WeaknessReport | null>(null);
  const [verdict, setVerdict] = useState<ProgramVerdict | null>(null);
  const [libs, setLibs] = useState<DetectedLibrary[]>([]);
  const [formats, setFormats] = useState<ExternalFormatHint[]>([]);
  const [cveState, setCveState] = useState<string | null>(null);
  const [harOpen, setHarOpen] = useState(false);
  const [harInput, setHarInput] = useState("");
  const [harLinks, setHarLinks] = useState<HarLink[] | null>(null);
  const [harErr, setHarErr] = useState<string | null>(null);
  const [toolStatus, setToolStatus] = useState<string | null>(null);
  const [toolOutput, setToolOutput] = useState<string | null>(null);
  const [traceEvents, setTraceEvents] = useState<TraceEvent[] | null>(null);

  useEffect(() => {
    if (!session || !info) {
      setReport(null);
      setVerdict(null);
      setLibs([]);
      setFormats([]);
      setCveState(null);
      setToolOutput(null);
      setTraceEvents(null);
      return;
    }
    let alive = true;
    void session.weaknesses().then((r: WeaknessReport) => alive && setReport(r)).catch(() => {});
    void session.verdict(lang).then((v: ProgramVerdict) => alive && setVerdict(v)).catch(() => {});
    void session.detectedLibraries().then((l: DetectedLibrary[]) => alive && setLibs(l)).catch(() => {});
    void session.externalFormats().then((f: ExternalFormatHint[]) => alive && setFormats(f)).catch(() => {});
    return () => {
      alive = false;
    };
  }, [session, info, lang]);

  if (!info || !report) return null;

  const copyReport = async () => {
    if (!session) return;
    try {
      const md = await session.report(readPrefs().lang);
      await navigator.clipboard.writeText(md);
      toast(t("about.weak.copied"));
    } catch {
      /* clipboard unavailable */
    }
  };

  const saveHtmlReport = async () => {
    if (!session) return;
    try {
      const l = readPrefs().lang;
      const md = await session.report(l);
      const html = buildHtmlReport(info.file_name, info.hashes.sha256, md, l);
      const base = `${info.file_name.replace(/[^a-zA-Z0-9._-]/g, "_")}-report.html`;
      if (desktop) {
        const dest = await desktop.saveDialog(base, [{ name: "HTML", extensions: ["html"] }]);
        if (!dest) return;
        await desktop.writeText(dest, html);
      } else {
        const url = URL.createObjectURL(new Blob([html], { type: "text/html;charset=utf-8" }));
        const a = document.createElement("a");
        a.href = url;
        a.download = base;
        a.click();
        URL.revokeObjectURL(url);
      }
      toast(t("about.weak.savedHtml"));
    } catch {
      /* save cancelled or failed */
    }
  };

  const saveSbom = async () => {
    if (!session) return;
    try {
      const sbom = await session.sbom();
      const text = JSON.stringify(sbom, null, 2) + "\n";
      const base = `${info.file_name.replace(/[^a-zA-Z0-9._-]/g, "_")}.sbom.cdx.json`;
      if (desktop) {
        const dest = await desktop.saveDialog(base, [{ name: "CycloneDX JSON", extensions: ["json"] }]);
        if (!dest) return;
        await desktop.writeText(dest, text);
      } else {
        const url = URL.createObjectURL(new Blob([text], { type: "application/json;charset=utf-8" }));
        const a = document.createElement("a");
        a.href = url;
        a.download = base;
        a.click();
        URL.revokeObjectURL(url);
      }
      toast(t("about.weak.sbomSaved"));
    } catch {
      /* cancelled */
    }
  };

  const checkCves = async () => {
    if (!desktop) return;
    const queryLibs = libs
      .filter((l) => l.name.length > 0)
      .slice(0, 20)
      .map((l) => ({
        name: l.name,
        ...(l.version ? { version: l.version } : {}),
        ...(l.ecosystem === "Go" || l.ecosystem === "crates.io" ? { ecosystem: l.ecosystem } : {}),
      }));
    setCveState(t("about.weak.cveChecking"));
    const res = await desktop.checkCves(queryLibs);
    if (!res.ok) {
      setCveState(res.error ?? t("about.weak.cveError"));
      return;
    }
    const hits = res.results.flatMap((r) => r.vulns.map((v) => `${r.name}${r.version ? `@${r.version}` : ""}: ${v.id}`));
    setCveState(hits.length ? hits.join(", ") : t("about.weak.cveNone"));
  };

  const runHarLink = async () => {
    if (!session || !harInput.trim()) return;
    setHarErr(null);
    try {
      const links = await session.linkHar(harInput);
      setHarLinks(links);
    } catch (e) {
      setHarErr(e instanceof Error ? e.message : String(e));
    }
  };

  const checkSandbox = async () => {
    if (!desktop) return;
    const res = await desktop.sandboxRun(useStore.getState().path ?? "");
    setToolStatus(res.ok ? (res.stdout || t("about.weak.sandboxOk")) : (res.reason ?? t("about.weak.sandboxRefused")));
  };

  const runTrace = async () => {
    if (!desktop || !session) return;
    const samplePath = useStore.getState().path ?? "";
    const tools = await desktop.externalTools().catch(() => ({ frida: false } as { frida: boolean }));
    if (tools.frida && samplePath) {
      const res = await desktop.fridaTrace(samplePath);
      setToolStatus(res.ok ? t("about.weak.fridaOk") : (res.error ?? t("about.weak.fridaErr")));
      if (res.output) setToolOutput(res.output);
      return;
    }
    try {
      const r = (await desktop.engine({ op: "debug", method: "trace", handle: session.handle, args: { timeout_ms: 3000 } })) as { events?: TraceEvent[] };
      const evs = Array.isArray(r?.events) ? r.events : [];
      setTraceEvents(evs);
      setToolStatus(t("about.weak.traceDone", { count: evs.length }));
    } catch (e) {
      setToolStatus(e instanceof Error ? e.message : String(e));
    }
  };

  const runExtTool = async (tool: string) => {
    if (!desktop) return;
    setToolStatus(`${tool}…`);
    const res = await desktop.runExternalTool(tool, useStore.getState().path);
    if (res.ok) {
      setToolStatus(`${tool} OK`);
      setToolOutput(res.output ?? "");
    } else {
      setToolStatus(res.error ?? t("about.weak.toolErr"));
    }
  };

  return (
    <section aria-labelledby="ab-weak-h" className="ab-secs">
      {verdict && (
        <div className="verdict-card">
          <strong>{verdict.role}</strong>
          <p>{verdict.summary}</p>
          <p className="muted small">{verdict.caveat}</p>
          {verdict.notable.length > 0 && (
            <ul className="verdict-list">
              {verdict.notable.slice(0, 8).map((item, i) => {
                const va = item.evidence[0]?.address ?? null;
                return (
                  <li key={`${item.label}-${i}`}>
                    <span className="mono">{item.severity}</span> · {item.label}
                    {va != null && (
                      <>
                        {" "}
                        <button type="button" className="link mono" onClick={() => void goto(va)}>
                          {fmtAddr(va, info)}
                        </button>
                      </>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      )}

      <div className="ab-h-row">
        <h2 id="ab-weak-h" className="ab-h">
          {t("about.weak.title")}
        </h2>
        <div className="ab-h-row">
          {desktop && (
            <>
              <button type="button" className="btn sm" onClick={() => void checkCves()}>
                {t("about.weak.checkCve")}
              </button>
              <button type="button" className="btn sm" onClick={() => void useStore.getState().askAssistant("agent")}>
                {t("about.weak.askAgent")}
              </button>
              <button type="button" className="btn sm" onClick={() => void checkSandbox()}>
                {t("about.weak.sandboxBtn")}
              </button>
              <button type="button" className="btn sm" onClick={() => void runTrace()}>
                {t("about.weak.traceBtn")}
              </button>
              <button type="button" className="btn sm" onClick={() => useStore.getState().set("gitSyncOpen", true)}>
                {t("about.weak.gitBtn")}
              </button>
            </>
          )}
          <button type="button" className="btn sm" onClick={() => setHarOpen((v) => !v)}>
            {t("about.weak.harBtn")}
          </button>
          <button type="button" className="btn sm" onClick={() => void saveSbom()}>
            {t("about.weak.sbomBtn")}
          </button>
          <button type="button" className="btn sm" onClick={() => void copyReport()}>
            {t("about.weak.copyReport")}
          </button>
          <button type="button" className="btn sm primary" onClick={() => void saveHtmlReport()}>
            {t("about.weak.saveHtml")}
          </button>
        </div>
      </div>

      {cveState && <p className="ab-muted small">{cveState}</p>}
      {toolStatus && <p className="ab-muted small">{toolStatus}</p>}
      {toolOutput && <pre className="tool-output">{toolOutput}</pre>}

      {traceEvents && (
        <div className="ab-secs">
          {traceEvents.length === 0 ? (
            <p className="ab-muted small">{t("about.weak.traceEmpty")}</p>
          ) : (
            <table className="ab-table">
              <thead>
                <tr>
                  <th>{t("about.weak.colWhere")}</th>
                  <th>API</th>
                  <th>{t("about.weak.colArg")}</th>
                </tr>
              </thead>
              <tbody>
                {traceEvents.slice(0, 64).map((ev, i) => (
                  <tr key={`${ev.address}-${i}`}>
                    <td className="mono">
                      <button type="button" className="link" onClick={() => void goto(ev.address)}>
                        {fmtAddr(ev.address, info)}
                      </button>
                    </td>
                    <td className="mono">{ev.module}!{ev.api}</td>
                    <td className="mono">{ev.string_arg ?? `0x${ev.arg1.toString(16)}`}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {harOpen && (
        <div className="ab-secs">
          <textarea
            className="input"
            rows={3}
            aria-label={t("about.weak.harLabel")}
            placeholder={t("about.weak.harLabel")}
            value={harInput}
            onChange={(e) => setHarInput(e.target.value)}
          />
          <button type="button" className="btn sm" onClick={() => void runHarLink()}>
            {t("about.weak.harRun")}
          </button>
          {harErr && <p className="ab-muted small">{harErr}</p>}
          {harLinks && (
            <ul className="ab-muted small">
              {harLinks.length === 0 ? (
                <li>{t("about.weak.harNone")}</li>
              ) : (
                harLinks.map((l, i) => (
                  <li key={`${l.host}-${i}`}>
                    <span className="mono">{l.host}</span> — {l.matched_string}
                    {l.function != null && (
                      <>
                        {" "}
                        <button type="button" className="link mono" onClick={() => void goto(l.function!)}>
                          {l.function_name ?? fmtAddr(l.function, info)}
                        </button>
                      </>
                    )}
                  </li>
                ))
              )}
            </ul>
          )}
        </div>
      )}

      {formats.length > 0 && (
        <ul className="ab-muted small">
          {formats.map((f) => (
            <li key={f.kind}>
              <strong className="mono">{f.tool}</strong>: {f.reason}
              {f.details && f.details.length > 0 && <span> ({f.details.join("; ")})</span>}
              {desktop && (
                <>
                  {" "}
                  <button type="button" className="btn sm" onClick={() => void runExtTool(f.tool)}>
                    {t("about.weak.runTool", { tool: f.tool })}
                  </button>
                </>
              )}
            </li>
          ))}
        </ul>
      )}

      {report.findings.length === 0 ? (
        <p className="ab-muted">{t("about.weak.none")}</p>
      ) : (
        <table className="ab-table">
          <thead>
            <tr>
              <th>{t("about.weak.colSev")}</th>
              <th>{t("about.weak.colTitle")}</th>
              <th>{t("about.weak.colWhere")}</th>
              <th>{t("about.weak.colWhy")}</th>
              {desktop && <th>AI</th>}
            </tr>
          </thead>
          <tbody>
            {report.findings.map((f) => {
              const first = f.evidence[0];
              const va = first?.address ?? null;
              return (
                <tr key={f.id}>
                  <td className="mono">{f.severity}</td>
                  <td>{f.title}</td>
                  <td className="mono">
                    {va !== null ? (
                      <button type="button" className="link" onClick={() => void goto(va)}>
                        {fmtAddr(va, info)}
                      </button>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td className="ab-muted">{f.reason}</td>
                  {desktop && (
                    <td>
                      <button type="button" className="btn sm" onClick={() => void useStore.getState().askWeakness(f.title, f.reason, va)}>
                        {t("about.weak.triageBtn")}
                      </button>
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </section>
  );
}
