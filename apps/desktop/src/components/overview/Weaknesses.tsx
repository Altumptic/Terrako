import { useEffect, useRef, useState } from "react";

import { useAppearance } from "../../appearance";
import { desktop } from "../../engine/client";
import type { DetectedLibrary, ExternalFormatHint, HarLink, ProgramVerdict, StructureMap, TraceEvent, WeaknessReport } from "../../engine/types";
import { useT } from "../../i18n";
import { readPrefs } from "../../prefs";
import { buildHtmlReport } from "../../reportHtml";
import { fmtAddr, useStore } from "../../store";

interface CveHit {
  name: string;
  version: string | null;
  id: string;
  summary: string;
}

/** Overview section: verdict, structure map, formats/packers, dangerous code sites, OSV CVEs, SBOM, live analysis, HAR link, and bilingual report export. */
export function Weaknesses() {
  const t = useT();
  const info = useStore((s) => s.info);
  const session = useStore((s) => s.session);
  const goto = useStore((s) => s.goto);
  const toast = useStore((s) => s.toast);
  const lang = useAppearance((s) => s.prefs.lang);
  const [report, setReport] = useState<WeaknessReport | null>(null);
  const [verdict, setVerdict] = useState<ProgramVerdict | null>(null);
  const [structMap, setStructMap] = useState<StructureMap | null>(null);
  const [libs, setLibs] = useState<DetectedLibrary[]>([]);
  const [formats, setFormats] = useState<ExternalFormatHint[]>([]);
  const [extTools, setExtTools] = useState<Record<string, boolean>>({});
  const [cveState, setCveState] = useState<string | null>(null);
  const [cveHits, setCveHits] = useState<CveHit[]>([]);
  const [harOpen, setHarOpen] = useState(false);
  const [harInput, setHarInput] = useState("");
  const [harLinks, setHarLinks] = useState<HarLink[] | null>(null);
  const [harErr, setHarErr] = useState<string | null>(null);
  const [toolStatus, setToolStatus] = useState<string | null>(null);
  const [toolOutput, setToolOutput] = useState<string | null>(null);
  const [toolName, setToolName] = useState<string>("tool");
  const [traceEvents, setTraceEvents] = useState<TraceEvent[] | null>(null);
  const harFileRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!session || !info) {
      setReport(null);
      setVerdict(null);
      setStructMap(null);
      setLibs([]);
      setFormats([]);
      setCveState(null);
      setCveHits([]);
      setToolOutput(null);
      setTraceEvents(null);
      return;
    }
    let alive = true;
    void session.weaknesses().then((r: WeaknessReport) => alive && setReport(r)).catch(() => {});
    void session.verdict(lang).then((v: ProgramVerdict) => alive && setVerdict(v)).catch(() => {});
    void session.structureMap().then((m: StructureMap) => alive && setStructMap(m)).catch(() => {});
    void session.detectedLibraries().then((l: DetectedLibrary[]) => alive && setLibs(l)).catch(() => {});
    void session.externalFormats().then((f: ExternalFormatHint[]) => alive && setFormats(f)).catch(() => {});
    if (desktop) {
      void desktop.externalTools().then((et) => alive && setExtTools(et as Record<string, boolean>)).catch(() => {});
    }
    return () => {
      alive = false;
    };
  }, [session, info, lang]);

  if (!info || !report) return null;

  const saveTextFile = async (filename: string, text: string, ext: string, label: string, toastKey: "about.weak.savedHtml" | "about.weak.sbomSaved" | "about.weak.structSaved" | "about.weak.toolSaved") => {
    if (desktop) {
      const dest = await desktop.saveDialog(filename, [{ name: label, extensions: [ext] }]);
      if (!dest) return;
      await desktop.writeText(dest, text);
    } else {
      const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
    }
    toast(t(toastKey));
  };

  const stem = info.file_name.replace(/[^a-zA-Z0-9._-]/g, "_");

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
      await saveTextFile(`${stem}-report.html`, html, "html", "HTML", "about.weak.savedHtml");
    } catch {
      /* save cancelled or failed */
    }
  };

  const saveSbom = async () => {
    if (!session) return;
    try {
      const sbom = await session.sbom();
      await saveTextFile(`${stem}.sbom.cdx.json`, JSON.stringify(sbom, null, 2) + "\n", "json", "CycloneDX JSON", "about.weak.sbomSaved");
    } catch {
      /* cancelled */
    }
  };

  const checkCves = async () => {
    if (!desktop) return;
    const queryLibs = libs
      .filter((l) => Boolean(l.version) && (l.ecosystem === "Go" || l.ecosystem === "crates.io" || l.ecosystem === "OSS-Fuzz"))
      .slice(0, 30)
      .map((l) => ({
        name: l.name,
        version: l.version as string,
        ecosystem: l.ecosystem,
      }));
    setCveHits([]);
    if (queryLibs.length === 0) {
      setCveState(t("about.weak.cveOnlySystem"));
      return;
    }
    setCveState(t("about.weak.cveChecking"));
    const res = await desktop.checkCves(queryLibs);
    if (!res.ok) {
      setCveState(res.error ?? t("about.weak.cveError"));
      return;
    }
    const hits: CveHit[] = res.results.flatMap((r) =>
      r.vulns.map((v) => ({ name: r.name, version: r.version, id: v.id, summary: v.summary })),
    );
    setCveHits(hits);
    setCveState(hits.length ? null : t("about.weak.cveNone"));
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
      if (res.cancelled) {
        setToolStatus(res.error ?? null);
        return;
      }
      setToolStatus(res.ok ? t("about.weak.fridaOk") : (res.error ?? t("about.weak.fridaErr")));
      if (res.output) {
        setToolName("frida");
        setToolOutput(res.output);
        const parsed: TraceEvent[] = [];
        for (const line of res.output.split(/\r?\n/)) {
          try {
            const obj = JSON.parse(line) as { api?: string; arg0?: string; text?: string };
            if (obj?.api) {
              parsed.push({
                address: 0,
                module: "frida",
                api: obj.api,
                arg1: Number.parseInt(String(obj.arg0 || "0"), 16) || 0,
                arg2: 0,
                string_arg: obj.text || null,
              });
            }
          } catch {
            /* non-JSON line */
          }
        }
        if (parsed.length > 0) setTraceEvents(parsed);
      }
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
    setToolName(tool);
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

      {structMap && structMap.nodes.length > 0 && (
        <div className="struct-box">
          <div className="struct-head">
            <div>
              <strong>{t("about.weak.structTitle")}</strong>{" "}
              <span className="ab-muted small">
                {t("about.weak.structSummary", { nodes: structMap.nodes.length, edges: structMap.edges.length })}
              </span>
            </div>
            <div className="ab-toolbar">
              <button
                type="button"
                className="btn sm"
                onClick={() => void saveTextFile(`${stem}.structure.mmd`, structMap.mermaid, "mmd", "Mermaid", "about.weak.structSaved")}
              >
                {t("about.weak.structMermaid")}
              </button>
              <button
                type="button"
                className="btn sm"
                onClick={() => void saveTextFile(`${stem}.structure.json`, JSON.stringify(structMap, null, 2) + "\n", "json", "JSON", "about.weak.structSaved")}
              >
                {t("about.weak.structJson")}
              </button>
            </div>
          </div>
          <ul className="struct-nodes">
            {structMap.nodes.slice(0, 12).map((n) => (
              <li key={n.address}>
                <button type="button" className="link mono" onClick={() => void goto(n.address)}>
                  {n.name}
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="ab-h-row">
        <h2 id="ab-weak-h" className="ab-h">
          {t("about.weak.title")}
        </h2>
        <div className="ab-toolbar">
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

      {desktop && (
        <p className="ab-muted small">
          {t("about.weak.toolsAvail", {
            sandbox: t(extTools.sandbox ? "about.weak.toolInstalled" : "about.weak.toolMissing"),
            frida: t(extTools.frida ? "about.weak.toolInstalled" : "about.weak.toolMissing"),
            dbg: t("about.weak.toolInstalled"),
          })}
        </p>
      )}

      {cveState && <p className="ab-muted small">{cveState}</p>}
      {cveHits.length > 0 && (
        <ul className="cve-list">
          {cveHits.map((h) => (
            <li key={`${h.name}-${h.id}`} className="cve-item">
              <div>
                <strong className="mono">{h.id}</strong> · <span className="mono">{h.name}{h.version ? `@${h.version}` : ""}</span>
                {h.summary && <div className="ab-muted small">{h.summary}</div>}
              </div>
              {desktop && (
                <button
                  type="button"
                  className="btn sm"
                  onClick={() => void useStore.getState().askWeakness(`${h.id} (${h.name}${h.version ? `@${h.version}` : ""})`, h.summary || h.id, null)}
                >
                  {t("about.weak.triageBtn")}
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {toolStatus && <p className="ab-muted small">{toolStatus}</p>}
      {toolOutput && (
        <div className="ab-secs">
          <pre className="tool-output">{toolOutput}</pre>
          <div className="har-actions">
            <button
              type="button"
              className="btn sm"
              onClick={() => void saveTextFile(`${stem}.${toolName}.txt`, toolOutput, "txt", "Text", "about.weak.toolSaved")}
            >
              {t("about.weak.toolSave")}
            </button>
          </div>
        </div>
      )}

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
        <div className="har-box">
          <textarea
            className="input"
            rows={3}
            aria-label={t("about.weak.harLabel")}
            placeholder={t("about.weak.harLabel")}
            value={harInput}
            onChange={(e) => setHarInput(e.target.value)}
          />
          <div className="har-actions">
            <input
              ref={harFileRef}
              type="file"
              accept=".har,.json"
              aria-label={t("about.weak.harLoad")}
              hidden
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (!file) return;
                void file.text().then((txt) => setHarInput(txt)).catch(() => {});
                e.target.value = "";
              }}
            />
            <button type="button" className="btn sm" onClick={() => harFileRef.current?.click()}>
              {t("about.weak.harLoad")}
            </button>
            <button type="button" className="btn sm primary" onClick={() => void runHarLink()}>
              {t("about.weak.harRun")}
            </button>
          </div>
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
        <>
          <h3 className="ab-h2">{t("about.weak.formatsTitle")}</h3>
          <div className="format-cards">
            {formats.map((f) => {
              const installed = Boolean(extTools[f.tool]);
              return (
                <div key={f.kind} className="format-card">
                  <div className="format-card-head">
                    <strong className="mono">{f.tool}</strong>
                    {desktop && (
                      <span className={`format-badge${installed ? " ok" : ""}`}>
                        {t(installed ? "about.weak.toolInstalled" : "about.weak.toolMissing")}
                      </span>
                    )}
                  </div>
                  <div className="ab-muted small">{f.reason}</div>
                  {f.details && f.details.length > 0 && (
                    <ul className="format-details">
                      {f.details.map((d, idx) => (
                        <li key={idx} className="mono">{d}</li>
                      ))}
                    </ul>
                  )}
                  {desktop && (
                    <button type="button" className="btn sm" disabled={!installed} onClick={() => void runExtTool(f.tool)}>
                      {t("about.weak.runTool", { tool: f.tool })}
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        </>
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
