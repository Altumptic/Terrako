import { useEffect, useState } from "react";

import { desktop } from "../../engine/client";
import type { ExternalFormatHint, HarLink, WeaknessReport } from "../../engine/types";
import { useT } from "../../i18n";
import { readPrefs } from "../../prefs";
import { buildHtmlReport } from "../../reportHtml";
import { fmtAddr, useStore } from "../../store";

/** Overview section: dangerous code sites, missing protections, on-demand OSV CVE check, external format hints, and bilingual report copy. */
export function Weaknesses() {
  const t = useT();
  const info = useStore((s) => s.info);
  const triage = useStore((s) => s.triage);
  const session = useStore((s) => s.session);
  const goto = useStore((s) => s.goto);
  const toast = useStore((s) => s.toast);
  const [report, setReport] = useState<WeaknessReport | null>(null);
  const [formats, setFormats] = useState<ExternalFormatHint[]>([]);
  const [cveState, setCveState] = useState<string | null>(null);
  const [harOpen, setHarOpen] = useState(false);
  const [harInput, setHarInput] = useState("");
  const [harLinks, setHarLinks] = useState<HarLink[] | null>(null);
  const [harErr, setHarErr] = useState<string | null>(null);
  const [toolStatus, setToolStatus] = useState<string | null>(null);

  useEffect(() => {
    if (!session || !info) {
      setReport(null);
      setFormats([]);
      setCveState(null);
      return;
    }
    let alive = true;
    void session.weaknesses().then((r: WeaknessReport) => alive && setReport(r)).catch(() => {});
    void session.externalFormats().then((f: ExternalFormatHint[]) => alive && setFormats(f)).catch(() => {});
    return () => {
      alive = false;
    };
  }, [session, info]);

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
      const lang = readPrefs().lang;
      const md = await session.report(lang);
      const html = buildHtmlReport(info.file_name, info.hashes.sha256, md, lang);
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

  const checkCves = async () => {
    if (!desktop) return;
    const libs = (triage?.toolchain?.module ? [{ name: triage.toolchain.module }] : []).concat(
      info.imports.slice(0, 10).map((i) => ({ name: i.library.replace(/\.(dll|so|dylib)$/i, "") })),
    );
    setCveState(t("about.weak.cveChecking"));
    const res = await desktop.checkCves(libs);
    if (!res.ok) {
      setCveState(res.error ?? t("about.weak.cveError"));
      return;
    }
    const hits = res.results.flatMap((r) => r.vulns.map((v) => `${r.name}: ${v.id}`));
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
    const res = await desktop.sandboxRun(info.file_name);
    setToolStatus(res.ok ? (res.stdout || t("about.weak.sandboxOk")) : (res.reason ?? t("about.weak.sandboxRefused")));
  };

  const checkGit = async () => {
    if (!desktop) return;
    const res = await desktop.gitPickStatus();
    if (!res) return;
    if (!res.ok) {
      setToolStatus(res.error || t("about.weak.gitErr"));
      return;
    }
    setToolStatus(res.changes?.length ? res.changes.join(", ") : t("about.weak.gitClean"));
  };

  const runFrida = async () => {
    if (!desktop) return;
    const res = await desktop.fridaTrace(info.file_name);
    setToolStatus(res.ok ? (res.output || t("about.weak.fridaOk")) : (res.error ?? t("about.weak.fridaErr")));
  };

  return (
    <section aria-labelledby="ab-weak-h" className="ab-secs">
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
              <button type="button" className="btn sm" onClick={() => void checkSandbox()}>
                {t("about.weak.sandboxBtn")}
              </button>
              <button type="button" className="btn sm" onClick={() => void runFrida()}>
                {t("about.weak.fridaBtn")}
              </button>
              <button type="button" className="btn sm" onClick={() => void checkGit()}>
                {t("about.weak.gitBtn")}
              </button>
            </>
          )}
          <button type="button" className="btn sm" onClick={() => setHarOpen((v) => !v)}>
            {t("about.weak.harBtn")}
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
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </section>
  );
}
