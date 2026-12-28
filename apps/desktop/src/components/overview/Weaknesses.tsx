import { useEffect, useState } from "react";

import { desktop } from "../../engine/client";
import type { ExternalFormatHint, WeaknessReport } from "../../engine/types";
import { useT } from "../../i18n";
import { readPrefs } from "../../prefs";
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

  return (
    <section aria-labelledby="ab-weak-h" className="ab-secs">
      <div className="ab-h-row">
        <h2 id="ab-weak-h" className="ab-h">
          {t("about.weak.title")}
        </h2>
        <div className="ab-h-row">
          {desktop && (
            <button type="button" className="btn sm" onClick={() => void checkCves()}>
              {t("about.weak.checkCve")}
            </button>
          )}
          <button type="button" className="btn sm" onClick={() => void copyReport()}>
            {t("about.weak.copyReport")}
          </button>
        </div>
      </div>
      {cveState && <p className="ab-muted small">{cveState}</p>}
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
