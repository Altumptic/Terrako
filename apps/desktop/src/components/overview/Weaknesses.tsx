import { useEffect, useState } from "react";

import type { WeaknessReport } from "../../engine/types";
import { useT } from "../../i18n";
import { readPrefs } from "../../prefs";
import { fmtAddr, useStore } from "../../store";

/** Overview section: dangerous code sites & missing protections with clickable addresses, plus bilingual Markdown report copy. */
export function Weaknesses() {
  const t = useT();
  const info = useStore((s) => s.info);
  const session = useStore((s) => s.session);
  const goto = useStore((s) => s.goto);
  const toast = useStore((s) => s.toast);
  const [report, setReport] = useState<WeaknessReport | null>(null);

  useEffect(() => {
    if (!session || !info) {
      setReport(null);
      return;
    }
    let alive = true;
    void session.weaknesses().then((r: WeaknessReport) => alive && setReport(r)).catch(() => {});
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

  return (
    <section aria-labelledby="ab-weak-h" className="ab-secs">
      <div className="ab-h-row">
        <h2 id="ab-weak-h" className="ab-h">
          {t("about.weak.title")}
        </h2>
        <button type="button" className="btn sm" onClick={() => void copyReport()}>
          {t("about.weak.copyReport")}
        </button>
      </div>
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
