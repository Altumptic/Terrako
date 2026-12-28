import { useEffect, useState } from "react";

import type { Session } from "../../engine/client";
import type { FileParts } from "../../engine/types";
import { useT } from "../../i18n";
import { useStore } from "../../store";
import { executionLevel, hasParts, versionRows } from "./logic";
import { useFormatSize } from "./shared";

/** Resources listed before "Show all". */
const FIRST = 50;

/** One request per state of the file: the view is mounted again on every tab change. */
const cache = new WeakMap<Session, { revision: number; parts: Promise<FileParts> }>();

function load(session: Session, revision: number): Promise<FileParts> {
  const hit = cache.get(session);
  if (hit?.revision === revision) return hit.parts;
  const parts = session.parts();
  cache.set(session, { revision, parts });
  return parts;
}

const hex = (n: number) => `0x${n.toString(16).toUpperCase()}`;

/** A file offset as a link to the byte view. */
function Offset({ at }: { at: number }) {
  const t = useT();
  const gotoOffset = useStore((s) => s.gotoOffset);
  return (
    <button type="button" className="link mono" onClick={() => gotoOffset(at)} aria-label={t("about.parts.open", { offset: hex(at) })}>
      {hex(at)}
    </button>
  );
}

/** What is inside the file besides code: version, rights, resources, appended and hidden data. */
export function Parts() {
  const t = useT();
  const session = useStore((s) => s.session)!;
  const revision = useStore((s) => s.revision);
  const size = useFormatSize();
  const [parts, setParts] = useState<FileParts | null>(null);
  const [all, setAll] = useState(false);

  useEffect(() => {
    let live = true;
    setParts(null);
    load(session, revision).then(
      (p) => live && setParts(p),
      () => {},
    );
    return () => {
      live = false;
    };
  }, [session, revision]);

  if (!parts || !hasParts(parts)) return null;
  const version = versionRows(parts.version);
  const level = executionLevel(parts.manifest?.level ?? null);
  const shown = all ? parts.resources : parts.resources.slice(0, FIRST);

  return (
    <section aria-labelledby="ab-parts-h" className="ab-secs ab-parts">
      <h2 id="ab-parts-h" className="ab-h">
        {t("about.parts")}
      </h2>
      {parts.warnings.map((w) => (
        <p key={w} className="ab-muted">
          {t(`about.parts.warn.${w}` as "about.parts.warn.hash_budget")}
        </p>
      ))}

      {(version.length > 0 || parts.file_version) && (
        <>
          <h3 className="ab-h2">{t("about.parts.version")}</h3>
          <dl className="ab-kv">
            {version.map((v) => (
              <div key={v.key}>
                <dt>{v.known ? t(`about.parts.v.${v.known}`) : v.key}</dt>
                <dd className="selectable">{v.value}</dd>
              </div>
            ))}
            {version.every((v) => v.key !== "FileVersion") && parts.file_version && (
              <div>
                <dt>{t("about.parts.v.FileVersion")}</dt>
                <dd className="selectable">{parts.file_version}</dd>
              </div>
            )}
          </dl>
        </>
      )}

      <dl className="ab-kv">
        {parts.manifest && level && (
          <div>
            <dt>{t("about.parts.rights")}</dt>
            <dd className={level === "asInvoker" ? undefined : "ab-attn"}>{t(`about.parts.level.${level}`)}</dd>
          </div>
        )}
        {parts.manifest && [parts.manifest.ui_access && t("about.parts.uiAccess"), parts.manifest.auto_elevate && t("about.parts.autoElevate")].filter(Boolean).map((text) => (
          <div key={String(text)}>
            <dt />
            <dd className="ab-attn">{text}</dd>
          </div>
        ))}
        {parts.certificate && (
          <div>
            <dt>{t("about.parts.signature")}</dt>
            <dd>
              <Offset at={parts.certificate.offset} /> · {t("about.parts.signature.value", { size: size(parts.certificate.size) })}
            </dd>
          </div>
        )}
        {parts.overlay && (
          <div>
            <dt>{t("about.parts.overlay")}</dt>
            <dd>
              <Offset at={parts.overlay.offset} /> · {size(parts.overlay.size)}
              {parts.overlay.magic && <span className="mono"> · {parts.overlay.magic}</span>}
              {parts.overlay.entropy != null && <span className="ab-dim"> · {t("about.details.entropyTotal", { value: parts.overlay.entropy.toFixed(2) })}</span>}
            </dd>
          </div>
        )}
      </dl>

      {parts.embedded.length > 0 && (
        <>
          <h3 className="ab-h2">{t("about.parts.embedded")}</h3>
          <ul className="ab-top">
            {parts.embedded.map((e) => (
              <li key={e.offset}>
                <span>
                  <span className="mono">{e.magic}</span> <Offset at={e.offset} />
                </span>
                <span className="ab-dim">
                  {size(e.size)}, {t(`about.parts.in.${e.within}`, { place: e.place })}
                </span>
              </li>
            ))}
          </ul>
        </>
      )}

      {parts.resources.length > 0 && (
        <>
          <h3 className="ab-h2">{t("about.parts.resources")}</h3>
          <div className="ab-scroll">
            <table className="ab-table">
              <thead>
                <tr>
                  <th scope="col">{t("about.parts.type")}</th>
                  <th scope="col">{t("about.parts.name")}</th>
                  <th scope="col" className="num">{t("about.parts.lang")}</th>
                  <th scope="col" className="num">{t("about.sections.size")}</th>
                  <th scope="col" className="num">{t("about.details.col.entropy")}</th>
                  <th scope="col" className="end">{t("about.details.col.offset")}</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((r, i) => (
                  <tr key={i} title={r.sha256 ? `SHA-256 ${r.sha256}` : undefined}>
                    <td className="mono">
                      {r.type_name}
                      {r.magic && <span className="ab-dim"> · {r.magic}</span>}
                    </td>
                    <td className="mono">{r.name}</td>
                    <td className="num">{r.lang ?? "—"}</td>
                    <td className="num">{size(r.size)}</td>
                    <td className="mono num">{r.entropy?.toFixed(2) ?? "—"}</td>
                    <td className="end">
                      <Offset at={r.offset} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {shown.length < parts.resources.length && (
            <button type="button" className="link" onClick={() => setAll(true)}>
              {t("about.parts.showAll", { count: parts.resources.length })}
            </button>
          )}
        </>
      )}

      {parts.go_modules.length > 0 && (
        <details>
          <summary>{t("about.parts.go", { count: parts.go_modules.length })}</summary>
          <ul className="ab-top">
            {parts.go_modules.map((d) => (
              <li key={d.path}>
                <span className="mono selectable">{d.path}</span>
                <span className="ab-dim mono selectable">
                  {d.version}
                  {d.replaced_by && ` (${t("about.parts.go.replaced", { path: d.replaced_by[0], version: d.replaced_by[1] })})`}
                </span>
              </li>
            ))}
          </ul>
        </details>
      )}

      {parts.rich.length > 0 && (
        <details>
          <summary>{t("about.parts.rich")}</summary>
          <table className="ab-table">
            <thead>
              <tr>
                <th scope="col">{t("about.parts.tool")}</th>
                <th scope="col" className="num">{t("about.parts.build")}</th>
                <th scope="col" className="num">{t("about.parts.objects")}</th>
              </tr>
            </thead>
            <tbody>
              {parts.rich.map((r, i) => (
                <tr key={i}>
                  <td className="mono">{hex(r.product)}</td>
                  <td className="mono num">{r.build}</td>
                  <td className="mono num">{r.count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      )}
    </section>
  );
}
