import { useEffect, useRef, useState } from "react";

import { useAppearance } from "../appearance";
import { desktop } from "../engine/client";
import { useT } from "../i18n";
import { useStore } from "../store";
import { StitchDivider } from "../stitch/Divider";
import { useModal } from "./useModal";

/** Knowledge base export/import dialog with optional local Git init/status/commit. Works with or without Git. */
export function GitSyncDialog() {
  const t = useT();
  const open = useStore((s) => s.gitSyncOpen);
  const info = useStore((s) => s.info);
  const session = useStore((s) => s.session);
  const lang = useAppearance((s) => s.prefs.lang);
  const [dir, setDir] = useState("");
  const [msg, setMsg] = useState("");
  const [branch, setBranch] = useState<string | null>(null);
  const [commits, setCommits] = useState<string[]>([]);
  const [status, setStatus] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, open);

  const refreshGit = async (folder: string) => {
    const st = await desktop!.kbSync.gitStatus(folder);
    setBranch(st.branch ?? null);
    if (st.ok) {
      setStatus(st.changes?.length ? st.changes.join("\n") : t("dlg.git.clean"));
      const lg = await desktop!.kbSync.gitLog(folder, 6);
      setCommits(lg.ok ? lg.commits : []);
    } else {
      setCommits([]);
      setStatus(st.available ? (st.error ?? t("dlg.git.noRepo")) : t("dlg.git.noGit"));
    }
  };

  useEffect(() => {
    if (!open) return;
    if (dir && desktop) void refreshGit(dir);
    const key = (e: KeyboardEvent) => e.key === "Escape" && useStore.getState().set("gitSyncOpen", false);
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!open || !desktop) return null;
  const close = () => useStore.getState().set("gitSyncOpen", false);

  const pickDir = async () => {
    const p = await desktop!.kbSync.pickDir();
    if (!p) return;
    setDir(p);
    await refreshGit(p);
  };

  const exportAll = async () => {
    if (!dir) return;
    setBusy(true);
    try {
      const extra: Record<string, string> = {};
      if (session && info) {
        const stem = `${info.file_name.replace(/[^a-zA-Z0-9._-]/g, "_")}-${info.hashes.sha256.slice(0, 12)}`;
        const ann = await session.annotations();
        extra[`${stem}.annotations.json`] = JSON.stringify(ann, null, 2) + "\n";
        const sbom = await session.sbom();
        extra[`${stem}.sbom.cdx.json`] = JSON.stringify(sbom, null, 2) + "\n";
        const rep = await session.report(lang);
        extra[`${stem}.report.md`] = rep;
        const map = await session.structureMap();
        extra[`${stem}.structure.mmd`] = map.mermaid;
      }
      const res = await desktop!.kbSync.exportAll(dir, extra);
      if (res.ok) {
        const fCount = res.memory?.functions ?? 0;
        setStatus(t("dlg.git.exported", { count: fCount, files: (res.written ?? []).join(", ") || "—" }));
      } else {
        setStatus(res.error ?? t("dlg.git.err"));
      }
    } catch (e) {
      setStatus(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const importAll = async () => {
    if (!dir) return;
    setBusy(true);
    try {
      const res = await desktop!.kbSync.importAll(dir, info?.hashes.sha256);
      if (res.ok) {
        if (res.annotations && session) {
          await session.setAnnotations(res.annotations);
          await useStore.getState().afterEdit(false);
        }
        setStatus(t("dlg.git.imported", { added: res.memory?.added ?? 0, merged: res.memory?.merged ?? 0 }));
      } else {
        setStatus(res.error ?? t("dlg.git.err"));
      }
    } catch (e) {
      setStatus(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const initGit = async () => {
    if (!dir) return;
    setBusy(true);
    try {
      const res = await desktop!.kbSync.gitInit(dir);
      if (res.ok) await refreshGit(dir);
      else setStatus(res.error ?? t("dlg.git.err"));
    } finally {
      setBusy(false);
    }
  };

  const commitGit = async () => {
    if (!dir) return;
    setBusy(true);
    try {
      const res = await desktop!.kbSync.gitCommit(dir, msg || "Update Terrako knowledge base");
      if (res.ok) {
        setMsg("");
        await refreshGit(dir);
      } else {
        setStatus(res.error ?? t("dlg.git.err"));
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal shortcuts-dialog" role="dialog" aria-modal="true" aria-labelledby="git-sync-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="git-sync-title">
          {t("dlg.git.title")}
        </h2>
        <StitchDivider kind="wave" className="dialog-band" />
        <p className="muted small">{t("dlg.git.intro")}</p>
        <div className="pref-buttons">
          <input className="input mono" aria-label={t("dlg.git.dir")} placeholder={t("dlg.git.dir")} value={dir} onChange={(e) => setDir(e.target.value)} />
          <button type="button" className="btn sm" onClick={() => void pickDir()}>
            {t("dlg.git.pick")}
          </button>
        </div>
        <div className="pref-buttons">
          <button type="button" className="btn sm primary" disabled={!dir || busy} onClick={() => void exportAll()}>
            {t("dlg.git.export")}
          </button>
          <button type="button" className="btn sm" disabled={!dir || busy} onClick={() => void importAll()}>
            {t("dlg.git.import")}
          </button>
          <button type="button" className="btn sm" disabled={!dir || busy} onClick={() => void initGit()}>
            {t("dlg.git.init")}
          </button>
        </div>
        <div className="pref-buttons">
          <input className="input" aria-label={t("dlg.git.msg")} placeholder={t("dlg.git.msg")} value={msg} onChange={(e) => setMsg(e.target.value)} />
          <button type="button" className="btn sm" disabled={!dir || busy} onClick={() => void commitGit()}>
            {t("dlg.git.commit")}
          </button>
        </div>
        {branch && <p className="muted small mono">{t("dlg.git.branch", { branch })}</p>}
        {status && <pre className="tool-output">{status}</pre>}
        {commits.length > 0 && (
          <>
            <div className="muted small">{t("dlg.git.commits")}</div>
            <pre className="tool-output">{commits.join("\n")}</pre>
          </>
        )}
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
