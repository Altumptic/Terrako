import { useEffect, useMemo, useRef, useState } from "react";

import { useAppearance } from "../appearance";
import { comboFromEvent, shortcutGroups } from "../shortcuts";
import { useT } from "../i18n";
import { useStore } from "../store";
import { useModal } from "./useModal";

/** Help → Keyboard shortcuts: every shortcut, filterable, with click-to-rebind for core actions. */
export function ShortcutsDialog() {
  const t = useT();
  const open = useStore((s) => s.shortcutsOpen);
  const keybindings = useAppearance((s) => s.prefs.keybindings);
  const setPrefs = useAppearance((s) => s.setPrefs);
  const [query, setQuery] = useState("");
  const [recording, setRecording] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setRecording(null);
    const key = (e: KeyboardEvent) => {
      if (recording) {
        if (e.key === "Escape") {
          setRecording(null);
          return;
        }
        const combo = comboFromEvent(e);
        if (!combo) return;
        e.preventDefault();
        e.stopPropagation();
        setPrefs({ keybindings: { ...useAppearance.getState().prefs.keybindings, [recording]: combo } });
        setRecording(null);
        return;
      }
      if (e.key === "Escape") useStore.getState().set("shortcutsOpen", false);
    };
    window.addEventListener("keydown", key, true);
    return () => window.removeEventListener("keydown", key, true);
  }, [open, recording, setPrefs]);

  const groups = useMemo(() => {
    const q = query.trim().toLowerCase();
    return shortcutGroups(t, keybindings)
      .map((g) => ({
        ...g,
        items: g.items.filter((i) => !q || i.what.toLowerCase().includes(q) || i.keys.toLowerCase().includes(q) || g.title.toLowerCase().includes(q)),
      }))
      .filter((g) => g.items.length > 0);
  }, [query, t, keybindings]);

  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, open);
  if (!open) return null;
  const close = () => useStore.getState().set("shortcutsOpen", false);
  const hasCustom = Object.keys(keybindings ?? {}).length > 0;
  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal shortcuts-dialog" role="dialog" aria-modal="true" aria-labelledby="shortcuts-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="shortcuts-title">
          {t("dlg.shortcuts.title")}
        </h2>
        <input className="input" autoFocus placeholder={t("dlg.shortcuts.filter")} aria-label={t("dlg.shortcuts.filterLabel")} value={query} onChange={(e) => setQuery(e.target.value)} />
        <div className="shortcuts-scroll">
          {groups.length === 0 && <p className="muted small">{t("dlg.shortcuts.none", { query })}</p>}
          {groups.map((g) => (
            <section key={g.title}>
              <div className="section-title">{g.title}</div>
              {g.items.map((i) => (
                <div key={g.title + (i.id ?? i.defaultKeys)} className="shortcut">
                  <span>{i.what}</span>
                  {i.id ? (
                    <button
                      type="button"
                      className={`btn sm shortcut-rec${recording === i.id ? " active" : ""}`}
                      onClick={() => setRecording((r) => (r === i.id ? null : i.id!))}
                    >
                      {recording === i.id ? t("dlg.shortcuts.pressKey") : i.keys}
                    </button>
                  ) : (
                    <span className="keys">
                      {i.keys.split("+").map((p) => (
                        <span key={p} className="kbd">
                          {p}
                        </span>
                      ))}
                    </span>
                  )}
                </div>
              ))}
            </section>
          ))}
        </div>
        <div className="modal-actions">
          {hasCustom ? (
            <button type="button" className="btn sm" onClick={() => setPrefs({ keybindings: {} })}>
              {t("dlg.shortcuts.reset")}
            </button>
          ) : (
            <span className="muted small">{t("dlg.escClose")}</span>
          )}
          <button className="btn sm primary" onClick={close}>
            {t("dlg.done")}
          </button>
        </div>
      </div>
    </div>
  );
}
