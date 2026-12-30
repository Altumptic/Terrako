import { useEffect, useMemo, useRef, useState } from "react";

import { useAppearance } from "../appearance";
import { desktop } from "../engine/client";
import { useT } from "../i18n";
import { useStore } from "../store";
import { buildTrainingPeBuffer } from "../trainingSample";
import { StitchDivider } from "../stitch/Divider";
import { useModal } from "./useModal";

interface GlossaryEntry {
  term: string;
  en: string;
  uk: string;
}

const GLOSSARY: GlossaryEntry[] = [
  { term: "ASLR", en: "Address Space Layout Randomization: loads code and data at random addresses on each run.", uk: "Випадкове розміщення адрес: завантажує код і дані за різними адресами при кожному запуску." },
  { term: "DEP / NX", en: "Data Execution Prevention: marks memory pages non-executable so data cannot run as code.", uk: "Запобігання виконанню даних: позначає сторінки пам'яті як невиконувані." },
  { term: "CFG", en: "Control Flow Graph (or Control Flow Guard): a graph of basic blocks, or a check on indirect calls.", uk: "Граф потоку керування (або захист непрямих викликів Control Flow Guard)." },
  { term: "SSA / C·SSA", en: "Static Single Assignment: each variable is assigned once, producing cleaner decompiled C.", uk: "Одноразове присвоєння: кожній змінній значення задається один раз, що дає чистіший C-код." },
  { term: "Xref", en: "Cross-reference: a place in code or data that calls, jumps to, or reads an address.", uk: "Перехресне посилання: місце в коді або даних, яке викликає чи читає адресу." },
  { term: "FLIRT", en: "Fast Library Identification and Recognition Technology: signatures for standard library functions.", uk: "Технологія розпізнавання відомих бібліотечних функцій за сигнатурами." },
  { term: "IAT / EAT", en: "Import / Export Address Table: functions a PE binary imports from or exports to other modules.", uk: "Таблиці імпорту / експорту: функції, які PE-файл бере з інших бібліотек або надає їм." },
  { term: "Entropy", en: "Measure of randomness in bytes (0–8): values near 8 often indicate packing or encryption.", uk: "Міра випадковості байтів (0–8): значення близько 8 часто вказують на пакувальник або шифрування." },
  { term: "Thunk", en: "A tiny wrapper function that forwards a call straight to an imported or target function.", uk: "Коротка функція-перехідник, яка одразу передає керування іншій або імпортованій функції." },
];

/** Help → Tutorial & Glossary: guided first analysis and searchable reverse-engineering terms. */
export function LearnDialog() {
  const t = useT();
  const open = useStore((s) => s.learnOpen);
  const lang = useAppearance((s) => s.prefs.lang);
  const [tab, setTab] = useState<"tour" | "glossary">("tour");
  const [query, setQuery] = useState("");
  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, open);

  useEffect(() => {
    if (!open) return;
    const key = (e: KeyboardEvent) => e.key === "Escape" && useStore.getState().set("learnOpen", false);
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [open]);

  const terms = useMemo(() => {
    const q = query.trim().toLowerCase();
    return GLOSSARY.filter((g) => !q || g.term.toLowerCase().includes(q) || g.en.toLowerCase().includes(q) || g.uk.toLowerCase().includes(q));
  }, [query]);

  if (!open) return null;
  const close = () => useStore.getState().set("learnOpen", false);
  const openSample = async () => {
    close();
    if (desktop) {
      const p = await desktop.trainingSamplePath();
      await useStore.getState().open({ kind: "path", path: p });
    } else {
      await useStore.getState().open({ kind: "bytes", name: "terrako-training.exe", bytes: buildTrainingPeBuffer() });
    }
  };

  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal shortcuts-dialog" role="dialog" aria-modal="true" aria-labelledby="learn-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="learn-title">
          {t("dlg.learn.title")}
        </h2>
        <StitchDivider kind="wave" className="dialog-band" />
        <div className="pref-seg" role="tablist">
          <button role="tab" aria-selected={tab === "tour"} className={`pref-seg-btn${tab === "tour" ? " on" : ""}`} onClick={() => setTab("tour")}>
            {t("dlg.learn.tabTour")}
          </button>
          <button role="tab" aria-selected={tab === "glossary"} className={`pref-seg-btn${tab === "glossary" ? " on" : ""}`} onClick={() => setTab("glossary")}>
            {t("dlg.learn.tabGlossary")}
          </button>
        </div>
        {tab === "tour" ? (
          <div className="shortcuts-scroll">
            <p className="muted small">{t("dlg.learn.intro")}</p>
            <ol className="small">
              <li>{t("dlg.learn.step1")}</li>
              <li>{t("dlg.learn.step2")}</li>
              <li>{t("dlg.learn.step3")}</li>
              <li>{t("dlg.learn.step4")}</li>
              <li>{t("dlg.learn.step5")}</li>
            </ol>
            <div className="pref-buttons">
              <button type="button" className="btn sm primary" onClick={() => void openSample()}>
                {t("dlg.learn.openSample")}
              </button>
            </div>
          </div>
        ) : (
          <>
            <input className="input" autoFocus aria-label={t("dlg.learn.filter")} placeholder={t("dlg.learn.filter")} value={query} onChange={(e) => setQuery(e.target.value)} />
            <div className="shortcuts-scroll">
              {terms.map((g) => (
                <div key={g.term} className="shortcut">
                  <strong>{g.term}</strong>
                  <span className="muted small">{lang === "uk" ? g.uk : g.en}</span>
                </div>
              ))}
            </div>
          </>
        )}
        <div className="modal-actions">
          <span className="muted small">{t("dlg.escClose")}</span>
          <button className="btn sm primary" onClick={close}>
            {t("dlg.done")}
          </button>
        </div>
      </div>
    </div>
  );
}
