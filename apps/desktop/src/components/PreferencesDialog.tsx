import { useEffect, useRef, useState } from "react";

import { useAppearance } from "../appearance";
import { CODE_COLOUR_PRESETS, CODE_SIZES, DEFAULTS, SCALES, deleteProfile, readProfiles, saveProfile, type DefaultTabPref, type PrefProfile, type PseudoModePref } from "../prefs";
import { DEFAULT_ANALYSIS, MIN_STRING_LENGTHS, readAnalysisOptions, saveAnalysisOptions, type AnalysisOptions } from "../analysisOptions";
import { desktop } from "../engine/client";
import { fmtAddr, useStore } from "../store";
import { StitchDivider } from "../stitch/Divider";
import { LANGS, useT, type Key } from "../i18n";
import { ThemePicker } from "./ThemePicker";
import { useModal } from "./useModal";

const START_TABS: { id: DefaultTabPref; label: Key }[] = [
  { id: "overview", label: "tab.about" },
  { id: "disasm", label: "tab.code" },
  { id: "pseudo", label: "tab.pseudo" },
];

const PSEUDO_MODES: { id: PseudoModePref; label: string }[] = [
  { id: "cssa", label: "C·SSA" },
  { id: "c", label: "C" },
  { id: "ssa", label: "SSA" },
];

/** Preferences: language, theme (with high contrast), interface size, reduced motion and analysis options. Kept on this machine only. */
export function PreferencesDialog() {
  const t = useT();
  const open = useStore((s) => s.prefsOpen);
  const info = useStore((s) => s.info);
  const noreturn = useStore((s) => s.annotations.noreturn_functions) ?? [];
  const prefs = useAppearance((s) => s.prefs);
  const change = useAppearance((s) => s.setPrefs);
  const ref = useRef<HTMLDivElement>(null);
  const [analysis, setAnalysis] = useState<AnalysisOptions>(readAnalysisOptions);
  const [profiles, setProfiles] = useState<PrefProfile[]>(readProfiles);
  const [profileName, setProfileName] = useState("");
  const [tab, setTab] = useState<"look" | "analysis" | "ai" | "profiles">("look");
  useModal(ref, open);

  useEffect(() => {
    if (!open) return;
    const key = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      useStore.getState().set("prefsOpen", false);
      void useStore.getState().applyAnalysisOptions();
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [open]);

  if (!open) return null;
  // Analysis options take effect when the dialog closes, so that several changes cost one re-analysis.
  const close = () => {
    useStore.getState().set("prefsOpen", false);
    void useStore.getState().applyAnalysisOptions();
  };
  const tune = (o: AnalysisOptions) => {
    setAnalysis(o);
    saveAnalysisOptions(o);
  };
  /** Closes this dialog first: only one dialog is open at a time. */
  const openInstead = (dialog: "aiSettingsOpen" | "agentConnectOpen" | "ledgerOpen" | "shortcutsOpen" | "gitSyncOpen") => {
    close();
    useStore.getState().set(dialog, true);
  };
  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal prefs" role="dialog" aria-modal="true" aria-labelledby="prefs-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="prefs-title">
          {t("dlg.prefs.title")}
        </h2>
        <StitchDivider kind="star" className="dialog-band" />
        <div className="about-tabs" role="tablist" aria-label={t("dlg.prefs.title")}>
          <button role="tab" aria-selected={tab === "look"} className={`about-tab${tab === "look" ? " on" : ""}`} onClick={() => setTab("look")}>{t("dlg.prefs.look")}</button>
          <button role="tab" aria-selected={tab === "analysis"} className={`about-tab${tab === "analysis" ? " on" : ""}`} onClick={() => setTab("analysis")}>{t("dlg.prefs.analysis")}</button>
          <button role="tab" aria-selected={tab === "ai"} className={`about-tab${tab === "ai" ? " on" : ""}`} onClick={() => setTab("ai")}>{t("dlg.prefs.agents")}</button>
          <button role="tab" aria-selected={tab === "profiles"} className={`about-tab${tab === "profiles" ? " on" : ""}`} onClick={() => setTab("profiles")}>{t("dlg.prefs.profiles")}</button>
        </div>
        {tab === "look" && (
          <>
        <div className="pref-row">
          <label id="pref-lang">{t("pref.language")}</label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-lang">
            {LANGS.map((l) => (
              <button key={l} role="radio" aria-checked={prefs.lang === l} lang={l} className={`pref-seg-btn${prefs.lang === l ? " on" : ""}`} onClick={() => change({ lang: l })}>
                {t(l === "uk" ? "lang.uk" : "lang.en")}
              </button>
            ))}
          </div>
        </div>
        <div className="pref-row pref-themes">
          <label id="pref-theme">
            {t("dlg.prefs.theme")} <span className="tech">{t("dlg.prefs.theme.tech")}</span>
          </label>
          <ThemePicker labelledBy="pref-theme" />
        </div>
        <div className="pref-row">
          <label id="pref-size">{t("dlg.prefs.size")}</label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-size">
            {SCALES.map((s) => (
              <button key={s} role="radio" aria-checked={prefs.scale === s} className={`pref-seg-btn${prefs.scale === s ? " on" : ""}`} onClick={() => change({ scale: s })}>
                {Math.round(s * 100)}%
              </button>
            ))}
          </div>
        </div>
        <div className="pref-row">
          <label id="pref-code">
            {t("dlg.prefs.codeSize")} <span className="tech">{t("dlg.prefs.codeSize.tech")}</span>
          </label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-code">
            {CODE_SIZES.map((s) => (
              <button key={s} role="radio" aria-checked={prefs.codeSize === s} className={`pref-seg-btn${prefs.codeSize === s ? " on" : ""}`} onClick={() => change({ codeSize: s })}>
                {s}
              </button>
            ))}
          </div>
        </div>
        <div className="pref-row">
          <label htmlFor="pref-motion">
            {t("dlg.prefs.motion")} <span className="tech">{t("dlg.prefs.motion.tech")}</span>
          </label>
          <input id="pref-motion" type="checkbox" checked={prefs.reduceMotion} onChange={(e) => change({ reduceMotion: e.target.checked })} />
        </div>
        <div className="pref-row">
          <label id="pref-start">{t("dlg.prefs.startTab")}</label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-start">
            {START_TABS.map((m) => (
              <button key={m.id} role="radio" aria-checked={prefs.defaultTab === m.id} className={`pref-seg-btn${prefs.defaultTab === m.id ? " on" : ""}`} onClick={() => change({ defaultTab: m.id })}>
                {t(m.label)}
              </button>
            ))}
          </div>
        </div>
        <div className="pref-row">
          <label id="pref-pseudo">{t("dlg.prefs.pseudoMode")}</label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-pseudo">
            {PSEUDO_MODES.map((m) => (
              <button key={m.id} role="radio" aria-checked={prefs.defaultPseudoMode === m.id} className={`pref-seg-btn${prefs.defaultPseudoMode === m.id ? " on" : ""}`} onClick={() => change({ defaultPseudoMode: m.id })}>
                {m.label}
              </button>
            ))}
          </div>
        </div>
        <div className="pref-row">
          <label htmlFor="pref-bytes">{t("dlg.prefs.showBytes")}</label>
          <input id="pref-bytes" type="checkbox" checked={prefs.showBytesDefault} onChange={(e) => change({ showBytesDefault: e.target.checked })} />
        </div>
        <div className="pref-row">
          <label id="pref-colours">{t("dlg.prefs.codeColours")}</label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-colours">
            {CODE_COLOUR_PRESETS.map((c) => (
              <button key={c} role="radio" aria-checked={prefs.codeColours === c} className={`pref-seg-btn${prefs.codeColours === c ? " on" : ""}`} onClick={() => change({ codeColours: c })}>
                {t(`dlg.prefs.codeColours.${c}`)}
              </button>
            ))}
          </div>
        </div>
          </>
        )}
        {tab === "profiles" && (
        <div className="pref-row">
          <label htmlFor="pref-profile-name">{t("dlg.prefs.profiles")}</label>
          <div className="pref-buttons">
            <input
              id="pref-profile-name"
              className="input sm"
              placeholder={t("dlg.prefs.profilePlaceholder")}
              value={profileName}
              onChange={(e) => setProfileName(e.target.value)}
            />
            <button
              type="button"
              className="btn sm"
              disabled={!profileName.trim()}
              onClick={() => {
                setProfiles(saveProfile(profileName, prefs));
                setProfileName("");
              }}
            >
              {t("dlg.prefs.profileSave")}
            </button>
            {profiles.map((pr) => (
              <span key={pr.name} className="pref-buttons">
                <button type="button" className="btn sm" onClick={() => change(pr.prefs)}>
                  {pr.name}
                </button>
                <button type="button" className="btn sm" aria-label={t("dlg.prefs.profileDelete")} onClick={() => setProfiles(deleteProfile(pr.name))}>
                  ×
                </button>
              </span>
            ))}
          </div>
        </div>
        )}
        {tab === "analysis" && (
          <>
        <div className="pref-row">
          <label htmlFor="pref-gapScan">{t("dlg.prefs.gapScan")}</label>
          <input id="pref-gapScan" type="checkbox" checked={analysis.gapScan} onChange={(e) => tune({ ...analysis, gapScan: e.target.checked })} />
        </div>
        <div className="pref-row">
          <label htmlFor="pref-librarySignatures">{t("dlg.prefs.libSig")}</label>
          <input id="pref-librarySignatures" type="checkbox" checked={analysis.librarySignatures} onChange={(e) => tune({ ...analysis, librarySignatures: e.target.checked })} />
        </div>
        <div className="pref-row">
          <label htmlFor="pref-ssaVariables">
            {t("dlg.prefs.ssaVars")} <span className="tech">{t("dlg.prefs.ssaVars.tech")}</span>
          </label>
          <input id="pref-ssaVariables" type="checkbox" checked={analysis.ssaVariables} onChange={(e) => tune({ ...analysis, ssaVariables: e.target.checked })} />
        </div>
        <div className="pref-row">
          <label htmlFor="pref-ssaFacts">
            {t("dlg.prefs.ssaFacts")} <span className="tech">{t("dlg.prefs.ssaFacts.tech")}</span>
          </label>
          <input id="pref-ssaFacts" type="checkbox" checked={analysis.ssaFacts} onChange={(e) => tune({ ...analysis, ssaFacts: e.target.checked })} />
        </div>
        <div className="pref-row">
          <label id="pref-strings">{t("dlg.prefs.minString")}</label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-strings">
            {MIN_STRING_LENGTHS.map((n) => (
              <button key={n} role="radio" aria-checked={analysis.minStringLength === n} className={`pref-seg-btn${analysis.minStringLength === n ? " on" : ""}`} onClick={() => tune({ ...analysis, minStringLength: n })}>
                {n}
              </button>
            ))}
          </div>
        </div>
        {info && noreturn.length > 0 && (
          <div className="pref-row">
            <span>{t("dlg.prefs.noreturn")}</span>
            <div className="pref-noreturn">
              {noreturn.map((va) => (
                <button key={va} type="button" className="btn sm" title={t("m.unmarkNoreturn")} onClick={() => void useStore.getState().setNoreturn(va, false)}>
                  <span className="mono">{fmtAddr(va, info)}</span> ×
                </button>
              ))}
            </div>
          </div>
        )}
          </>
        )}
        {tab === "ai" && (
          <>
            <div className="pref-row">
              <label htmlFor="pref-insp-ai">{t("dlg.prefs.showInspectorAi")}</label>
              <input id="pref-insp-ai" type="checkbox" checked={prefs.showInspectorAi} onChange={(e) => change({ showInspectorAi: e.target.checked })} />
            </div>
            {desktop && (
              <div className="pref-buttons">
                <button type="button" className="btn sm" onClick={() => openInstead("aiSettingsOpen")}>
                  {t("m.aiSettings")}
                </button>
                <button type="button" className="btn sm" onClick={() => openInstead("agentConnectOpen")}>
                  {t("m.aiConnect")}
                </button>
                <button type="button" className="btn sm" onClick={() => openInstead("ledgerOpen")}>
                  {t("m.aiLedger")}
                </button>
                <button type="button" className="btn sm" onClick={() => openInstead("gitSyncOpen")}>
                  {t("dlg.git.title")}
                </button>
                <button type="button" className="btn sm" onClick={() => openInstead("shortcutsOpen")}>
                  {t("dlg.shortcuts.title")}
                </button>
              </div>
            )}
          </>
        )}
        <p className="muted small">{t("dlg.prefs.note")}</p>
        <div className="modal-actions">
          <button className="btn sm" onClick={() => { change(DEFAULTS); tune(DEFAULT_ANALYSIS); }}>
            {t("dlg.prefs.reset")}
          </button>
          <button className="btn sm primary" onClick={close}>
            {t("dlg.done")}
          </button>
        </div>
      </div>
    </div>
  );
}
