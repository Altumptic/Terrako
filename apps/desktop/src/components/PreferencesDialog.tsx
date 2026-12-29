import { Cpu, FolderSync, Keyboard, Palette, RotateCcw, Search, SlidersHorizontal, Sparkles, Terminal, Trash2, User, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { useAppearance } from "../appearance";
import { CODE_COLOUR_PRESETS, CODE_SIZES, DEFAULTS, SCALES, deleteProfile, readProfiles, saveProfile, type DefaultTabPref, type PrefProfile, type PseudoModePref } from "../prefs";
import { DEFAULT_ANALYSIS, MIN_STRING_LENGTHS, readAnalysisOptions, saveAnalysisOptions, type AnalysisOptions } from "../analysisOptions";
import { desktop } from "../engine/client";
import { fmtAddr, useStore } from "../store";
import { StitchDivider } from "../stitch/Divider";
import { LANGS, useT, type Key } from "../i18n";
import { useIntro } from "../welcomeIntro";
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

type SectionId = "general" | "appearance" | "analysis" | "agents" | "shortcuts" | "profiles";

const NAV_ITEMS: { id: SectionId; label: Key; sub: Key; Icon: typeof SlidersHorizontal }[] = [
  { id: "general", label: "dlg.prefs.general", sub: "dlg.prefs.generalSub", Icon: SlidersHorizontal },
  { id: "appearance", label: "dlg.prefs.look", sub: "dlg.prefs.lookSub", Icon: Palette },
  { id: "analysis", label: "dlg.prefs.analysis", sub: "dlg.prefs.analysisSub", Icon: Cpu },
  { id: "agents", label: "dlg.prefs.agents", sub: "dlg.prefs.agentsSub", Icon: Sparkles },
  { id: "shortcuts", label: "dlg.prefs.shortcuts", sub: "dlg.prefs.shortcutsSub", Icon: Keyboard },
  { id: "profiles", label: "dlg.prefs.profiles", sub: "dlg.prefs.profilesSub", Icon: FolderSync },
];

/** Preferences: Antigravity-style two-column settings shell with live search, 6 themes, animations toggle, analysis & profiles. */
export function PreferencesDialog() {
  const t = useT();
  const open = useStore((s) => s.prefsOpen);
  const info = useStore((s) => s.info);
  const sidebarOpen = useStore((s) => s.sidebarOpen);
  const inspectorOpen = useStore((s) => s.inspectorOpen);
  const noreturn = useStore((s) => s.annotations.noreturn_functions) ?? [];
  const prefs = useAppearance((s) => s.prefs);
  const change = useAppearance((s) => s.setPrefs);
  const ref = useRef<HTMLDivElement>(null);
  const [analysis, setAnalysis] = useState<AnalysisOptions>(readAnalysisOptions);
  const [profiles, setProfiles] = useState<PrefProfile[]>(readProfiles);
  const [profileName, setProfileName] = useState("");
  const [section, setSection] = useState<SectionId>("general");
  const [query, setQuery] = useState("");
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

  const close = () => {
    useStore.getState().set("prefsOpen", false);
    void useStore.getState().applyAnalysisOptions();
  };
  const tune = (o: AnalysisOptions) => {
    setAnalysis(o);
    saveAnalysisOptions(o);
  };
  const openInstead = (dialog: "aiSettingsOpen" | "agentConnectOpen" | "agentTermOpen" | "ledgerOpen" | "shortcutsOpen" | "gitSyncOpen" | "profileOpen" | "learnOpen") => {
    close();
    useStore.getState().set(dialog, true);
  };

  const q = query.trim().toLowerCase();
  const matches = (...labels: string[]) => !q || labels.some((s) => s.toLowerCase().includes(q));
  const showSection = (id: SectionId) => (q ? true : section === id);
  const activeMeta = NAV_ITEMS.find((n) => n.id === section) ?? NAV_ITEMS[0];

  const generalHas =
    matches(t("pref.language"), t("lang.uk"), t("lang.en"), "language", "мова") ||
    matches(t("dlg.prefs.animations"), t("dlg.prefs.motion"), t("dlg.prefs.animationsDesc"), "motion", "animation") ||
    matches(t("dlg.prefs.startTab"), t("dlg.prefs.leftPanel"), t("dlg.prefs.rightPanel"), "panels", "панелі") ||
    matches(t("dlg.prefs.replayWelcome"), t("m.learn"), "welcome", "tutorial");

  const lookHas =
    matches(t("dlg.prefs.theme"), t("dlg.prefs.theme.vyshyvanka"), "vyshyvanka", "вишиванка", "theme", "тема") ||
    matches(t("dlg.prefs.size"), t("dlg.prefs.codeSize"), t("dlg.prefs.pseudoMode"), t("dlg.prefs.showBytes"), t("dlg.prefs.codeColours"), "zoom", "font", "code");

  const analysisHas =
    matches(t("dlg.prefs.gapScan"), t("dlg.prefs.libSig"), t("dlg.prefs.ssaVars"), t("dlg.prefs.ssaFacts"), t("dlg.prefs.minString"), t("dlg.prefs.noreturn"), "ssa", "analysis", "аналіз");

  const agentsHas =
    matches(t("dlg.prefs.showInspectorAi"), t("m.aiSettings"), t("m.aiConnect"), t("m.agentTerm"), t("m.aiLedger"), "ai", "mcp", "rea", "terminal", "claude", "codex");

  const shortcutsHas = matches(t("dlg.prefs.shortcuts"), t("dlg.shortcuts.title"), "hotkey", "keyboard", "клавіші");

  const profilesHas = matches(t("dlg.prefs.profiles"), t("m.profile"), t("dlg.git.title"), "profile", "git", "профіль");

  const anyMatch = !q || generalHas || lookHas || analysisHas || agentsHas || shortcutsHas || profilesHas;

  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal prefs prefs-shell" role="dialog" aria-modal="true" aria-labelledby="prefs-title" onMouseDown={(e) => e.stopPropagation()}>
        <aside className="prefs-nav" aria-label={t("dlg.prefs.title")}>
          <div className="prefs-search">
            <Search size={14} aria-hidden="true" />
            <input
              type="search"
              className="prefs-search-input"
              aria-label={t("dlg.prefs.search")}
              placeholder={t("dlg.prefs.search")}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <div className="prefs-nav-label">{t("dlg.prefs.title")}</div>
          <nav className="prefs-nav-list">
            {NAV_ITEMS.map(({ id, label, Icon }) => (
              <button
                key={id}
                type="button"
                className={`prefs-nav-item${!q && section === id ? " on" : ""}`}
                aria-current={!q && section === id ? "page" : undefined}
                onClick={() => {
                  setQuery("");
                  setSection(id);
                }}
              >
                <Icon size={15} aria-hidden="true" />
                <span>{t(label)}</span>
              </button>
            ))}
          </nav>
          <div className="prefs-nav-foot">
            <button
              type="button"
              className="btn sm ghost prefs-reset-btn"
              onClick={() => {
                change(DEFAULTS);
                tune(DEFAULT_ANALYSIS);
              }}
            >
              <RotateCcw size={13} aria-hidden="true" />
              <span>{t("dlg.prefs.reset")}</span>
            </button>
          </div>
        </aside>

        <section className="prefs-main">
          <header className="prefs-head">
            <div className="prefs-head-text">
              <h2 className="modal-title" id="prefs-title">
                {q ? t("dlg.prefs.title") : t(activeMeta.label)}
              </h2>
              <p className="prefs-sub">{q ? t("dlg.prefs.search") : t(activeMeta.sub)}</p>
            </div>
            <button type="button" className="prefs-close" aria-label={t("dlg.done")} title={t("dlg.escClose")} onClick={close}>
              <X size={16} aria-hidden="true" />
            </button>
          </header>
          <StitchDivider kind="star" className="prefs-stitch" />

          <div className="prefs-body">
            {!anyMatch && <p className="muted small">{t("dlg.prefs.noResults", { query })}</p>}

            {showSection("general") && generalHas && (
              <div className="prefs-sec">
                {q && <h3 className="pref-section">{t("dlg.prefs.general")}</h3>}
                <div className="pref-group">
                  {matches(t("pref.language"), t("lang.uk"), t("lang.en"), "language", "мова") && (
                    <div className="pref-row">
                      <div className="pref-label">
                        <label id="pref-lang">{t("pref.language")}</label>
                      </div>
                      <div className="pref-seg" role="radiogroup" aria-labelledby="pref-lang">
                        {LANGS.map((l) => (
                          <button key={l} role="radio" aria-checked={prefs.lang === l} lang={l} className={`pref-seg-btn${prefs.lang === l ? " on" : ""}`} onClick={() => change({ lang: l })}>
                            {t(l === "uk" ? "lang.uk" : "lang.en")}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                  {matches(t("dlg.prefs.animations"), t("dlg.prefs.motion"), t("dlg.prefs.animationsDesc"), "motion", "animation") && (
                    <div className="pref-row" title={t("dlg.prefs.motion")}>
                      <div className="pref-label">
                        <label htmlFor="pref-motion">
                          {t("dlg.prefs.animations")} <span className="tech">{t("dlg.prefs.motion.tech")}</span>
                        </label>
                        <span className="pref-desc">{t("dlg.prefs.animationsDesc")}</span>
                      </div>
                      <input id="pref-motion" type="checkbox" checked={!prefs.reduceMotion} onChange={(e) => change({ reduceMotion: !e.target.checked })} />
                    </div>
                  )}
                  {matches(t("dlg.prefs.startTab"), "start", "tab") && (
                    <div className="pref-row">
                      <div className="pref-label">
                        <label id="pref-start">{t("dlg.prefs.startTab")}</label>
                      </div>
                      <div className="pref-seg" role="radiogroup" aria-labelledby="pref-start">
                        {START_TABS.map((m) => (
                          <button key={m.id} role="radio" aria-checked={prefs.defaultTab === m.id} className={`pref-seg-btn${prefs.defaultTab === m.id ? " on" : ""}`} onClick={() => change({ defaultTab: m.id })}>
                            {t(m.label)}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </div>

                {matches(t("dlg.prefs.leftPanel"), t("dlg.prefs.rightPanel"), "panel", "панелі") && (
                  <div className="pref-group">
                    <div className="pref-row">
                      <div className="pref-label">
                        <label htmlFor="pref-left-panel">{t("dlg.prefs.leftPanel")}</label>
                      </div>
                      <input id="pref-left-panel" type="checkbox" checked={sidebarOpen} onChange={(e) => useStore.getState().set("sidebarOpen", e.target.checked)} />
                    </div>
                    <div className="pref-row">
                      <div className="pref-label">
                        <label htmlFor="pref-right-panel">{t("dlg.prefs.rightPanel")}</label>
                      </div>
                      <input id="pref-right-panel" type="checkbox" checked={inspectorOpen} onChange={(e) => useStore.getState().set("inspectorOpen", e.target.checked)} />
                    </div>
                  </div>
                )}

                {matches(t("dlg.prefs.replayWelcome"), t("m.learn"), "welcome", "tutorial") && (
                  <div className="pref-group">
                    <div className="pref-row">
                      <div className="pref-label">
                        <span>{t("dlg.prefs.replayWelcome")}</span>
                      </div>
                      <button
                        type="button"
                        className="btn sm"
                        onClick={() => {
                          close();
                          useStore.getState().close();
                          useIntro.getState().replay();
                        }}
                      >
                        {t("dlg.prefs.openCard")}
                      </button>
                    </div>
                    <div className="pref-row">
                      <div className="pref-label">
                        <span>{t("m.learn")}</span>
                      </div>
                      <button type="button" className="btn sm" onClick={() => openInstead("learnOpen")}>
                        {t("dlg.prefs.openCard")}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}

            {showSection("appearance") && lookHas && (
              <div className="prefs-sec">
                {q && <h3 className="pref-section">{t("dlg.prefs.look")}</h3>}
                {matches(t("dlg.prefs.theme"), t("dlg.prefs.theme.vyshyvanka"), "vyshyvanka", "вишиванка", "theme", "тема") && (
                  <div className="pref-group">
                    <div className="pref-row pref-themes">
                      <label id="pref-theme">
                        {t("dlg.prefs.theme")} <span className="tech">{t("dlg.prefs.theme.tech")}</span>
                      </label>
                      <ThemePicker labelledBy="pref-theme" />
                    </div>
                  </div>
                )}
                <div className="pref-group">
                  {matches(t("dlg.prefs.size"), "zoom", "size", "розмір") && (
                    <div className="pref-row">
                      <div className="pref-label">
                        <label id="pref-size">{t("dlg.prefs.size")}</label>
                      </div>
                      <div className="pref-seg" role="radiogroup" aria-labelledby="pref-size">
                        {SCALES.map((s) => (
                          <button key={s} role="radio" aria-checked={prefs.scale === s} className={`pref-seg-btn${prefs.scale === s ? " on" : ""}`} onClick={() => change({ scale: s })}>
                            {Math.round(s * 100)}%
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                  {matches(t("dlg.prefs.codeSize"), "code", "font") && (
                    <div className="pref-row">
                      <div className="pref-label">
                        <label id="pref-code">
                          {t("dlg.prefs.codeSize")} <span className="tech">{t("dlg.prefs.codeSize.tech")}</span>
                        </label>
                      </div>
                      <div className="pref-seg" role="radiogroup" aria-labelledby="pref-code">
                        {CODE_SIZES.map((s) => (
                          <button key={s} role="radio" aria-checked={prefs.codeSize === s} className={`pref-seg-btn${prefs.codeSize === s ? " on" : ""}`} onClick={() => change({ codeSize: s })}>
                            {s}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                  {matches(t("dlg.prefs.codeColours"), "color", "colour", "кольор") && (
                    <div className="pref-row">
                      <div className="pref-label">
                        <label id="pref-colours">{t("dlg.prefs.codeColours")}</label>
                      </div>
                      <div className="pref-seg" role="radiogroup" aria-labelledby="pref-colours">
                        {CODE_COLOUR_PRESETS.map((c) => (
                          <button key={c} role="radio" aria-checked={prefs.codeColours === c} className={`pref-seg-btn${prefs.codeColours === c ? " on" : ""}`} onClick={() => change({ codeColours: c })}>
                            {t(`dlg.prefs.codeColours.${c}`)}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                  {matches(t("dlg.prefs.pseudoMode"), "ssa", "pseudo") && (
                    <div className="pref-row">
                      <div className="pref-label">
                        <label id="pref-pseudo">{t("dlg.prefs.pseudoMode")}</label>
                      </div>
                      <div className="pref-seg" role="radiogroup" aria-labelledby="pref-pseudo">
                        {PSEUDO_MODES.map((m) => (
                          <button key={m.id} role="radio" aria-checked={prefs.defaultPseudoMode === m.id} className={`pref-seg-btn${prefs.defaultPseudoMode === m.id ? " on" : ""}`} onClick={() => change({ defaultPseudoMode: m.id })}>
                            {m.label}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                  {matches(t("dlg.prefs.showBytes"), "bytes", "байти") && (
                    <div className="pref-row">
                      <div className="pref-label">
                        <label htmlFor="pref-bytes">{t("dlg.prefs.showBytes")}</label>
                      </div>
                      <input id="pref-bytes" type="checkbox" checked={prefs.showBytesDefault} onChange={(e) => change({ showBytesDefault: e.target.checked })} />
                    </div>
                  )}
                </div>
              </div>
            )}

            {showSection("analysis") && analysisHas && (
              <div className="prefs-sec">
                {q && <h3 className="pref-section">{t("dlg.prefs.analysis")}</h3>}
                <div className="pref-group">
                  <div className="pref-row">
                    <div className="pref-label">
                      <label htmlFor="pref-gapScan">{t("dlg.prefs.gapScan")}</label>
                    </div>
                    <input id="pref-gapScan" type="checkbox" checked={analysis.gapScan} onChange={(e) => tune({ ...analysis, gapScan: e.target.checked })} />
                  </div>
                  <div className="pref-row">
                    <div className="pref-label">
                      <label htmlFor="pref-librarySignatures">{t("dlg.prefs.libSig")}</label>
                    </div>
                    <input id="pref-librarySignatures" type="checkbox" checked={analysis.librarySignatures} onChange={(e) => tune({ ...analysis, librarySignatures: e.target.checked })} />
                  </div>
                  <div className="pref-row">
                    <div className="pref-label">
                      <label htmlFor="pref-ssaVariables">
                        {t("dlg.prefs.ssaVars")} <span className="tech">{t("dlg.prefs.ssaVars.tech")}</span>
                      </label>
                    </div>
                    <input id="pref-ssaVariables" type="checkbox" checked={analysis.ssaVariables} onChange={(e) => tune({ ...analysis, ssaVariables: e.target.checked })} />
                  </div>
                  <div className="pref-row">
                    <div className="pref-label">
                      <label htmlFor="pref-ssaFacts">
                        {t("dlg.prefs.ssaFacts")} <span className="tech">{t("dlg.prefs.ssaFacts.tech")}</span>
                      </label>
                    </div>
                    <input id="pref-ssaFacts" type="checkbox" checked={analysis.ssaFacts} onChange={(e) => tune({ ...analysis, ssaFacts: e.target.checked })} />
                  </div>
                  <div className="pref-row">
                    <div className="pref-label">
                      <label id="pref-strings">{t("dlg.prefs.minString")}</label>
                    </div>
                    <div className="pref-seg" role="radiogroup" aria-labelledby="pref-strings">
                      {MIN_STRING_LENGTHS.map((n) => (
                        <button key={n} role="radio" aria-checked={analysis.minStringLength === n} className={`pref-seg-btn${analysis.minStringLength === n ? " on" : ""}`} onClick={() => tune({ ...analysis, minStringLength: n })}>
                          {n}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
                {info && noreturn.length > 0 && (
                  <div className="pref-group">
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
                  </div>
                )}
              </div>
            )}

            {showSection("agents") && agentsHas && (
              <div className="prefs-sec">
                {q && <h3 className="pref-section">{t("dlg.prefs.agents")}</h3>}
                <div className="pref-group">
                  <div className="pref-row">
                    <div className="pref-label">
                      <label htmlFor="pref-insp-ai">{t("dlg.prefs.showInspectorAi")}</label>
                    </div>
                    <input id="pref-insp-ai" type="checkbox" checked={prefs.showInspectorAi} onChange={(e) => change({ showInspectorAi: e.target.checked })} />
                  </div>
                </div>
                {desktop && (
                  <div className="pref-action-grid">
                    <button type="button" className="pref-action-card" onClick={() => openInstead("aiSettingsOpen")}>
                      <Sparkles size={16} aria-hidden="true" />
                      <strong>{t("m.aiSettings")}</strong>
                      <span className="pref-desc">{t("dlg.prefs.card.ai")}</span>
                    </button>
                    <button type="button" className="pref-action-card" onClick={() => openInstead("agentConnectOpen")}>
                      <Cpu size={16} aria-hidden="true" />
                      <strong>{t("m.aiConnect")}</strong>
                      <span className="pref-desc">{t("dlg.prefs.card.connect")}</span>
                    </button>
                    <button type="button" className="pref-action-card" onClick={() => openInstead("agentTermOpen")}>
                      <Terminal size={16} aria-hidden="true" />
                      <strong>{t("m.agentTerm")}</strong>
                      <span className="pref-desc">{t("dlg.prefs.card.term")}</span>
                    </button>
                    <button type="button" className="pref-action-card" onClick={() => openInstead("ledgerOpen")}>
                      <SlidersHorizontal size={16} aria-hidden="true" />
                      <strong>{t("m.aiLedger")}</strong>
                      <span className="pref-desc">{t("dlg.prefs.card.ledger")}</span>
                    </button>
                  </div>
                )}
              </div>
            )}

            {showSection("shortcuts") && shortcutsHas && (
              <div className="prefs-sec">
                {q && <h3 className="pref-section">{t("dlg.prefs.shortcuts")}</h3>}
                <div className="pref-group">
                  <div className="pref-row">
                    <div className="pref-label">
                      <span>{t("dlg.shortcuts.title")}</span>
                      <span className="pref-desc">{t("dlg.prefs.shortcutsSub")}</span>
                    </div>
                    <button type="button" className="btn sm primary" onClick={() => openInstead("shortcutsOpen")}>
                      {t("dlg.prefs.openCard")}
                    </button>
                  </div>
                </div>
              </div>
            )}

            {showSection("profiles") && profilesHas && (
              <div className="prefs-sec">
                {q && <h3 className="pref-section">{t("dlg.prefs.profiles")}</h3>}
                <div className="pref-group">
                  <div className="pref-row pref-profile-create">
                    <label htmlFor="pref-profile-name" className="pref-label">
                      {t("dlg.prefs.profiles")}
                    </label>
                    <div className="pref-profile-form">
                      <input
                        id="pref-profile-name"
                        className="input"
                        placeholder={t("dlg.prefs.profilePlaceholder")}
                        value={profileName}
                        onChange={(e) => setProfileName(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" && profileName.trim()) {
                            setProfiles(saveProfile(profileName, prefs));
                            setProfileName("");
                          }
                        }}
                      />
                      <button
                        type="button"
                        className="btn sm primary"
                        disabled={!profileName.trim()}
                        onClick={() => {
                          setProfiles(saveProfile(profileName, prefs));
                          setProfileName("");
                        }}
                      >
                        {t("dlg.prefs.profileSave")}
                      </button>
                    </div>
                  </div>
                  {profiles.length === 0 ? (
                    <div className="pref-row">
                      <span className="pref-desc">{t("dlg.prefs.profilesEmpty")}</span>
                    </div>
                  ) : (
                    profiles.map((pr) => (
                      <div key={pr.name} className="pref-row pref-profile-item">
                        <div className="pref-label">
                          <strong>{pr.name}</strong>
                          <span className="pref-desc">
                            {pr.prefs.lang.toUpperCase()} · {Math.round(pr.prefs.scale * 100)}% · {pr.prefs.codeSize}px
                          </span>
                        </div>
                        <div className="pref-profile-actions">
                          <button type="button" className="btn sm" onClick={() => change(pr.prefs)}>
                            {t("dlg.prefs.profileApply")}
                          </button>
                          <button
                            type="button"
                            className="icon-btn"
                            aria-label={t("dlg.prefs.profileDelete")}
                            title={t("dlg.prefs.profileDelete")}
                            onClick={() => setProfiles(deleteProfile(pr.name))}
                          >
                            <Trash2 size={14} aria-hidden="true" />
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </div>

                <div className="pref-action-grid">
                  <button type="button" className="pref-action-card" onClick={() => openInstead("profileOpen")}>
                    <User size={16} aria-hidden="true" />
                    <strong>{t("m.profile")}</strong>
                    <span className="pref-desc">{t("profile.nick")}</span>
                  </button>
                  {desktop && (
                    <button type="button" className="pref-action-card" onClick={() => openInstead("gitSyncOpen")}>
                      <FolderSync size={16} aria-hidden="true" />
                      <strong>{t("dlg.git.title")}</strong>
                      <span className="pref-desc">{t("dlg.prefs.card.git")}</span>
                    </button>
                  )}
                </div>
              </div>
            )}

            <p className="muted small prefs-note">{t("dlg.prefs.note")}</p>
          </div>
        </section>
      </div>
    </div>
  );
}
