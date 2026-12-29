import { useEffect, useRef, useState } from "react";

import { useAppearance } from "../appearance";
import { LANGS, useT } from "../i18n";
import { useProfile } from "../profile";
import { Sewing } from "../stitch/Sewing";
import { StitchBand } from "../stitch/StitchBand";
import { isStill, useIntro } from "../welcomeIntro";
import { AppIcon } from "./Logo";
import { ThemePicker } from "./ThemePicker";

/** How long the band and the square take to be sewn. */
const SCENE_MS = 2000;

/**
 * The first screen of the first start: a band and a square sew themselves in, once, and then language, nickname and
 * theme can be chosen. A click or a key finishes the scene at once; Skip leaves. It is not a modal window: the
 * settings menu, dropping a file and Ctrl+O work as usual.
 */
export function WelcomeIntro({ onOpen }: { onOpen: () => void }) {
  const t = useT();
  const lang = useAppearance((s) => s.prefs.lang);
  const setPrefs = useAppearance((s) => s.setPrefs);
  const [nick, setNick] = useState(() => useProfile.getState().nick);
  const [done, setDone] = useState(() => isStill({ media: window.matchMedia("(prefers-reduced-motion: reduce)").matches, attr: document.documentElement.dataset.motion }));
  const skip = useRef<HTMLButtonElement>(null);

  // After the frame in which a closing menu gives the focus back to its button.
  useEffect(() => {
    const frame = requestAnimationFrame(() => skip.current?.focus({ preventScroll: true }));
    return () => cancelAnimationFrame(frame);
  }, []);

  useEffect(() => {
    if (done) return;
    const finish = () => setDone(true);
    const timer = setTimeout(finish, SCENE_MS);
    window.addEventListener("keydown", finish);
    // "click", not "pointerdown": finishing moves Skip down, and a press that moves its target is never a click.
    window.addEventListener("click", finish);
    return () => {
      clearTimeout(timer);
      window.removeEventListener("keydown", finish);
      window.removeEventListener("click", finish);
    };
  }, [done]);

  return (
    <section className={`intro${done ? " done" : ""}`} aria-labelledby="intro-title">
      <div className="intro-band">
        <StitchBand kind="star" cell={2} />
      </div>
      <div className="intro-emblem">
        <AppIcon size={40} className="intro-sun" />
        <Sewing size={116} ringMs={100} />
      </div>
      <h1 id="intro-title" className="intro-title">
        {t("intro.title")}
      </h1>
      <p className="tagline">{t("welcome.tagline")}</p>

      {done && (
        <div className="intro-card">
          <div className="pref-row">
            <span id="intro-lang">{t("pref.language")}</span>
            <div className="pref-seg" role="radiogroup" aria-labelledby="intro-lang">
              {LANGS.map((l) => (
                <button key={l} role="radio" aria-checked={lang === l} lang={l} className={`pref-seg-btn${lang === l ? " on" : ""}`} onClick={() => setPrefs({ lang: l })}>
                  {t(l === "uk" ? "lang.uk" : "lang.en")}
                </button>
              ))}
            </div>
          </div>
          <div className="pref-row">
            <label htmlFor="intro-nick">{t("profile.nick")}</label>
            <input
              id="intro-nick"
              className="input"
              maxLength={64}
              autoComplete="off"
              spellCheck={false}
              value={nick}
              onChange={(e) => {
                setNick(e.target.value);
                useProfile.getState().setNick(e.target.value);
              }}
            />
          </div>
          <div className="pref-row pref-themes">
            <span id="intro-theme">{t("dlg.prefs.theme")}</span>
            <ThemePicker labelledBy="intro-theme" />
          </div>
        </div>
      )}

      <div className="intro-actions">
        {done && (
          <button className="btn primary" onClick={onOpen}>
            {t("welcome.open")}
          </button>
        )}
        <button ref={skip} className="btn" onClick={() => useIntro.getState().close()}>
          {t("intro.skip")}
        </button>
      </div>
    </section>
  );
}
