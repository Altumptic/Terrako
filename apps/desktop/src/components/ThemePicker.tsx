import { selectedCard, THEME_CARD_IDS, useAppearance, type ThemeCard } from "../appearance";
import { useT, type Key } from "../i18n";

export const THEME_LABELS: Record<ThemeCard, Key> = {
  system: "dlg.prefs.theme.system",
  light: "dlg.prefs.theme.light",
  dark: "dlg.prefs.theme.dark",
  "hc-light": "dlg.prefs.theme.hcLight",
  "hc-dark": "dlg.prefs.theme.hcDark",
  vyshyvanka: "dlg.prefs.theme.vyshyvanka",
  "vyshyvanka-night": "dlg.prefs.theme.vyshyvankaNight",
};

/** A small drawing of a theme in its own colours (tokens of [data-swatch] in app.css): window, panel, a line of text, the accent. */
function Half({ theme }: { theme: Exclude<ThemeCard, "system"> }) {
  return (
    <span className="sw-half" data-swatch={theme}>
      <span className="sw-panel">
        <span className="sw-text" />
        <span className="sw-accent" />
      </span>
    </span>
  );
}

/** System and the six themes as cards. The chosen one has a thicker border and bold text, so it does not rest on colour. */
export function ThemePicker({ labelledBy }: { labelledBy: string }) {
  const t = useT();
  const selected = useAppearance((s) => selectedCard(s.themePref, s.prefs));
  const pick = useAppearance((s) => s.pickTheme);
  return (
    <div className="theme-cards" role="radiogroup" aria-labelledby={labelledBy}>
      {THEME_CARD_IDS.map((id) => (
        <button key={id} type="button" role="radio" aria-checked={selected === id} className={`theme-card${selected === id ? " on" : ""}`} onClick={() => pick(id)}>
          <span className="theme-swatch" aria-hidden="true">
            {id === "system" ? (
              <>
                <Half theme="light" />
                <Half theme="dark" />
              </>
            ) : (
              <Half theme={id} />
            )}
          </span>
          <span>{t(THEME_LABELS[id])}</span>
        </button>
      ))}
    </div>
  );
}
