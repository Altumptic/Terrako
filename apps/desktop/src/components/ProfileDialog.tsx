import { useEffect, useRef, useState } from "react";

import { useT } from "../i18n";
import { cleanNick, useProfile } from "../profile";
import { useStore } from "../store";
import { WordSquare } from "./ProfileBadge";
import { useModal } from "./useModal";

/** Settings → Profile: a nickname and the icon sewn from it, kept on this computer only. */
export function ProfileDialog() {
  const open = useStore((s) => s.profileOpen);
  // Mounted only while open, so the field starts from the stored name each time.
  return open ? <ProfileForm /> : null;
}

function ProfileForm() {
  const t = useT();
  const saved = useProfile((s) => s.nick);
  const [value, setValue] = useState(saved);
  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, true);
  const close = () => useStore.getState().set("profileOpen", false);
  const save = (nick: string) => {
    useProfile.getState().setNick(nick);
    close();
  };
  const preview = cleanNick(value);

  useEffect(() => {
    const key = (e: KeyboardEvent) => e.key === "Escape" && useStore.getState().set("profileOpen", false);
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);

  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal profile" role="dialog" aria-modal="true" aria-labelledby="profile-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="profile-title">
          {t("profile.title")}
        </h2>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            save(value);
          }}
        >
          <label className="profile-label" htmlFor="profile-nick">
            {t("profile.nick")}
          </label>
          <input id="profile-nick" className="input" maxLength={64} autoComplete="off" spellCheck={false} autoFocus value={value} onChange={(e) => setValue(e.target.value)} />
          <div className="profile-preview">{preview ? <WordSquare word={preview} size={124} /> : <p className="muted small">{t("profile.empty")}</p>}</div>
          <p className="muted small">{t("profile.private")}</p>
          <div className="modal-actions">
            {saved && (
              <button type="button" className="btn sm" onClick={() => save("")}>
                {t("profile.remove")}
              </button>
            )}
            <button type="button" className="btn sm" onClick={close}>
              {t("common.cancel")}
            </button>
            <button type="submit" className="btn sm primary">
              {t("profile.save")}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
