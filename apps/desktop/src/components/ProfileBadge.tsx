// The icon of the local profile: the square of the nickname, the same as altumptic.com/stitch gives for that word.
import { useT } from "../i18n";
import { useProfile } from "../profile";
import { sha256 } from "../stitch/sha256";
import { StitchSquare } from "../stitch/StitchSquare";
import { useStore } from "../store";

/** The square of a word on the brand's cloth; decoration, the name is given beside it. */
export function WordSquare({ word, size }: { word: string; size: number }) {
  return (
    <span className="stitch-brand">
      <StitchSquare hash={sha256(word)} size={size} />
    </span>
  );
}

/** Nothing without a nickname. A click opens the profile. */
export function ProfileBadge({ showName = false }: { showName?: boolean }) {
  const t = useT();
  const nick = useProfile((s) => s.nick);
  if (!nick) return null;
  const label = t("profile.badge", { name: nick });
  return (
    <button className="profile-badge" onClick={() => useStore.getState().set("profileOpen", true)} aria-label={label} title={label}>
      <WordSquare word={nick} size={28} />
      {showName && <bdi className="profile-name ellipsis">{nick}</bdi>}
    </button>
  );
}
