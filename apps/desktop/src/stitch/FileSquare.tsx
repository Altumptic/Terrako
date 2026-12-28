// The signature of a file: the square of the SHA-256 of its bytes, on the brand's black cloth in every theme so that
// it is recognisably the same square, here and on altumptic.com/stitch.
import { useMemo } from "react";

import { tryHex } from "./hash";
import { StitchSquare } from "./StitchSquare";

/** Nothing for a hash that is not one. */
export function FileSquare({ sha256, size, label }: { sha256: string; size: number; label?: string }) {
  const hash = useMemo(() => tryHex(sha256), [sha256]);
  if (!hash) return null;
  return (
    <span className="stitch-brand">
      <StitchSquare hash={hash} size={size} label={label} />
    </span>
  );
}
