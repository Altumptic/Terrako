// A small square that sews itself from the middle outwards. The effect is that of the cloth on altumptic.com/stitch,
// done here in SVG with CSS delays instead of a canvas loop: the colours come from the --stitch-* tokens, and both the
// system's "reduce motion" and the preference switch it off (app.css and layout.css), leaving the finished square.
import { useMemo } from "react";

import { RINGS, ringPaths } from "./rings";
import { sha256 } from "./sha256";
import { SQUARE, weave } from "./weave";

/** Below this many pixels a cross cannot be seen, so each stitch is a solid dash. */
const CROSSES_FROM = 120;
/** `ringMs` is the delay between one ring of stitches and the next. */
export function Sewing({ size, loop = false, word = "Terrako", ringMs = 40 }: { size: number; loop?: boolean; word?: string; ringMs?: number }) {
  const cross = size >= CROSSES_FROM;
  const { one, two } = useMemo(() => {
    const square = weave(sha256(word));
    return { one: ringPaths(square, 1, cross), two: ringPaths(square, 2, cross) };
  }, [word, cross]);
  const side = cross ? SQUARE * 10 : SQUARE;
  const top = cross ? 0 : -0.5;
  return (
    <svg className={`stitch-square sewing${loop ? " loop" : ""} ${cross ? "stitch-crosses" : "stitch-dashes"}`} width={size} height={size} viewBox={`0 ${top} ${side} ${side}`} aria-hidden="true" focusable="false">
      <rect className="stitch-cloth" x={0} y={top} width={side} height={side} />
      {Array.from({ length: RINGS }, (_, ring) => (
        <g key={ring} className="sew-ring" style={{ animationDelay: `${ring * ringMs}ms` }}>
          <path className="stitch-one" d={one[ring]} />
          <path className="stitch-two" d={two[ring]} />
        </g>
      ))}
    </svg>
  );
}
