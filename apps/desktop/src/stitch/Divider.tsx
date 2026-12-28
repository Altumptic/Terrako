// A thin band of embroidery between two parts of the frame. Decoration only; hidden where the window is short
// (.stitch-divider in layout.css).
import { StitchBand } from "./StitchBand";
import type { StitchKind } from "./patterns";

export function StitchDivider({ kind = "wave", cell = 2, className = "" }: { kind?: StitchKind; cell?: number; className?: string }) {
  return (
    <div className={`stitch-divider ${className}`.trim()} aria-hidden="true">
      <StitchBand kind={kind} cell={cell} />
    </div>
  );
}
