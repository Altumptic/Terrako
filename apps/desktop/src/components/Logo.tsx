import { MARK_LAYERS, MARK_LAYERS_SMALL, MARK_TILE, MARK_TILE_RX } from "../brand/terrako";

/** The app icon: the pixel mark on its dark tile (matches assets/brand/terrako-mark.svg). */
export function AppIcon({ size = 64, className }: { size?: number; className?: string }) {
  const small = size <= 32;
  return (
    <svg className={className} width={size} height={size} viewBox={small ? "2 0 40 40" : "0 0 44 44"} role="img" aria-label="Terrako">
      {small ? <rect x="2" width="40" height="40" rx="9" fill={MARK_TILE} /> : <rect width="44" height="44" rx={MARK_TILE_RX} fill={MARK_TILE} />}
      {(small ? MARK_LAYERS_SMALL : MARK_LAYERS).map((l) => (
        <path key={l.color} fill={l.color} d={l.d} />
      ))}
    </svg>
  );
}
