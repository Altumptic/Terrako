// The two pictures a report carries for a file: its embroidered signature, and a sewn QR code that holds
// "sha256:<the hash>". There is no address in it: scanning sends nothing anywhere.
import { fromHex } from "./hash";
import { rowsToSvg, sewQr } from "./sewnQr";
import { signatureSvg, WHITE_CLOTH } from "./svg";

/** Both as standalone SVG. Throws unless `sha256hex` is 64 hex characters. */
export function reportArtSvg(sha256hex: string): { signature: string; qr: string } {
  const hash = fromHex(sha256hex);
  const lower = sha256hex.toLowerCase();
  // 71 characters: far below what the largest code holds, so there is always a code.
  const sewn = sewQr(`sha256:${lower}`, "own", hash)!;
  return { signature: signatureSvg(lower), qr: rowsToSvg(sewn.rows, WHITE_CLOTH, `qr-${lower.slice(0, 12)}`) };
}
