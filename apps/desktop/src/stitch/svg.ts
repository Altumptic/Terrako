// The signature of a file as a picture to keep: the square of its SHA-256 as a standalone SVG. The colours are literal
// (the brand's, the same on every theme and outside the app), so this file is allowed them by scripts/colors.test.mjs.
import { fromHex } from "./hash";
import { crosses, SQUARE, weave } from "./weave";

/** Black cloth, white and red thread: how a file's square is drawn everywhere (also .stitch-brand in app.css). */
export const BRAND_CLOTH = { cloth: "#0d0e0f", one: "#f4f0ea", two: "#c81e2b" };

/** White cloth, for what a camera reads: a reader of QR codes expects dark on light. */
export const WHITE_CLOTH = { cloth: "#f4f0ea", one: "#0d0e0f", two: "#c81e2b" };

/** Bare cloth round the square, in SVG units (ten a stitch). */
const EDGE = 10;

/** Throws unless `sha256hex` is 64 hex characters. */
export function signatureSvg(sha256hex: string): string {
  const square = weave(fromHex(sha256hex));
  const side = SQUARE * 10 + EDGE * 2;
  const path = (thread: 1 | 2, colour: string) => `<path fill="none" stroke="${colour}" stroke-width="2.6" d="${crosses(square, thread)}"/>`;
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${-EDGE} ${-EDGE} ${side} ${side}" width="${side * 2}" height="${side * 2}">` +
    `<rect x="${-EDGE}" y="${-EDGE}" width="${side}" height="${side}" fill="${BRAND_CLOTH.cloth}"/>${path(1, BRAND_CLOTH.one)}${path(2, BRAND_CLOTH.two)}</svg>`
  );
}
