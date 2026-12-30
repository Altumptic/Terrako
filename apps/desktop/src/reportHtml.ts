/**
 * Builds a self-contained, offline, Altumptic-branded HTML report carrying the file's
 * embroidered SHA-256 signature and sewn QR code (from `stitch/reportArt.ts`).
 * All file-derived text is HTML-escaped; zero external links or scripts.
 */

import { reportArtSvg } from "./stitch/reportArt";
import { BRAND_CLOTH, WHITE_CLOTH } from "./stitch/svg";

function escapeHtml(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

/** Generates a standalone Altumptic HTML report with embroidered signature and QR SVGs. */
export function buildHtmlReport(fileName: string, sha256hex: string, markdown: string, lang: "en" | "uk"): string {
  const art = reportArtSvg(sha256hex);
  const title = lang === "uk" ? `Звіт Terrako — ${fileName}` : `Terrako Report — ${fileName}`;
  const sigLabel = lang === "uk" ? "Вишитий підпис SHA-256" : "Embroidered SHA-256 signature";
  const qrLabel = lang === "uk" ? "Вишитий QR (sha256)" : "Embroidered QR (sha256)";
  const foot = lang === "uk" ? "Згенеровано локально в Altumptic Terrako — без хмари та телеметрії." : "Generated locally by Altumptic Terrako — offline, no telemetry.";

  return `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<title>${escapeHtml(title)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; margin: 2rem auto; max-width: 920px; padding: 0 1.25rem; background: ${WHITE_CLOTH.cloth}; color: ${WHITE_CLOTH.one}; line-height: 1.55; }
  header { display: flex; flex-wrap: wrap; gap: 1.5rem; align-items: center; justify-content: space-between; border-top: 4px solid ${BRAND_CLOTH.two}; border-bottom: 2px solid ${WHITE_CLOTH.one}; padding: 1.25rem 0; margin-bottom: 1.5rem; }
  .brand { font-size: 0.85rem; letter-spacing: 0.12em; text-transform: uppercase; color: ${BRAND_CLOTH.two}; font-weight: 700; }
  h1 { margin: 0.25rem 0 0.4rem; font-size: 1.45rem; }
  .hash { font-family: ui-monospace, monospace; font-size: 0.82rem; word-break: break-all; opacity: 0.85; }
  .art { display: flex; gap: 1rem; align-items: center; }
  .art figure { margin: 0; text-align: center; }
  .art svg { width: 108px; height: 108px; display: block; border: 1px solid ${WHITE_CLOTH.one}; }
  .art figcaption { font-size: 0.72rem; margin-top: 0.3rem; opacity: 0.8; }
  pre.report { white-space: pre-wrap; font-family: ui-monospace, monospace; font-size: 0.88rem; padding: 1.25rem; border: 1px solid ${WHITE_CLOTH.one}; background: ${WHITE_CLOTH.cloth}; overflow-x: auto; }
  footer { margin-top: 2rem; padding-top: 0.75rem; border-top: 2px solid ${BRAND_CLOTH.two}; font-size: 0.8rem; opacity: 0.8; }
</style>
</head>
<body>
<header>
  <div>
    <div class="brand">ALTUMPTIC · TERRAKO</div>
    <h1>${escapeHtml(fileName)}</h1>
    <div class="hash">SHA-256: ${escapeHtml(sha256hex)}</div>
  </div>
  <div class="art">
    <figure>${art.signature}<figcaption>${escapeHtml(sigLabel)}</figcaption></figure>
    <figure>${art.qr}<figcaption>${escapeHtml(qrLabel)}</figcaption></figure>
  </div>
</header>
<main>
  <pre class="report">${escapeHtml(markdown)}</pre>
</main>
<footer>${escapeHtml(foot)}</footer>
</body>
</html>`;
}
