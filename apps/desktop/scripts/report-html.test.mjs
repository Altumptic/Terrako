import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { rolldown } from "rolldown";

const here = path.dirname(fileURLToPath(import.meta.url));
const entry = path.resolve(here, "../src/reportHtml.ts");

async function loadMod() {
  const bundle = await rolldown({ input: entry, platform: "node", logLevel: "silent" });
  const { output } = await bundle.generate({ format: "esm" });
  return import(`data:text/javascript;base64,${Buffer.from(output[0].code).toString("base64")}`);
}

test("buildHtmlReport embeds embroidered signature + QR SVGs and escapes hostile HTML", async () => {
  const { buildHtmlReport } = await loadMod();
  const sha = "a".repeat(64);
  const html = buildHtmlReport('<img src=x onerror=alert(1)>.exe', sha, "# Report\n<script>evil()</script>", "uk");

  assert.match(html, /<html lang="uk">/);
  assert.match(html, /ALTUMPTIC · TERRAKO/);
  assert.match(html, /<svg /);
  assert.match(html, /id="qr-aaaaaaaaaaaa-one"/);
  assert.doesNotMatch(html, /<script>/);
  assert.doesNotMatch(html, /<img src=x/);
  assert.match(html, /&lt;script&gt;evil\(\)&lt;\/script&gt;/);
});
