/**
 * On-demand OSV (https://api.osv.dev) CVE lookup for detected libraries.
 * Runs ONLY when explicitly requested by the user; sends only package name/version (never file bytes or hashes).
 */

const OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const MAX_QUERIES = 40;

/**
 * Normalises library inputs into `{ name, version, ecosystem? }` and queries OSV in one batch.
 * @param {(url: string, init: RequestInit) => Promise<Response>} fetchFn
 * @param {{ name: string; version?: string; ecosystem?: string }[]} libs
 */
async function checkCves(fetchFn, libs) {
  if (!Array.isArray(libs) || libs.length === 0) return { ok: true, results: [], skipped: 0 };
  const valid = libs.filter((l) => l && typeof l.name === "string" && l.name.trim().length > 0);
  const withCoord = valid.filter((l) => {
    const eco = typeof l.ecosystem === "string" ? l.ecosystem.trim() : "";
    const ver = typeof l.version === "string" ? l.version.trim() : "";
    return eco.length > 0 && ver.length > 0;
  });
  const skipped = valid.length - withCoord.length;
  const cleaned = withCoord.slice(0, MAX_QUERIES).map((l) => ({
    name: l.name.trim().slice(0, 120),
    version: l.version.trim().slice(0, 48),
    ecosystem: l.ecosystem.trim().slice(0, 32),
  }));
  if (cleaned.length === 0) return { ok: true, results: [], skipped };

  const queries = cleaned.map((l) => ({
    package: { name: l.name, ecosystem: l.ecosystem },
    version: l.version,
  }));

  try {
    const res = await fetchFn(OSV_BATCH_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ queries }),
    });
    if (!res.ok) return { ok: false, error: `OSV HTTP ${res.status}`, results: [], skipped };
    const data = await res.json();
    const rawResults = Array.isArray(data?.results) ? data.results : [];
    const results = cleaned.map((lib, idx) => {
      const vulns = Array.isArray(rawResults[idx]?.vulns) ? rawResults[idx].vulns : [];
      return {
        name: lib.name,
        version: lib.version,
        vulns: vulns.slice(0, 20).map((v) => ({
          id: typeof v.id === "string" ? v.id : "UNKNOWN",
          summary: typeof v.summary === "string" ? v.summary.slice(0, 240) : "",
        })),
      };
    });
    return { ok: true, results, skipped };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : "OSV request failed", results: [], skipped };
  }
}

module.exports = { checkCves, OSV_BATCH_URL };
