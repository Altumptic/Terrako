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
  if (!Array.isArray(libs) || libs.length === 0) return { ok: true, results: [] };
  const cleaned = libs
    .filter((l) => l && typeof l.name === "string" && l.name.trim().length > 0)
    .slice(0, MAX_QUERIES)
    .map((l) => ({
      name: l.name.trim().slice(0, 120),
      version: typeof l.version === "string" && l.version.trim() ? l.version.trim().slice(0, 48) : undefined,
      ecosystem: typeof l.ecosystem === "string" && l.ecosystem.trim() ? l.ecosystem.trim().slice(0, 32) : undefined,
    }));
  if (cleaned.length === 0) return { ok: true, results: [] };

  const queries = cleaned.map((l) => ({
    package: l.ecosystem ? { name: l.name, ecosystem: l.ecosystem } : { name: l.name },
    ...(l.version ? { version: l.version } : {}),
  }));

  try {
    const res = await fetchFn(OSV_BATCH_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ queries }),
    });
    if (!res.ok) return { ok: false, error: `OSV HTTP ${res.status}`, results: [] };
    const data = await res.json();
    const rawResults = Array.isArray(data?.results) ? data.results : [];
    const results = cleaned.map((lib, idx) => {
      const vulns = Array.isArray(rawResults[idx]?.vulns) ? rawResults[idx].vulns : [];
      return {
        name: lib.name,
        version: lib.version ?? null,
        vulns: vulns.slice(0, 20).map((v) => ({
          id: typeof v.id === "string" ? v.id : "UNKNOWN",
          summary: typeof v.summary === "string" ? v.summary.slice(0, 240) : "",
        })),
      };
    });
    return { ok: true, results };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : "OSV request failed", results: [] };
  }
}

module.exports = { checkCves, OSV_BATCH_URL };
