// CI gate for `npm audit`: any known advisory fails the build, except the ones listed in
// ACCEPTED below. Each accepted advisory carries a reason, the day it was accepted and an
// expiry date at most 90 days later (an exception without an expiry date is a violation);
// once a date passes the advisory fails the build again, which forces a review. Keep
// docs/PSB.md in sync with this list (scripts/npm-audit-gate.test.mjs checks it).
//
//   cd apps/desktop && node ../../scripts/npm-audit-gate.mjs

import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

/**
 * advisory id -> { pkg, reason, since: "YYYY-MM-DD", until: "YYYY-MM-DD" }
 *
 * Empty since 2026-12-28. The four exceptions that were here (PSB-EX-4, 7, 8 and 10: minimatch,
 * glob and plist in electron-builder's packaging tools) no longer match anything: the advisory
 * database now lists each of them for other versions than the ones in our lockfile.
 */
export const ACCEPTED = {};

/** Every advisory in an `npm audit --json` report, once, with the packages it hits. */
export function advisoriesOf(report) {
  const advisories = new Map();
  for (const [name, v] of Object.entries(report.vulnerabilities ?? {})) {
    for (const via of v.via ?? []) {
      if (typeof via !== "object") continue; // a pointer to another vulnerable package
      const id = (via.url ?? "").split("/").pop() || String(via.source);
      const a = advisories.get(id) ?? { id, title: via.title, severity: via.severity, url: via.url, packages: new Set() };
      a.packages.add(name);
      advisories.set(id, a);
    }
  }
  return [...advisories.values()];
}

/** Splits the report into accepted and blocking advisories; `stale` are entries nothing matches any more. */
export function evaluate(report, accepted, today) {
  const accept = [];
  const block = [];
  const seen = new Set();
  for (const a of advisoriesOf(report)) {
    seen.add(a.id);
    const entry = Object.hasOwn(accepted, a.id) ? accepted[a.id] : null;
    if (entry && today <= entry.until) accept.push({ ...a, entry });
    else block.push({ ...a, entry });
  }
  return { accept, block, stale: Object.keys(accepted).filter((id) => !seen.has(id)) };
}

function main() {
  const today = new Date().toISOString().slice(0, 10);
  const r = spawnSync("npm", ["audit", "--json"], { encoding: "utf8", shell: process.platform === "win32", maxBuffer: 64 * 1024 * 1024 });
  let report;
  try {
    report = JSON.parse(r.stdout);
  } catch {
    console.error("npm audit did not return JSON:\n" + (r.stdout || "") + (r.stderr || ""));
    process.exit(2);
  }
  if (report.error) {
    console.error("npm audit failed: " + (report.error.summary ?? JSON.stringify(report.error)));
    process.exit(2);
  }

  const { accept, block, stale } = evaluate(report, ACCEPTED, today);
  for (const a of accept) {
    console.log(`accepted until ${a.entry.until}: ${a.id} (${a.severity}) ${a.title} — ${[...a.packages].join(", ")}\n  ${a.entry.reason}`);
  }
  for (const a of block) {
    console.error(`${a.entry ? `EXPIRED ${a.entry.until}` : "FAIL"}: ${a.id} (${a.severity}) ${a.title} — ${[...a.packages].join(", ")}\n  ${a.url}`);
  }
  for (const id of stale) console.warn(`::warning::accepted advisory ${id} is no longer reported: remove it from scripts/npm-audit-gate.mjs and docs/PSB.md`);
  const total = report.metadata?.vulnerabilities?.total ?? 0;
  console.log(`\n${accept.length + block.length} advisories (${total} affected packages): ${accept.length} accepted, ${block.length} blocking`);
  process.exit(block.length ? 1 : 0);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
