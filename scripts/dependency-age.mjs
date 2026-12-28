#!/usr/bin/env node
// A version that enters Cargo.lock or package-lock.json has to have been published at least
// seven days ago (Strata DEP-2). Most malicious releases are found and pulled within days.
// Dependabot waits for its own cooldown; this check also covers a lock file changed by hand.
//
//   node scripts/dependency-age.mjs --base origin/main
//
// Exception: a security fix may be used at once. List it in scripts/dependency-age-allow.json as
//   { "name": "...", "version": "...", "advisory": "GHSA-…|CVE-…|RUSTSEC-…", "until": "YYYY-MM-DD" }
// If a registry cannot be asked, the check fails: an unknown age is not an old one.

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
export const MIN_DAYS = 7;
const CARGO_LOCK = "Cargo.lock";
const NPM_LOCK = "apps/desktop/package-lock.json";

// Names and versions come from a lock file in a pull request: only these shapes reach a URL.
const CRATE = /^[A-Za-z0-9_-]{1,64}$/;
const NPM_NAME = /^(@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/i;
const VERSION = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]*)?$/;
const ADVISORY = /^(GHSA(-[a-z0-9]{4}){3}|CVE-\d{4}-\d{4,}|RUSTSEC-\d{4}-\d{4})$/;

/** Third-party packages of a Cargo.lock; the workspace's own crates have no `source`. */
export function cargoPackages(text) {
  const out = [];
  for (const block of String(text).split(/^\[\[package\]\]$/m).slice(1)) {
    const field = (k) => new RegExp(`^${k} = "([^"]*)"`, "m").exec(block)?.[1];
    const source = field("source");
    if (source === undefined) continue;
    out.push({
      registry: "crates.io",
      name: field("name"),
      version: field("version"),
      foreign: source === "registry+https://github.com/rust-lang/crates.io-index" ? null : source,
    });
  }
  return out;
}

/** Third-party packages of a package-lock.json (v3). Bundled copies ship inside their parent. */
export function npmPackages(text) {
  const lock = text ? JSON.parse(text) : {};
  const out = [];
  for (const [path, p] of Object.entries(lock.packages ?? {})) {
    const at = path.lastIndexOf("node_modules/");
    if (at < 0 || p.link || p.inBundle) continue;
    out.push({
      registry: "npm",
      name: p.name ?? path.slice(at + "node_modules/".length),
      version: p.version,
      foreign: String(p.resolved ?? "").startsWith("https://registry.npmjs.org/") ? null : String(p.resolved ?? "no address"),
    });
  }
  return out;
}

const key = (p) => `${p.registry}:${p.name}@${p.version}`;

/** Entries of `head` that `base` does not have, each once. A changed origin counts as new. */
export function added(base, head) {
  const had = new Set(base.map((p) => `${key(p)} ${p.foreign ?? ""}`));
  return [...new Map(head.filter((p) => !had.has(`${key(p)} ${p.foreign ?? ""}`)).map((p) => [key(p), p])).values()];
}

/** When the registry says this version was published, in milliseconds. */
async function published(p, fetchImpl, packuments) {
  const get = async (url) => {
    const r = await fetchImpl(url, { headers: { "User-Agent": "dependency-age-check", Accept: "application/json" }, redirect: "error" });
    if (!r.ok) throw new Error(`${url} answered ${r.status}`);
    return r.json();
  };
  let time;
  if (p.registry === "npm") {
    if (!packuments.has(p.name)) packuments.set(p.name, get(`https://registry.npmjs.org/${p.name.replace("/", "%2f")}`));
    time = (await packuments.get(p.name))?.time?.[p.version];
  } else {
    time = (await get(`https://crates.io/api/v1/crates/${p.name}/${encodeURIComponent(p.version)}`))?.version?.created_at;
  }
  const at = Date.parse(time);
  if (!Number.isFinite(at)) throw new Error("the registry gave no publication date");
  return at;
}

/** Problems for the new packages; an empty list means every one is old enough or excepted. */
export async function checkAges(packages, { allow = [], now = Date.now(), fetchImpl = fetch } = {}) {
  const problems = [];
  const today = new Date(now).toISOString().slice(0, 10);
  const packuments = new Map();
  for (const e of allow) {
    if (!ADVISORY.test(e.advisory ?? "") || !/^\d{4}-\d{2}-\d{2}$/.test(e.until ?? "")) {
      problems.push(`dependency-age-allow.json: ${e.name}@${e.version} needs an advisory id and an "until" date`);
    }
  }
  for (const p of packages) {
    const label = `${p.registry} ${p.name}@${p.version}`;
    if (p.foreign) {
      problems.push(`${label} does not come from the public registry (${p.foreign})`);
      continue;
    }
    if (!(p.registry === "npm" ? NPM_NAME : CRATE).test(p.name ?? "") || !VERSION.test(p.version ?? "")) {
      problems.push(`${label} is not a name and version a registry can hold`);
      continue;
    }
    if (allow.some((e) => e.name === p.name && e.version === p.version && ADVISORY.test(e.advisory ?? "") && today <= e.until)) continue;
    try {
      const days = (now - (await published(p, fetchImpl, packuments))) / 86400000;
      if (days < MIN_DAYS) problems.push(`${label} was published ${Math.max(0, Math.floor(days))} days ago; wait until it is ${MIN_DAYS} days old`);
    } catch (e) {
      problems.push(`${label}: could not find out when it was published (${e.message})`);
    }
  }
  return problems;
}

async function main(argv) {
  const i = argv.indexOf("--base");
  const base = i >= 0 ? argv[i + 1] : "origin/main";
  if (!base || base.startsWith("-")) throw new Error("--base needs a git ref");
  const git = (...args) => execFileSync("git", args, { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  git("rev-parse", "--verify", "--quiet", `${base}^{commit}`);
  const before = (path) => (git("ls-tree", "--name-only", base, "--", path).trim() ? git("show", `${base}:${path}`) : "");
  const now = (path) => readFileSync(join(root, path), "utf8").replace(/\r\n/g, "\n");
  const packages = [
    ...added(cargoPackages(before(CARGO_LOCK)), cargoPackages(now(CARGO_LOCK))),
    ...added(npmPackages(before(NPM_LOCK)), npmPackages(now(NPM_LOCK))),
  ];
  const allowFile = join(root, "scripts", "dependency-age-allow.json");
  const allow = existsSync(allowFile) ? JSON.parse(readFileSync(allowFile, "utf8")) : [];
  const problems = await checkAges(packages, { allow });
  for (const p of problems) console.error(`dependency age: ${p}`);
  if (!problems.length) console.log(`dependency age: ok (${packages.length} new versions against ${base})`);
  process.exit(problems.length ? 1 : 0);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main(process.argv.slice(2)).catch((e) => {
    console.error(`dependency age: ${e.message}`);
    process.exit(1);
  });
}
