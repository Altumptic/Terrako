#!/usr/bin/env node
// Release bookkeeping, so a release cannot be cut from inconsistent files.
//
//   node scripts/release.mjs check [--tag vX.Y.Z[-rc.N]]   versions agree everywhere; changelog entry exists
//   node scripts/release.mjs notes --tag vX.Y.Z[-rc.N] [--out FILE]   GitHub release notes from CHANGELOG.md
//   node scripts/release.mjs bump X.Y.Z [--date YYYY-MM-DD]   set the version everywhere, close "Unreleased"
//   node scripts/release.mjs rc-gate --tag vX.Y.Z --releases FILE   a final tag needs an old enough candidate
//
// Versioning rules are in docs/RELEASING.md. In short: the files and the tag carry the same
// version (Strata 1.1, §1.4): `0.10.0-rc.2` in the files is tagged `v0.10.0-rc.2` and marked
// as a pre-release; the release itself is `0.10.0`. The CHANGELOG has one section per
// `X.Y.Z`, shared by its candidates.
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const file = (...p) => join(root, ...p);
const read = (p) => readFileSync(file(p), "utf8").replace(/\r\n/g, "\n");

export const VERSION = /^(\d+)\.(\d+)\.(\d+)(?:-rc\.([1-9]\d*))?$/;

/** `0.10.0-rc.2` -> `0.10.0` */
const core = (version) => String(version).split("-")[0];
export const TAG = /^v(\d+\.\d+\.\d+)(?:-rc\.(\d+))?$/;

/** `v0.10.0-rc.2` -> { version: "0.10.0", rc: 2, pre: true }; null when the tag is not ours. */
export function parseTag(tag) {
  const m = TAG.exec(tag);
  if (!m) return null;
  return { version: m[1], rc: m[2] ? Number(m[2]) : null, pre: m[2] !== undefined };
}

const WORKSPACE_CRATES = ["paranoia-cli", "paranoia-core", "paranoia-db", "paranoia-engine", "paranoia-wasm"];

/** Every place a version number lives, as { where, version } pairs. */
export function versions() {
  const out = [];
  const cargo = read("Cargo.toml");
  const ws = /\[workspace\.package\][^[]*?\nversion\s*=\s*"([^"]+)"/.exec(cargo);
  out.push({ where: "Cargo.toml [workspace.package]", version: ws?.[1] });
  const lock = read("Cargo.lock");
  for (const name of WORKSPACE_CRATES) {
    const m = new RegExp(`\\[\\[package\\]\\]\\nname = "${name}"\\nversion = "([^"]+)"`).exec(lock);
    out.push({ where: `Cargo.lock ${name}`, version: m?.[1] });
  }
  const pkg = JSON.parse(read("apps/desktop/package.json"));
  out.push({ where: "apps/desktop/package.json", version: pkg.version });
  const plock = JSON.parse(read("apps/desktop/package-lock.json"));
  out.push({ where: "apps/desktop/package-lock.json", version: plock.version });
  out.push({ where: 'apps/desktop/package-lock.json packages[""]', version: plock.packages?.[""]?.version });
  out.push({ where: "CITATION.cff", version: /^version:\s*"([^"]+)"/m.exec(read("CITATION.cff"))?.[1] });
  return out;
}

/** The CHANGELOG sections in file order: { title, version|null, date|null, body }. */
export function sections(changelog) {
  const parts = changelog.split(/^## /m).slice(1);
  return parts.map((p) => {
    const nl = p.indexOf("\n");
    const title = p.slice(0, nl).trim();
    const m = /^(\d+\.\d+\.\d+)\s+—\s+(\d{4}-\d{2}-\d{2})$/.exec(title);
    return { title, version: m?.[1] ?? null, date: m?.[2] ?? null, body: p.slice(nl + 1).trim() };
  });
}

const FLAW_ID = "(?:CVE-\\d{4}-\\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|TERRAKO-\\d{4}-\\d{2,})";
const FLAW_LINE = new RegExp(`^- \\*\\*${FLAW_ID}(?:, ${FLAW_ID})*\\*\\* \\((?:Critical|High|Medium|Low)\\)\\. Affected: .+?\\. Fixed: (\\d+\\.\\d+\\.\\d+)\\. \\S`);

/**
 * No security fix is silent or anonymous (Strata VUL-3): everything under "### Security" is a
 * bullet with an identifier, a severity, who is affected and the version that fixes it.
 * `body` is one CHANGELOG section and `version` its X.Y.Z.
 */
export function securityProblems(body, version) {
  const part = /^### Security[ \t]*$([\s\S]*?)(?=^### |(?![\s\S]))/m.exec(body)?.[1] ?? "";
  const bullets = [];
  for (const line of part.split("\n")) {
    if (!line.trim()) continue;
    if (/^\s+/.test(line) && bullets.length) bullets[bullets.length - 1] += ` ${line.trim()}`;
    else bullets.push(line.trimEnd());
  }
  return bullets.flatMap((b) => {
    const fixed = FLAW_LINE.exec(b)?.[1];
    if (fixed === version) return [];
    const why = fixed ? `says "Fixed: ${fixed}"` : 'is not "- **ID** (Severity). Affected: … . Fixed: X.Y.Z. Text"';
    return [`CHANGELOG.md ${version}, Security: "${b.slice(0, 70)}…" ${why}`];
  });
}

/** Problems that stop a release; an empty list means the files agree. */
export function check({ tag } = {}) {
  const problems = [];
  const found = versions();
  for (const v of found) {
    if (!v.version) problems.push(`${v.where}: no version found`);
    else if (!VERSION.test(v.version)) problems.push(`${v.where}: "${v.version}" is not MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH-rc.N`);
  }
  const base = found[0].version;
  for (const v of found) if (v.version && v.version !== base) problems.push(`${v.where} is ${v.version}, Cargo.toml says ${base}`);

  const all = sections(read("CHANGELOG.md"));
  const unreleased = all.find((s) => s.title.toLowerCase() === "unreleased");
  const entry = all.find((s) => s.version === core(base));
  const parsed = tag ? parseTag(tag) : null;
  if (tag && !parsed) problems.push(`tag "${tag}" is not vMAJOR.MINOR.PATCH or vMAJOR.MINOR.PATCH-rc.N`);
  if (parsed && tag !== `v${base}`) problems.push(`tag ${tag} is for ${parsed.version} but the files say ${base}`);

  if (tag) {
    if (!entry) problems.push(`CHANGELOG.md has no "## ${core(base)} — YYYY-MM-DD" section`);
    else if (!/^###? /m.test(entry.body) && !/^- /m.test(entry.body)) problems.push(`CHANGELOG.md section ${core(base)} is empty`);
    else problems.push(...securityProblems(entry.body, core(base)));
    if (parsed && !parsed.pre && unreleased && /^- /m.test(unreleased.body)) {
      problems.push('CHANGELOG.md still lists entries under "Unreleased"; move them into the release section');
    }
  }
  // Newest first, each version once, versions strictly decreasing: catches a mis-pasted heading.
  const dated = all.filter((s) => s.version);
  for (let i = 1; i < dated.length; i++) {
    if (cmp(dated[i - 1].version, dated[i].version) <= 0) problems.push(`CHANGELOG.md: ${dated[i - 1].version} must come before ${dated[i].version} (newest first, no repeats)`);
  }
  for (const s of all) if (s.title !== "Unreleased" && !s.version) problems.push(`CHANGELOG.md: heading "## ${s.title}" is neither "Unreleased" nor "X.Y.Z — YYYY-MM-DD"`);
  problems.push(...forbiddenWords());
  problems.push(...docsCurrent(core(base)));
  problems.push(...labelLinks(read("README.md"), (p) => (existsSync(file(p)) && statSync(file(p)).isFile() ? read(p) : null)));
  return problems;
}

/** Words the Altumptic baseline forbids in marketing (PSB 1.1). docs/PSB.md and this script quote them. */
const FORBIDDEN = /military[- ]grade|unhackable|100 ?% anonymous|ai[- ]secured/i;

/** The README, the documentation, the site and the interface text must not use them. */
export function forbiddenWords() {
  const out = [];
  const roots = ["README.md", "SECURITY.md", "CHANGELOG.md", "docs", "site", "apps/desktop/src"];
  const walk = (rel) => {
    const abs = file(rel);
    if (!existsSync(abs)) return;
    if (statSync(abs).isDirectory()) {
      for (const name of readdirSync(abs)) if (name !== "node_modules" && name !== "screenshots") walk(`${rel}/${name}`);
    } else if (/\.(md|ts|tsx|css|html)$/.test(rel) && rel !== "docs/PSB.md") {
      const hit = FORBIDDEN.exec(readFileSync(abs, "utf8"));
      if (hit) out.push(`${rel}: "${hit[0]}" is a word the baseline forbids in marketing`);
    }
  };
  roots.forEach(walk);
  return out;
}

/**
 * The README and the site may not speak of another version as the one they describe
 * ("Version 0.11.0 has no …" after 0.12.0 is out). "From 0.10.0" and the like are history.
 */
export function docsCurrent(version, texts = { "README.md": read("README.md"), "site/index.html": read("site/index.html") }) {
  return Object.entries(texts).flatMap(([name, text]) =>
    [...text.matchAll(/\bversion v?(\d+\.\d+\.\d+)/gi)]
      .filter((m) => m[1] !== version)
      .map((m) => `${name} speaks of version ${m[1]}; the current one is ${version}`),
  );
}

/** GitHub's anchor for a heading. */
const slug = (heading) => heading.toLowerCase().replace(/[^\p{L}\p{N} _-]/gu, "").replaceAll(" ", "-");

/**
 * Every label on the README links to its proof (Strata DOC-3): a web page, or a file of this
 * repository, and the heading in it when there is an anchor. `readFile` returns null for a
 * path that is not a file.
 */
export function labelLinks(readme, readFile) {
  const line = readme.split("\n").find((l) => l.includes("`PSB-C`"));
  if (!line) return ["README.md has no line of labels"];
  const problems = [];
  const labels = line.replace(/\(\[what these mean\].*$/, "").split("·").map((s) => s.trim()).filter(Boolean);
  for (const label of labels) {
    const m = /^\[`([A-Z0-9:_-]+)`\]\(([^)]+)\)$/.exec(label);
    if (!m) {
      problems.push(`README.md: the label ${label} does not link to its proof`);
      continue;
    }
    const [, name, target] = m;
    if (target.startsWith("https://")) continue;
    const [path, anchor] = target.split("#");
    const text = readFile(path);
    if (text === null) problems.push(`README.md: ${name} links to ${path}, which does not exist`);
    else if (anchor && ![...text.matchAll(/^#{1,6} +(.+?) *$/gm)].some((h) => slug(h[1]) === anchor)) {
      problems.push(`README.md: ${name} links to #${anchor}, and ${path} has no such heading`);
    }
  }
  return problems;
}

function cmp(a, b) {
  const x = a.split(".").map(Number), y = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i];
  return 0;
}

/** Release notes: the CHANGELOG section, then the download table and verification steps from the template. */
export function notes(tag) {
  const parsed = parseTag(tag);
  if (!parsed) throw new Error(`tag "${tag}" is not vMAJOR.MINOR.PATCH or vMAJOR.MINOR.PATCH-rc.N`);
  const entry = sections(read("CHANGELOG.md")).find((s) => s.version === parsed.version);
  const full = tag.slice(1); // what the files of this release say
  if (!entry) throw new Error(`CHANGELOG.md has no section for ${parsed.version}`);
  let template = read(".github/release-notes.md");
  template = template.replaceAll("{{version}}", full).replaceAll("{{tag}}", tag);
  const head = parsed.pre
    ? `> **Release candidate ${parsed.rc} of ${parsed.version}.** For testing: it is built and checked like a release, and becomes ${parsed.version} unless problems are found. The files say ${full}; the final release is built again from the same sources.\n\n`
    : "";
  return `${head}${entry.body}\n\n${template}`.replace(/\n{3,}/g, "\n\n").trim() + "\n";
}

/** Days a candidate has to be public before its release (Strata REL-5). */
const SOAK_DAYS = { major: 14, minor: 7, patch: 1 };
/** Files a release may change after its candidate by the version number only. */
const MANIFESTS = ["Cargo.toml", "Cargo.lock", "apps/desktop/package.json", "apps/desktop/package-lock.json"];
/** Files a release may change freely after its candidate: none of them is built into the program. */
const NOT_CODE = /^(CITATION\.cff|docs\/.*|site\/.*|.*\.md)$/;

/** 0.y.0 counts as a minor release. */
function releaseKind(version) {
  const [, minor, patch] = version.split(".").map(Number);
  return patch ? "patch" : minor ? "minor" : "major";
}

/** The candidate of `tag`'s version with the highest number among the published pre-releases. */
export function newestRc(tag, releases) {
  const version = parseTag(tag)?.version;
  return (releases ?? [])
    .map((r) => ({ ...r, parsed: parseTag(r.tag_name ?? "") }))
    .filter((r) => r.parsed?.pre && r.parsed.version === version && r.prerelease && !r.draft && r.published_at)
    .sort((a, b) => b.parsed.rc - a.parsed.rc)[0] ?? null;
}

/**
 * Why a final release may not go out yet; an empty list means it may. Candidates are never gated.
 * `changedFiles` are the paths that differ between the newest candidate's tag and `tag`, and
 * `contents(path)` gives the [candidate, release] text of one of them.
 *
 * An urgent security or data-loss fix skips the candidate when its CHANGELOG section has a line
 * starting "Urgent:" (why) and one starting "Tested instead:"; the release notes carry both.
 */
export function rcGate({ tag, releases, changedFiles = [], contents, changelog, now = Date.now() }) {
  const parsed = parseTag(tag);
  if (!parsed) return [`tag "${tag}" is not vMAJOR.MINOR.PATCH or vMAJOR.MINOR.PATCH-rc.N`];
  if (parsed.pre) return [];
  const body = sections(changelog).find((s) => s.version === parsed.version)?.body ?? "";
  const urgent = /^Urgent:[ \t]+\S/m.test(body);
  const tested = /^Tested instead:[ \t]+\S/m.test(body);
  if (urgent && tested) return [];
  if (urgent || tested) return [`CHANGELOG.md section ${parsed.version} needs both an "Urgent:" and a "Tested instead:" line to skip the candidate`];

  const kind = releaseKind(parsed.version);
  const days = SOAK_DAYS[kind];
  const rc = newestRc(tag, releases);
  if (!rc) return [`there is no published release candidate of ${parsed.version}; a ${kind} release needs one that is ${days} day(s) old`];
  const problems = [];
  const age = (now - Date.parse(rc.published_at)) / 86400000;
  if (!(age >= days)) problems.push(`${rc.tag_name} was published ${age.toFixed(1)} days ago; a ${kind} release needs ${days}`);
  const full = tag.slice(1);
  for (const path of changedFiles) {
    if (NOT_CODE.test(path)) continue;
    if (MANIFESTS.includes(path)) {
      const [before, after] = contents(path);
      if (before.replaceAll(rc.tag_name.slice(1), full) === after) continue;
      problems.push(`${path} changed after ${rc.tag_name} by more than the version number; make another candidate`);
    } else {
      problems.push(`${path} changed after ${rc.tag_name}; make another candidate`);
    }
  }
  return problems;
}

/** What differs between two tags of the repository in `cwd`. */
export function tagChanges(from, to, cwd = root) {
  const git = (...args) => execFileSync("git", args, { cwd, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] });
  const changedFiles = git("diff", "--name-only", "--no-renames", "-z", `refs/tags/${from}`, `refs/tags/${to}`, "--").split("\0").filter(Boolean);
  const show = (tag, path) => (git("ls-tree", "--name-only", `refs/tags/${tag}`, "--", path) ? git("show", `refs/tags/${tag}:${path}`) : "");
  return { changedFiles, contents: (path) => [show(from, path), show(to, path)] };
}

/** `gh api` output: a JSON array, or one object per line (`--paginate --jq '.[] | …'`). */
export function parseReleases(text) {
  const t = text.trim();
  return t.startsWith("[") ? JSON.parse(t) : t.split("\n").filter(Boolean).map((l) => JSON.parse(l));
}

/** Set the version in every file and turn "Unreleased" into the new release section. */
export function bump(version, date) {
  if (!VERSION.test(version)) throw new Error(`"${version}" is not MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH-rc.N`);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new Error(`"${date}" is not YYYY-MM-DD`);
  const edit = (p, fn) => writeFileSync(file(p), fn(readFileSync(file(p), "utf8")));
  edit("Cargo.toml", (t) => t.replace(/(\[workspace\.package\][^[]*?\nversion\s*=\s*")[^"]+(")/, `$1${version}$2`));
  edit("Cargo.lock", (t) => {
    for (const name of WORKSPACE_CRATES) t = t.replace(new RegExp(`(\\[\\[package\\]\\]\\r?\\nname = "${name}"\\r?\\nversion = ")[^"]+(")`), `$1${version}$2`);
    return t;
  });
  edit("apps/desktop/package.json", (t) => t.replace(/("version":\s*")[^"]+(")/, `$1${version}$2`));
  edit("apps/desktop/package-lock.json", (t) => {
    const lock = JSON.parse(t);
    lock.version = version;
    if (lock.packages?.[""]) lock.packages[""].version = version;
    return JSON.stringify(lock, null, 2) + "\n";
  });
  edit("CITATION.cff", (t) => t.replace(/^(version:\s*")[^"]+(")/m, `$1${version}$2`).replace(/^(date-released:\s*")[^"]+(")/m, `$1${date}$2`));
  edit("CHANGELOG.md", (t) => {
    if (!/^## Unreleased\s*$/m.test(t)) throw new Error('CHANGELOG.md has no "## Unreleased" section');
    return closeUnreleased(t, core(version), date);
  });
}

/** Turns "Unreleased" into the section of `version`, or adds it to that section if a candidate already opened it. */
export function closeUnreleased(changelog, version, date) {
  const t = changelog.replace(/\r\n/g, "\n");
  const own = new RegExp(`^## ${version.replaceAll(".", "\\.")}\\s+—.*$`, "m");
  if (!own.test(t)) return t.replace(/^## Unreleased\s*$/m, `## Unreleased\n\n## ${version} — ${date}\n`);
  const m = /^## Unreleased[ \t]*\n([\s\S]*?)(?=^## )/m.exec(t);
  const added = m ? m[1].trim() : "";
  const without = t.replace(m[0], "## Unreleased\n\n");
  return without.replace(own, () => `## ${version} — ${date}${added ? `\n\n${added}` : ""}`);
}

function main(argv) {
  const [cmd, ...rest] = argv;
  const opt = (name) => { const i = rest.indexOf(name); return i >= 0 ? rest[i + 1] : undefined; };
  try {
    if (cmd === "check") {
      const tag = opt("--tag");
      const problems = check({ tag });
      if (problems.length) { for (const p of problems) console.error(`release check: ${p}`); process.exit(1); }
      console.log(`release check: ok (${versions()[0].version}${tag ? `, tag ${tag}` : ""})`);
    } else if (cmd === "notes") {
      const tag = opt("--tag");
      if (!tag) throw new Error("--tag is required");
      const text = notes(tag);
      const out = opt("--out");
      if (out) writeFileSync(out, text); else process.stdout.write(text);
    } else if (cmd === "rc-gate") {
      const tag = opt("--tag");
      const file_ = opt("--releases");
      if (!tag || !file_) throw new Error("--tag and --releases are required");
      const releases = parseReleases(readFileSync(file_, "utf8"));
      const rc = parseTag(tag)?.pre ? null : newestRc(tag, releases);
      const changes = rc ? tagChanges(rc.tag_name, tag) : {};
      const problems = rcGate({ tag, releases, ...changes, changelog: read("CHANGELOG.md") });
      if (problems.length) { for (const p of problems) console.error(`release candidate check: ${p}`); process.exit(1); }
      console.log(`release candidate check: ok (${tag}${rc ? `, after ${rc.tag_name}` : ""})`);
    } else if (cmd === "bump") {
      const version = rest[0];
      bump(version, opt("--date") ?? new Date().toISOString().slice(0, 10));
      console.log(`bumped to ${version}; review with git diff, then run: node scripts/release.mjs check`);
    } else {
      console.error("usage: release.mjs check [--tag TAG] | notes --tag TAG [--out FILE] | bump X.Y.Z [--date YYYY-MM-DD] | rc-gate --tag TAG --releases FILE");
      process.exit(2);
    }
  } catch (e) {
    console.error(`release: ${e.message}`);
    process.exit(1);
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main(process.argv.slice(2));
