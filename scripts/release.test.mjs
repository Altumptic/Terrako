import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseTag, sections, check, notes, versions, forbiddenWords, closeUnreleased, rcGate, newestRc, tagChanges, parseReleases, securityProblems, docsCurrent, labelLinks, VERSION } from "./release.mjs";

test("tags: release, candidate, and everything else", () => {
  assert.deepEqual(parseTag("v0.10.0"), { version: "0.10.0", rc: null, pre: false });
  assert.deepEqual(parseTag("v1.2.3-rc.4"), { version: "1.2.3", rc: 4, pre: true });
  for (const bad of ["0.10.0", "v0.10", "v0.10.0-beta.1", "v0.10.0-rc", "v0.10.0-rc.1.2", "v0.10.0+build", "latest"]) {
    assert.equal(parseTag(bad), null, bad);
  }
});

test("changelog sections", () => {
  const s = sections("# Changelog\n\nintro\n\n## Unreleased\n\n### Changed\n- a\n\n## 0.2.0 — 2026-01-02\n\n- b\n\n## 0.1.0 — 2025-12-01\n\n- c\n");
  assert.deepEqual(s.map((x) => x.version), [null, "0.2.0", "0.1.0"]);
  assert.equal(s[1].date, "2026-01-02");
  assert.equal(s[1].body, "- b");
});

test("the repository's files agree with each other", () => {
  assert.deepEqual(check(), []);
});

test("a tag for another version is refused", () => {
  const problems = check({ tag: "v99.0.0" });
  assert.ok(problems.some((p) => p.includes("tag v99.0.0")), problems.join("\n"));
});

test("a candidate of the current version gets a banner and the download table", () => {
  const base = versions()[0].version.split("-")[0];
  const text = notes(`v${base}-rc.2`);
  assert.match(text, new RegExp(`^> \\*\\*Release candidate 2 of ${base.replaceAll(".", "\\.")}`));
  assert.ok(text.includes(`Terrako-Setup-${base}-rc.2.exe`));
  assert.ok(text.includes(`terrako-cli-v${base}-rc.2-linux-x64.tar.gz`));
  assert.ok(!text.includes("{{"), "unreplaced placeholder");
  assert.ok(!notes(`v${base}`).includes("Release candidate"));
});

test("the files and the tag must say the same, candidate suffix included", () => {
  const full = versions()[0].version;
  assert.ok(VERSION.test(full));
  const other = full.includes("-rc.") ? `v${full.split("-")[0]}` : `v${full}-rc.1`;
  assert.ok(check({ tag: other }).some((p) => p.includes(`tag ${other}`)));
});

test("a second candidate adds its changes to the same section", () => {
  const first = closeUnreleased("## Unreleased\n\n- a\n\n## 0.1.0 — 2025-12-01\n\n- z\n", "0.2.0", "2026-01-01");
  assert.deepEqual(sections(first).map((s) => s.version), [null, "0.2.0", "0.1.0"]);
  const second = closeUnreleased(first.replace("## Unreleased\n", "## Unreleased\n\n- b\n"), "0.2.0", "2026-02-02");
  const s = sections(second);
  assert.deepEqual(s.map((x) => x.version), [null, "0.2.0", "0.1.0"]);
  assert.equal(s[0].body, "");
  assert.equal(s[1].date, "2026-02-02");
  assert.match(s[1].body, /- b[\s\S]*- a/);
});

test("no word the baseline forbids in marketing is used", () => {
  assert.deepEqual(forbiddenWords(), []);
});

const NOW = Date.parse("2027-03-20T00:00:00Z");
const candidate = (tag_name, daysAgo, extra = {}) => ({ tag_name, prerelease: true, draft: false, published_at: new Date(NOW - daysAgo * 86400000).toISOString(), ...extra });
const LOG = "## Unreleased\n\n## 1.0.0 — 2027-03-19\n\n- m\n\n## 0.13.1 — 2027-03-19\n\n- p\n\n## 0.13.0 — 2027-03-19\n\n- a\n";
const gate = (tag, releases, more = {}) => rcGate({ tag, releases, changelog: LOG, now: NOW, ...more });

test("a final release needs a candidate that was public long enough", () => {
  assert.match(gate("v0.13.0", []).join(), /no published release candidate/);
  assert.match(gate("v0.13.0", [candidate("v0.13.0-rc.1", 6)]).join(), /a minor release needs 7/);
  assert.deepEqual(gate("v0.13.0", [candidate("v0.13.0-rc.1", 7)]), []);
  assert.match(gate("v0.13.1", [candidate("v0.13.1-rc.1", 0.9)]).join(), /a patch release needs 1/);
  assert.deepEqual(gate("v0.13.1", [candidate("v0.13.1-rc.1", 1)]), []);
  assert.match(gate("v1.0.0", [candidate("v1.0.0-rc.1", 13)]).join(), /a major release needs 14/);
  // Drafts, another version's candidates and full releases do not count; the newest candidate does.
  for (const other of [candidate("v0.13.0-rc.1", 30, { draft: true }), candidate("v0.12.0-rc.1", 30), candidate("v0.13.0-rc.1", 30, { prerelease: false })]) {
    assert.equal(gate("v0.13.0", [other]).length, 1, JSON.stringify(other));
  }
  const two = [candidate("v0.13.0-rc.10", 2), candidate("v0.13.0-rc.9", 20)];
  assert.equal(newestRc("v0.13.0", two).tag_name, "v0.13.0-rc.10");
  assert.match(gate("v0.13.0", two).join(), /rc\.10 was published 2\.0 days ago/);
});

test("candidates are never gated", () => {
  assert.deepEqual(gate("v0.13.0-rc.1", []), []);
});

test("only the version and the documents may change after the candidate", () => {
  const releases = [candidate("v0.13.0-rc.1", 8)];
  const texts = {
    "Cargo.toml": ['version = "0.13.0-rc.1"\nserde = "1"\n', 'version = "0.13.0"\nserde = "1"\n'],
    "apps/desktop/package.json": ['{"version": "0.13.0-rc.1", "a": "1.0.0"}', '{"version": "0.13.0", "a": "2.0.0"}'],
  };
  const contents = (p) => texts[p];
  assert.deepEqual(gate("v0.13.0", releases, { changedFiles: ["CHANGELOG.md", "docs/a.md", "site/index.html", "CITATION.cff", "Cargo.toml"], contents }), []);
  const problems = gate("v0.13.0", releases, { changedFiles: ["apps/desktop/package.json", "crates/paranoia-core/src/lib.rs", ".github/workflows/ci.yml"], contents });
  assert.equal(problems.length, 3, problems.join("\n"));
  assert.match(problems[0], /more than the version number/);
});

test("an urgent fix skips the candidate only when it says why and what was tested, in the notes too", () => {
  const log = (lines) => `## Unreleased\n\n## 0.13.1 — 2027-03-19\n\n${lines}\n\n- p\n`;
  const run = (lines) => rcGate({ tag: "v0.13.1", releases: [], changelog: log(lines), now: NOW });
  assert.deepEqual(run("Urgent: a crafted file runs code.\nTested instead: the regression test and the fuzzers."), []);
  assert.match(run("Urgent: a crafted file runs code.").join(), /needs both/);
  assert.match(run("Urgent:\nTested instead: x").join(), /needs both/);
  assert.equal(run("Not Urgent: x").length, 1);
});

test("the changes between two tags are read from git", () => {
  const dir = mkdtempSync(join(tmpdir(), "rc-gate-"));
  try {
    const git = (...args) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "tag.gpgSign=false", "-c", "commit.gpgSign=false", ...args], { cwd: dir, stdio: "pipe" });
    git("init", "-q");
    writeFileSync(join(dir, "Cargo.toml"), 'version = "0.13.0-rc.1"\n');
    git("add", "-A");
    git("commit", "-q", "-m", "rc");
    git("tag", "v0.13.0-rc.1");
    writeFileSync(join(dir, "Cargo.toml"), 'version = "0.13.0"\n');
    writeFileSync(join(dir, "main.rs"), "fn main() {}\n");
    git("add", "-A");
    git("commit", "-q", "-m", "release");
    git("tag", "v0.13.0");
    const changes = tagChanges("v0.13.0-rc.1", "v0.13.0", dir);
    assert.deepEqual(changes.changedFiles.sort(), ["Cargo.toml", "main.rs"]);
    assert.deepEqual(changes.contents("main.rs"), ["", "fn main() {}\n"]);
    assert.deepEqual(gate("v0.13.0", [candidate("v0.13.0-rc.1", 8)], changes), ["main.rs changed after v0.13.0-rc.1; make another candidate"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  assert.equal(parseReleases('{"tag_name":"a"}\n{"tag_name":"b"}\n').length, 2);
  assert.equal(parseReleases('[{"tag_name":"a"}]').length, 1);
});

test("a security line needs an identifier, who is affected and the fixed version", () => {
  const good = "### Security\n- **TERRAKO-2027-01** (Medium). Affected: 0.12.0 and earlier. Fixed: 0.13.0. A crash.\n" +
    "- **GHSA-g3hv-75wg-m249, CVE-2027-12345** (Low). Affected: none released.\n  Fixed: 0.13.0. Wrapped\n  over lines.\n\n### Added\n- anything";
  assert.deepEqual(securityProblems(good, "0.13.0"), []);
  const line = (l) => securityProblems(`### Added\n- x\n\n### Security\n${l}\n`, "0.13.0");
  for (const bad of [
    "- A crash is fixed.",
    "- **TERRAKO-2027-01** (Medium). Fixed: 0.13.0. A crash.",
    "- **TERRAKO-2027-01** (Medium). Affected: 0.12.0. A crash.",
    "- **TERRAKO-2027-01**. Affected: 0.12.0. Fixed: 0.13.0. A crash.",
    "- **BUG-1** (Low). Affected: 0.12.0. Fixed: 0.13.0. A crash.",
    "A paragraph about a fix.",
  ]) {
    assert.equal(line(bad).length, 1, bad);
  }
  assert.match(line("- **TERRAKO-2027-01** (Low). Affected: 0.12.0. Fixed: 0.12.1. A crash.").join(), /says "Fixed: 0\.12\.1"/);
  assert.deepEqual(securityProblems("### Added\n- no security section", "0.13.0"), []);
});

test("the security lines of 0.12.0 are complete", () => {
  const section = sections(readFileSync(new URL("../CHANGELOG.md", import.meta.url), "utf8").replace(/\r\n/g, "\n")).find((s) => s.version === "0.12.0");
  assert.match(section.body, /TERRAKO-2026-01/);
  assert.deepEqual(securityProblems(section.body, "0.12.0"), []);
});

test("SECURITY.md never moves a published support date earlier", () => {
  const security = readFileSync(new URL("../SECURITY.md", import.meta.url), "utf8");
  // The dates published with 0.10.0, 0.11.0 and 0.12.0 (Strata VUL-4).
  for (const [version, until] of [["0.11.0", "2027-01-27"], ["0.10.0", "2027-01-21"], ["0.9.0", "2027-01-19"]]) {
    const row = security.split(/\r?\n/).find((l) => l.startsWith(`| ${version} |`));
    const published = /until (\d{4}-\d{2}-\d{2})/.exec(row ?? "")?.[1];
    assert.ok(published >= until, `${version}: ${row}`);
  }
  assert.match(security, /Acknowledgement within 72 hours/);
});

test("the citation file is one of the places the version is kept", () => {
  assert.ok(versions().some((v) => v.where === "CITATION.cff" && v.version === versions()[0].version));
});

test("a page that still speaks of an older version fails", () => {
  const problems = docsCurrent("0.13.0", { "site/index.html": "Version 0.12.0 has no x. Since 0.10.0 it can. version v0.13.0" });
  assert.deepEqual(problems, ["site/index.html speaks of version 0.12.0; the current one is 0.13.0"]);
});

test("every README label links to a file and a heading that exist", () => {
  const files = { "docs/V.md": "# V\n\n## 2. Check the signature on SHA256SUMS\n", "a.mjs": "" };
  const readFile = (p) => files[p] ?? null;
  const run = (line) => labelLinks(`intro\n\n${line} ([what these mean](x); y)\n`, readFile);
  assert.deepEqual(run("[`PSB-C`](a.mjs) · [`SIGNED`](docs/V.md#2-check-the-signature-on-sha256sums) · [`AUDIT:NONE`](https://example.com)"), []);
  assert.match(run("[`PSB-C`](a.mjs) · `SIGNED`").join(), /`SIGNED` does not link/);
  assert.match(run("[`PSB-C`](gone.md)").join(), /gone\.md, which does not exist/);
  assert.match(run("[`PSB-C`](docs/V.md#gone)").join(), /has no such heading/);
  assert.match(labelLinks("no labels", readFile).join(), /no line of labels/);
});
