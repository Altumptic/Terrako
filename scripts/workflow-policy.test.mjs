// Rules the workflows and dependency settings must keep, read as plain text (no YAML library:
// the release must not depend on a package to check itself). docs/PSB.md names this file.
import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";

const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const workflows = readdirSync(new URL("../.github/workflows/", import.meta.url))
  .filter((f) => /\.ya?ml$/.test(f))
  .map((f) => ({ name: f, text: read(`.github/workflows/${f}`) }));
/** Lines that are not comments. */
const code = (text) => text.split("\n").filter((l) => !/^\s*#/.test(l));

test("dependabot waits seven days for every ecosystem", () => {
  const entries = read(".github/dependabot.yml").split(/^ {2}- package-ecosystem: /m).slice(1);
  assert.ok(entries.length >= 3);
  for (const e of entries) assert.match(e, /^ {4}cooldown:\n {6}default-days: 7$/m, e.split("\n")[0]);
});

test("npm resolves nothing younger than a week and records exact versions", () => {
  assert.match(read("apps/desktop/.npmrc"), /^min-release-age=7$/m);
  const pkg = JSON.parse(read("apps/desktop/package.json"));
  for (const [name, range] of Object.entries(pkg.devDependencies)) assert.match(range, /^\d+\.\d+\.\d+(-[\w.]+)?$/, `${name} is not pinned`);
  // Every package that declares an install script is listed, and none may run it.
  const lock = JSON.parse(read("apps/desktop/package-lock.json"));
  const scripted = Object.entries(lock.packages)
    .filter(([, p]) => p.hasInstallScript)
    .map(([path, p]) => `${path.slice(path.lastIndexOf("node_modules/") + 13)}@${p.version}`);
  assert.deepEqual(pkg.allowScripts, Object.fromEntries(scripted.map((s) => [s, false])));
});

test("builds use the lock files and no install scripts", () => {
  for (const w of workflows) {
    for (const line of code(w.text)) {
      if (/\bnpm (ci|install|i)\b/.test(line)) assert.match(line, /\bnpm ci\b.*--ignore-scripts/, `${w.name}: ${line.trim()}`);
      if (/\bcargo (build|test|clippy|run)\b/.test(line)) assert.match(line, /--locked\b/, `${w.name}: ${line.trim()}`);
      if (/^\s*tool:/.test(line)) assert.match(line, /tool: [\w-]+@\d+\.\d+\.\d+$/, `${w.name}: ${line.trim()}`);
    }
  }
  assert.match(read("scripts/build-wasm.mjs"), /"--locked"/);
});

test("the audit job checks how old a new dependency is", () => {
  const ci = read(".github/workflows/ci.yml");
  assert.match(ci, /node scripts\/dependency-age\.mjs --base/);
});

test("a release is uploaded as a draft, published when complete, and checked for its lock", () => {
  const ci = read(".github/workflows/ci.yml");
  const upload = ci.indexOf("uses: softprops/action-gh-release@");
  const step = ci.slice(upload, ci.indexOf("\n      - ", upload));
  assert.match(step, /^ {10}draft: true$/m);
  assert.doesNotMatch(step, /make_latest|prerelease:/, "publishing is decided by the later step");
  const compared = ci.indexOf('diff "$RUNNER_TEMP/expected-assets.txt"');
  const published = ci.indexOf("--draft=false");
  const verified = ci.indexOf('gh release verify "$TAG"');
  assert.ok(upload > 0 && compared > upload && published > compared && verified > published);
  assert.match(ci, /--draft=false --prerelease --latest=false/);
  assert.match(ci, /gh release verify-asset "\$TAG"/);
});

/** The jobs of ci.yml as { name: text }. */
function jobs() {
  const body = code(read(".github/workflows/ci.yml")).join("\n").split(/^jobs:$/m)[1];
  const parts = body.split(/^ {2}([a-z0-9-]+):$/m).slice(1);
  return Object.fromEntries(parts.flatMap((p, i) => (i % 2 ? [] : [[p, parts[i + 1]]])));
}
/** The jobs that build, describe or publish what users download. */
const RELEASE_JOBS = ["cli", "cli-windows", "desktop", "sbom", "publish"];

test("every outside action is pinned to a commit, and no workflow runs on pull_request_target", () => {
  for (const w of workflows) {
    for (const line of code(w.text)) {
      const use = /^\s*(?:- )?uses:\s*(\S+)/.exec(line)?.[1];
      if (use && !use.startsWith("./")) assert.match(use, /@[0-9a-f]{40}$/, `${w.name}: ${use}`);
      assert.doesNotMatch(line, /pull_request_target/, w.name);
    }
  }
});

test("release jobs restore no cache and wait for the version and tag checks", () => {
  const all = jobs();
  for (const name of RELEASE_JOBS) {
    const job = all[name];
    assert.ok(job, `job ${name} is missing`);
    assert.doesNotMatch(job, /actions\/cache|rust-cache|cache: npm/, name);
    assert.match(job, /needs: \[[^\]]*release-metadata[^\]]*\]/, name);
    const nodes = job.split("actions/setup-node@").slice(1);
    for (const step of nodes) assert.match(step.split(/\n {6}- /)[0], /package-manager-cache: false/, name);
  }
});

test("only the publish job can write or sign, and it installs nothing", () => {
  assert.match(read(".github/workflows/ci.yml"), /^permissions:\n {2}contents: read\n/m);
  for (const [name, job] of Object.entries(jobs())) {
    if (name !== "publish") assert.doesNotMatch(job, /permissions:|: write\b/, name);
  }
  assert.doesNotMatch(jobs().publish, /(^|[\s;&|(])(npm|npx|cargo|pip)\s/m);
  assert.match(jobs().publish, /needs: \[[^\]]*\bsbom\b/);
});

test("a job that reads a signing secret or publishes uses the release environment", () => {
  for (const [name, job] of Object.entries(jobs())) {
    if (!/secrets\./.test(job) && name !== "publish") continue;
    assert.match(job, /^ {4}environment: (release$|\$\{\{ startsWith\(github\.ref, 'refs\/tags\/v'\) && 'release' \|\| '' \}\}$)/m, name);
  }
});

test("the Windows signature check names the files the build produces", () => {
  const desktop = jobs().desktop;
  const built = [...desktop.matchAll(/test -f "(out\/[^"]+)"/g)].map((m) => m[1]);
  const list = /foreach \(\$f in @\((.*?)\)\)/.exec(desktop)?.[1];
  assert.ok(list, "no signature check found");
  const checked = [...list.replaceAll(`'"$version"'`, "$version").matchAll(/"(out\/[^"]+)"/g)].map((m) => m[1]);
  assert.equal(checked.length, 2);
  for (const file of checked) assert.ok(built.includes(file), `${file} is never built (${built.join(", ")})`);
});
