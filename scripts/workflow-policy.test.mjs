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
