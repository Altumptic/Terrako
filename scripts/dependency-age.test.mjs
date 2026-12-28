import test from "node:test";
import assert from "node:assert/strict";
import { added, cargoPackages, checkAges, npmPackages } from "./dependency-age.mjs";

const NOW = Date.parse("2027-03-20T00:00:00Z");
const daysAgo = (n) => new Date(NOW - n * 86400000).toISOString();
const CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index";

const crate = (name, version, source = CRATES_IO) => `[[package]]\nname = "${name}"\nversion = "${version}"\n${source ? `source = "${source}"\n` : ""}\n`;
const lock = (entries) => JSON.stringify({ lockfileVersion: 3, packages: { "": { version: "1.0.0" }, ...entries } });
const npm = (name, version) => ({ version, resolved: `https://registry.npmjs.org/${name}/-/x-${version}.tgz` });

/** A registry that knows the publication date of the versions in `ages` (days). */
function registry(ages, seen = []) {
  return async (url) => {
    seen.push(url);
    const json = (body) => ({ ok: true, status: 200, json: async () => body });
    const c = /crates\.io\/api\/v1\/crates\/([^/]+)\/(.+)$/.exec(url);
    if (c) {
      const age = ages[`${c[1]}@${decodeURIComponent(c[2])}`];
      return age === undefined ? { ok: false, status: 404 } : json({ version: { created_at: daysAgo(age) } });
    }
    const name = decodeURIComponent(url.split("registry.npmjs.org/")[1]);
    const time = Object.fromEntries(Object.entries(ages).filter(([k]) => k.startsWith(`${name}@`)).map(([k, a]) => [k.slice(name.length + 1), daysAgo(a)]));
    return json({ time });
  };
}

test("only versions the base does not have are looked at", () => {
  const before = cargoPackages(crate("ours", "1.0.0", null) + crate("serde", "1.0.0"));
  const after = cargoPackages(crate("ours", "2.0.0", null) + crate("serde", "1.0.0") + crate("serde", "1.0.1"));
  assert.deepEqual(added(before, after).map((p) => `${p.name}@${p.version}`), ["serde@1.0.1"]);

  const a = npmPackages(lock({ "node_modules/a": npm("a", "1.0.0") }));
  const b = npmPackages(lock({ "node_modules/a": npm("a", "1.0.0"), "node_modules/x/node_modules/@s/b": npm("@s/b", "2.0.0"), "node_modules/a/node_modules/c": { version: "1.0.0", inBundle: true } }));
  assert.deepEqual(added(a, b).map((p) => `${p.name}@${p.version}`), ["@s/b@2.0.0"]);
});

test("a young version fails, a week-old one passes", async () => {
  const packages = [...cargoPackages(crate("young", "1.0.0") + crate("old", "1.0.0")), ...npmPackages(lock({ "node_modules/@s/new": npm("@s/new", "3.0.0") }))];
  const seen = [];
  const problems = await checkAges(packages, { now: NOW, fetchImpl: registry({ "young@1.0.0": 6.9, "old@1.0.0": 7, "@s/new@3.0.0": 0.5 }, seen) });
  assert.equal(problems.length, 2, problems.join("\n"));
  assert.match(problems[0], /crates\.io young@1\.0\.0 was published 6 days ago/);
  assert.match(problems[1], /npm @s\/new@3\.0\.0 was published 0 days ago/);
  assert.ok(seen.includes("https://registry.npmjs.org/@s%2fnew"));
});

test("a security fix is allowed until its date, and only with an advisory", async () => {
  const packages = cargoPackages(crate("fix", "1.0.1"));
  const fetchImpl = registry({ "fix@1.0.1": 1 });
  const run = (entry) => checkAges(packages, { now: NOW, fetchImpl, allow: [{ name: "fix", version: "1.0.1", ...entry }] });
  assert.deepEqual(await run({ advisory: "RUSTSEC-2027-0001", until: "2027-03-27" }), []);
  assert.equal((await run({ advisory: "RUSTSEC-2027-0001", until: "2027-03-19" })).length, 1, "the date has passed");
  assert.match((await run({ advisory: "because", until: "2027-03-27" })).join("\n"), /advisory id/);
});

test("what cannot be checked fails", async () => {
  const problems = await checkAges(
    [
      ...cargoPackages(crate("missing", "1.0.0") + crate("forked", "1.0.0", "git+https://example.com/forked#abc")),
      ...npmPackages(lock({ "node_modules/tarball": { version: "1.0.0", resolved: "https://example.com/t.tgz" }, "node_modules/odd": npm("odd", "../../etc") })),
    ],
    { now: NOW, fetchImpl: registry({}) },
  );
  assert.equal(problems.length, 4, problems.join("\n"));
  assert.match(problems.join("\n"), /could not find out/);
  assert.match(problems.join("\n"), /does not come from the public registry \(git\+/);
  assert.match(problems.join("\n"), /is not a name and version/);
});
