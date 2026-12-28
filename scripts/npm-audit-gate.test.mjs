import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ACCEPTED, evaluate } from "./npm-audit-gate.mjs";

const report = (...advisories) => ({
  vulnerabilities: Object.fromEntries(advisories.map(([pkg, id]) => [pkg, { via: [{ url: `https://github.com/advisories/${id}`, title: "t", severity: "high" }] }])),
});

test("an advisory fails the build unless it is accepted and the date has not passed", () => {
  const r = report(["a", "GHSA-aaaa-aaaa-aaaa"], ["b", "GHSA-bbbb-bbbb-bbbb"]);
  const accepted = { "GHSA-aaaa-aaaa-aaaa": { until: "2027-02-01" }, "GHSA-cccc-cccc-cccc": { until: "2027-02-01" } };
  const on = evaluate(r, accepted, "2027-02-01");
  assert.deepEqual(on.accept.map((a) => a.id), ["GHSA-aaaa-aaaa-aaaa"]);
  assert.deepEqual(on.block.map((a) => a.id), ["GHSA-bbbb-bbbb-bbbb"]);
  assert.deepEqual(on.stale, ["GHSA-cccc-cccc-cccc"]);
  assert.equal(evaluate(r, accepted, "2027-02-02").block.length, 2, "the day after it expires");
  assert.equal(evaluate(report(["a", "constructor"]), {}, "2027-01-01").block.length, 1, "no prototype key is accepted");
});

test("every accepted advisory has a reason and an end date at most 90 days after it was accepted", () => {
  for (const [id, e] of Object.entries(ACCEPTED)) {
    assert.ok(e.pkg && e.reason, id);
    const days = (Date.parse(e.until) - Date.parse(e.since)) / 86400000;
    assert.ok(days > 0 && days <= 90, `${id}: ${e.since} to ${e.until}`);
  }
});

test("docs/PSB.md lists exactly the advisories the gate accepts", () => {
  const psb = readFileSync(new URL("../docs/PSB.md", import.meta.url), "utf8");
  const rows = psb.split("\n").filter((l) => /^\| PSB-EX-\d+ \|/.test(l) && l.includes("`npm audit`"));
  const listed = [...new Set(rows.flatMap((l) => l.match(/GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}/g) ?? []))];
  assert.deepEqual(listed.sort(), Object.keys(ACCEPTED).sort());
});

test("every exception row of docs/PSB.md has all five cells", () => {
  const psb = readFileSync(new URL("../docs/PSB.md", import.meta.url), "utf8");
  for (const row of psb.split("\n").filter((l) => /^\| PSB-EX-\d+ \|/.test(l))) {
    const cells = row.replaceAll("\\|", "").split("|").slice(1, -1).map((c) => c.trim());
    assert.equal(cells.length, 5, row.slice(0, 40));
    assert.match(cells[4], /^\d{4}-\d{2}-\d{2}/, `${cells[0]} has no expiry date`);
  }
});
