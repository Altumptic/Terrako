// Claims the documents make that can be checked without reading them by eye.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url), "utf8").replace(/\r\n/g, "\n");

/** The rows of the first table under `## heading`, header included, as cell arrays. */
function table(text, heading) {
  const section = text.split(`\n## ${heading}\n`)[1]?.split("\n## ")[0] ?? "";
  const lines = section.split("\n").filter((l) => l.startsWith("|"));
  return lines.filter((l) => !/^\|[\s|:-]+$/.test(l)).map((l) => l.split("|").slice(1, -1).map((c) => c.trim()));
}

test("the cryptography table says for every algorithm what post-quantum needs (Strata CRY-3)", () => {
  const [head, ...rows] = table(read("docs/SECURITY-DESIGN.md"), "Hashes and crypto");
  assert.deepEqual(head, ["Use", "Algorithm", "Post-quantum: what has to happen"]);
  for (const row of rows) {
    assert.equal(row.length, 3, row.join(" | "));
    for (const cell of row) assert.ok(cell, row.join(" | "));
  }
  const all = rows.map((r) => r.join(" ")).join("\n");
  for (const what of ["SHA256SUMS", "attestations", "Release tags", "Commit signatures", "OpenPGP", "TLS 1.2", "GDB", "safeStorage", "SHA-256", "MD5", "CRC-16", "Authenticode"]) {
    assert.ok(all.includes(what), `${what} is missing from the table`);
  }
});

test("the README says what Terrako is for and what it will not do (Strata DES-4)", () => {
  const who = read("README.md").split("\n## Who it is for\n")[1]?.split("\n## ")[0] ?? "";
  assert.match(who, /allowed to analyse/);
  assert.match(who, /not a tool for getting into systems without permission/);
});
