import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { NO_KEY_UNTIL, signers, verifyTag } from "./verify-tag.mjs";

// A developer's own signing settings must not leak into the temporary repository.
const dir = mkdtempSync(join(tmpdir(), "verify-tag-"));
writeFileSync(join(dir, "gitconfig"), "[user]\n\tname = t\n\temail = t@example.com\n");
process.env.GIT_CONFIG_GLOBAL = join(dir, "gitconfig");
process.env.GIT_CONFIG_NOSYSTEM = "1";
test.after(() => rmSync(dir, { recursive: true, force: true }));

const repo = join(dir, "repo");
const git = (...args) => execFileSync("git", args, { cwd: repo, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] });
execFileSync("git", ["init", "-q", repo]);
git("commit", "-q", "--allow-empty", "-m", "first");

function key(name) {
  const path = join(dir, name);
  execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", name, "-f", path]);
  return path;
}
const sign = (tag, keyPath) => git("-c", "gpg.format=ssh", "-c", `user.signingkey=${keyPath}`, "tag", "-s", tag, "-m", tag);

const maintainer = key("maintainer");
const stranger = key("stranger");
const allowed = join(dir, "allowed_signers");
writeFileSync(allowed, `# keys\nmaintainer@altumptic.com namespaces="git" ${readFileSync(`${maintainer}.pub`, "utf8").trim()}\n`);
const check = (tag, signersFile = allowed, today) => verifyTag({ repo, tag, signersFile, today });

test("a tag signed by a listed key passes", () => {
  sign("v1.0.0", maintainer);
  assert.deepEqual(check("v1.0.0"), { problems: [], warnings: [] });
});

test("unsigned, lightweight, missing and foreign-key tags fail", () => {
  git("tag", "-a", "v1.0.1", "-m", "unsigned");
  git("tag", "v1.0.2");
  sign("v1.0.3", stranger);
  for (const [tag, why] of [["v1.0.1", /not signed/], ["v1.0.2", /lightweight/], ["v1.0.3", /not signed by a key/], ["v9.9.9", /no tag/], ["--help", /not a release tag/]]) {
    assert.match(check(tag).problems.join("\n"), why, tag);
  }
});

test("a signed tag cannot be reused under another name or for another commit", () => {
  sign("v2.0.0", maintainer);
  git("update-ref", "refs/tags/v2.1.0", git("rev-parse", "refs/tags/v2.0.0").trim());
  assert.match(check("v2.1.0").problems.join("\n"), /is named v2\.0\.0/);
  git("commit", "-q", "--allow-empty", "-m", "second");
  assert.match(check("v2.0.0").problems.join("\n"), /does not point at the commit/);
});

test("without a key the check warns until the exception ends, then fails", () => {
  const none = join(dir, "none");
  writeFileSync(none, "# no key yet\n\n");
  const before = check("v1.0.1", none, NO_KEY_UNTIL);
  assert.deepEqual(before.problems, []);
  assert.match(before.warnings.join("\n"), /PSB-EX-9/);
  assert.equal(check("v1.0.1", none, "2027-05-01").problems.length, 1);
});

test("the repository's key file parses, and docs/PSB.md has the same end date", () => {
  for (const line of signers(readFileSync(new URL("../keys/allowed_signers", import.meta.url), "utf8"))) {
    assert.match(line, /^\S+@\S+ namespaces="git" (sk-)?ssh-ed25519(@openssh\.com)? [A-Za-z0-9+/=]+( .*)?$/);
  }
  const psb = readFileSync(new URL("../docs/PSB.md", import.meta.url), "utf8");
  const row = psb.split(/\r?\n/).find((l) => l.startsWith("| PSB-EX-9 |"));
  if (row) assert.ok(row.trimEnd().endsWith(`${NO_KEY_UNTIL} |`), row);
});
