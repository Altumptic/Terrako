#!/usr/bin/env node
// A release is built only from a tag a maintainer signed (Strata REL-6).
//
//   node scripts/verify-tag.mjs --tag vX.Y.Z --signers FILE
//
// FILE is keys/allowed_signers as `main` has it, never the copy in the tagged tree. The tag
// must be an annotated tag object with an SSH signature by a listed key, carry the name it is
// pushed under, and point at the commit that is checked out.
//
// While the file lists no key the check cannot be made: it warns and passes until the last day
// of exception PSB-EX-9, and fails after it.

import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

/** The day PSB-EX-9 (unsigned release tags) expires, as in docs/PSB.md. */
export const NO_KEY_UNTIL = "2027-04-30";

/** The lines of an allowed-signers file that name a key. */
export function signers(text) {
  return String(text)
    .split(/\r?\n/)
    .filter((l) => l.trim() && !l.trim().startsWith("#"));
}

/**
 * @returns {{ problems: string[], warnings: string[] }} no problems means the tag may be released.
 */
export function verifyTag({ repo = ".", tag, signersFile, today = new Date().toISOString().slice(0, 10) }) {
  const problems = [];
  const warnings = [];
  if (!/^v[0-9][0-9A-Za-z.-]*$/.test(tag ?? "")) return { problems: [`"${tag}" is not a release tag name`], warnings };
  if (!signers(readFileSync(signersFile, "utf8")).length) {
    if (today <= NO_KEY_UNTIL) warnings.push(`keys/allowed_signers lists no key, so the signature of ${tag} was not checked (PSB-EX-9, until ${NO_KEY_UNTIL})`);
    else problems.push(`keys/allowed_signers lists no key and the exception PSB-EX-9 ended on ${NO_KEY_UNTIL}`);
    return { problems, warnings };
  }

  const git = (...args) => execFileSync("git", args, { cwd: repo, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  const ref = `refs/tags/${tag}`;
  let type;
  try {
    type = git("cat-file", "-t", ref).trim();
  } catch {
    return { problems: [`there is no tag ${tag}`], warnings };
  }
  if (type !== "tag") return { problems: [`${tag} is a lightweight tag; a release tag is made with git tag -s`], warnings };

  const object = git("cat-file", "tag", ref);
  if (!object.includes("\n-----BEGIN SSH SIGNATURE-----\n")) return { problems: [`${tag} is not signed with an SSH key`], warnings };
  // The signed text names the tag: an old signed tag pushed again under a new name is refused.
  const name = /^tag (.*)$/m.exec(object.split("\n\n")[0])?.[1];
  if (name !== tag) problems.push(`the signed tag is named ${name}, not ${tag}`);
  if (git("rev-parse", `${ref}^{commit}`).trim() !== git("rev-parse", "HEAD^{commit}").trim()) {
    problems.push(`${tag} does not point at the commit that is checked out`);
  }
  const r = spawnSync("git", ["-c", "gpg.format=ssh", "-c", `gpg.ssh.allowedSignersFile=${resolve(signersFile)}`, "tag", "-v", tag], {
    cwd: repo,
    encoding: "utf8",
  });
  if (r.status !== 0) problems.push(`${tag} is not signed by a key in keys/allowed_signers: ${(r.stderr || r.error?.message || "").trim()}`);
  return { problems, warnings };
}

function main(argv) {
  const opt = (name) => {
    const i = argv.indexOf(name);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  const tag = opt("--tag");
  const signersFile = opt("--signers");
  if (!tag || !signersFile) {
    console.error("usage: verify-tag.mjs --tag vX.Y.Z --signers FILE");
    process.exit(2);
  }
  const { problems, warnings } = verifyTag({ tag, signersFile });
  for (const w of warnings) console.log(`::warning::${w}`);
  for (const p of problems) console.error(`tag check: ${p}`);
  if (!problems.length && !warnings.length) console.log(`tag check: ${tag} is signed by a maintainer key`);
  process.exit(problems.length ? 1 : 0);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main(process.argv.slice(2));
