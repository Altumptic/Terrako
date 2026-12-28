# Releasing

How a Terrako release is made, what the version numbers promise, and how long a version is supported.

## Versions

Terrako uses [SemVer](https://semver.org/): `MAJOR.MINOR.PATCH`.

- Before 1.0, a **minor** version (`0.10`, `0.11`) may change behaviour, file formats and command-line flags; the CHANGELOG says what and how to migrate. Knowledge bases and workspaces from older versions are loaded by newer ones; if that ever has to break, the release says so first.
- A **patch** version (`0.10.1`) contains only fixes: crashes and hangs on input, wrong results, security problems, packaging bugs. No new features, no behaviour changes beyond the fix.
- `1.0` is declared when the file formats and the command-line, MCP and query interfaces are stable and we are ready to keep them compatible within a major version. Until then they are documented but may change between minors.

Release numbers are never reused or moved. A bad release is superseded by the next patch version, and the broken release is marked in the CHANGELOG and on its GitHub page; it is not deleted.

## Channels

| | Tag | Meant for |
| --- | --- | --- |
| Release | `v0.10.0` | Everyone. Marked "latest" on GitHub. |
| Release candidate | `v0.10.0-rc.1`, `-rc.2`… | People who want to test it first. Marked pre-release, never "latest". Built and checked exactly like a release. |
| `main` | none | Development. Builds are not published. CI keeps it green, but it has no release notes and no migration guarantees. |

A candidate says what it is everywhere: the files, `--version`, About, the file names and the tag all read `0.10.0-rc.2` (Strata 1.1, §1.4). The final release is built again from the same sources with the version set to `0.10.0`, so the two downloads never share a name.

## What is supported

Fixes, security fixes included, are made in the **latest release** only (and, while one is open, its release candidates); nothing is backported. There is one maintainer; fixing older minors as well would mean fixes that nobody has time to test. A version that [SECURITY.md](../SECURITY.md#supported-versions) lists with an end date is supported until that date: a flaw found in it is fixed in the latest release. If you need to stay on an older version, read the CHANGELOG between yours and the current one before upgrading, and see [SECURITY.md](../SECURITY.md) for how vulnerabilities are handled.

Cadence: a minor release when a set of changes is ready and measured, not on a calendar. Patch releases as soon as a fix is verified. Dependency updates (Dependabot) land on `main` continuously and ship with the next release; a security advisory in a dependency we actually use triggers a patch release.

## Making a release

Everything below is checked by `node scripts/release.mjs check` (CI runs it on every push, and on a tag it also checks the tag against the files and the CHANGELOG).

1. **Decide the version.** Patch if the change list is only fixes, otherwise the next minor.
2. **Write the CHANGELOG.** Entries go under `## Unreleased` while you work, under *Added / Changed / Deprecated / Removed / Fixed / Security*. Say what the user sees, not what the code did. Put measured claims next to their measurement. Every bullet under *Security* is one flaw, written as

   ```
   - **TERRAKO-2027-01** (Medium). Affected: 0.12.0 and earlier. Fixed: 0.13.0. What could happen.
   ```

   with a CVE or GHSA id instead when there is one (several ids are separated by commas), and `Affected: none released` for a flaw found before it shipped. The version after `Fixed:` is the section's own. A tag is refused otherwise. A dependency bump with no advisory id goes under *Changed*.
3. **Bump.** `node scripts/release.mjs bump 0.10.0` sets the version in `Cargo.toml`, `Cargo.lock`, `apps/desktop/package.json` and its lockfile and `CITATION.cff`, and turns `Unreleased` into `## 0.10.0 — <today>`. Review `git diff`, run `cargo test --workspace` and `npm test` in `apps/desktop`, commit as `Release 0.10.0`, and push to `main`.
4. **Check the release builds.** Run the *CI* workflow by hand on `main` (Actions → CI → Run workflow). It builds every CLI and desktop package, runs the launch and packaging smoke tests, and stops before publishing.
5. **Release candidate.** Set the version (`node scripts/release.mjs bump 0.10.0-rc.1`), merge, then sign a tag on the commit (`git tag -s v0.10.0-rc.1 -m v0.10.0-rc.1`, see *Signed tags* below) and push the tag. The publish job builds, checksums, signs and attests the files and creates a **pre-release** with notes generated from the CHANGELOG. Install it on each platform you can. Every release has a candidate that was public for at least **14 days** (major), **7 days** (minor, `0.y.0` included) or **1 day** (patch).
6. **Fix and repeat** (`-rc.2`) if the candidate has problems. Fixes go to `main` first; the candidate tag is moved only by creating the next one.
7. **Release.** When the candidate holds up, set the version to `0.10.0` (`bump 0.10.0`, a change of version and CHANGELOG date only), merge, sign the tag (`git tag -s v0.10.0 -m v0.10.0`) and push it. Same workflow, same checks; the release is marked latest.

   CI refuses the final tag (`node scripts/release.mjs rc-gate`) when no candidate of the version is old enough, or when anything but documents and the version number changed since the newest one. An urgent security or data-loss fix may skip the candidate: put a line starting `Urgent:` (why) and one starting `Tested instead:` (what was run) into the CHANGELOG section; both appear in the release notes.
8. **Package managers.** For a final release, CI generates a `packaging-bundle-vX.Y.Z` artifact containing Flatpak, WinGet, Homebrew (Formula + Cask) and AUR (`paranoia-bin`, `paranoia-cli-bin`) manifests from the verified `SHA256SUMS`. You can also reproduce it locally with `node scripts/packaging-manifests.mjs --tag vX.Y.Z --sums SHA256SUMS --date YYYY-MM-DD --out build/packaging` (see `packaging/{flatpak,winget,homebrew,aur}/README.md` and [VALIDATION-MATRIX.md](VALIDATION-MATRIX.md)).
9. **Afterwards.** Download the release once and run the verification steps from the notes ([VERIFY.md](VERIFY.md)); update the *Unreleased* section so new work has a place; mention the release wherever it is announced.

If a published release turns out to be broken: do not delete or retag it. Mark it in the CHANGELOG and on its page ("Superseded by 0.10.1: …"), fix on `main`, and release the next patch.

The publish job uploads every file to a draft, checks that the draft holds exactly those files, and only then publishes it. With *release immutability* on (Settings → General → Releases) GitHub then locks the files and the tag: the notes can still be edited, the files cannot, so a bad file is replaced only by a new version. The job runs `gh release verify` on a locked release and warns when a release is not locked. A failed publish job leaves a draft behind; delete the draft or re-run the job.

## Signed tags

A release tag is signed with an SSH key listed in [keys/allowed_signers](../keys/allowed_signers). Set it up once:

```bash
git config gpg.format ssh
git config user.signingkey ~/.ssh/terrako_release.pub
```

Add the public key to `keys/allowed_signers` on `main` (the line format is in the file) and to GitHub as a *signing* key. The *Release metadata* job reads the file from `main` and refuses a tag that is unsigned, lightweight, signed by another key, named differently from the object that was signed, or not on the commit being built (`scripts/verify-tag.mjs`). While the file lists no key the job only warns (PSB-EX-9); after 30 April 2027 it fails.

## Build rights

Only the publish job can write to the repository or sign (`contents`, `id-token` and `attestations` write). It installs no packages and restores no cache; the SBOMs are made in a job with read rights. The build jobs restore no cache either. Jobs that read a signing secret, and the publish job, run in the `release` environment on tags. `scripts/workflow-policy.test.mjs` fails CI when one of these rules is broken.

## Renaming

The product is now called Terrako (formerly Paranoia). v0.10.0 and earlier verify with `Altumptic/paranoia`, v0.11.0 and later with `Altumptic/Terrako` (see [VERIFY.md](VERIFY.md)). Which identifiers still carry the old name is in [RENAME.md](RENAME.md). The title of a GitHub release is `Terrako <tag>` (set in `.github/workflows/ci.yml`), and from the release after v0.11.0 its files are named `Terrako-<version>-*` and `terrako-cli-*`.

## Why the files are checked

A release that says `0.10.0` in the installer but `0.9.0` in the engine, or that ships without a CHANGELOG entry, is worse than a late release. `scripts/release.mjs` refuses: a version that differs between files, a tag that does not match them, an empty or missing CHANGELOG section, or entries still sitting under *Unreleased* when a final release is tagged.

## Updates for users

The app does not update itself. It can check, when you ask it to, whether a newer release exists (Help → Check for updates); it only reads the public GitHub release list and never downloads or installs anything. Installing is a deliberate step: download the new package, verify it ([VERIFY.md](VERIFY.md)), run it. Silent auto-update stays off until the packages carry platform signatures, because an updater that installs unsigned code on its own would be the weakest link in an otherwise verifiable chain.
