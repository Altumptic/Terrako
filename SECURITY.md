# Security policy

Terrako follows the [Altumptic vulnerability disclosure policy](https://altumptic.com/security). This page is the short version for this repository. Other project pages: [SUPPORT.md](SUPPORT.md) (where to take what), [GOVERNANCE.md](GOVERNANCE.md) (who decides) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Reporting a vulnerability

Please report privately, not in a public issue.

| | |
| --- | --- |
| Email | security@altumptic.com |
| PGP key | <https://altumptic.com/.well-known/pgp-key.txt> |
| Fingerprint | `36E6 4B62 5FF7 D266 0A12 A4FF 0718 3BF4 7A34 168C` (Ed25519 / Cv25519) |
| Machine-readable | <https://altumptic.com/.well-known/security.txt> |

Reports about a vulnerability go to `security@altumptic.com`; the key above is issued to that address. Everything else (a correction, a question, a fake site, account or app that uses the name) goes to `contact@altumptic.com`. Check the fingerprint above before you trust a copy of the key from anywhere else.

Include the Terrako version, the steps or the file that triggers the problem, the impact you see and how to reach you. Encrypt with the key above when the report contains exploit details.

## Scope

In scope: the latest release of Terrako: the desktop app, the `paranoia-engine` sidecar, the `paranoia` CLI and the code in this repository.

Especially interesting:

- a crafted binary, PDB or `.pat` file that makes the engine crash, hang, read or write outside its buffers, or run code;
- a way for content shown in the app (names, strings, comments, pseudocode) to run script in the window or to reach the desktop bridge;
- a way around the native confirmations (debugger start, Python scripts) or the file allow-list described in [docs/SECURITY-DESIGN.md](docs/SECURITY-DESIGN.md);
- a problem in the release verification chain ([docs/VERIFY.md](docs/VERIFY.md)).

Out of scope: denial of service by load, social engineering, third-party services (GitHub, Sigstore), scanner output without a working proof of concept, and the documented non-goals (for example, malware you start in the debugger runs on your machine, because that's what a debugger does).

## Where to send what

| What | Where |
| --- | --- |
| A vulnerability, with details | security@altumptic.com, encrypted to the key above |
| A correction, a question about a release, a fake site, account or app that uses the name | contact@altumptic.com |
| A bug or a feature request that is not a vulnerability | [GitHub issues](https://github.com/Altumptic/Terrako/issues) |
| Usage statistics or crash reports | Nothing to send: Terrako collects none and sends none |

## What you can expect

Acknowledgement within 72 hours (up to 3 business days over weekends and public holidays, and within 24 hours when you report that the flaw is being exploited), and a first assessment with a severity within 10 business days. After that the targets are:

| Severity | Mitigation notice | Fixed release |
| --- | --- | --- |
| Critical | 72 hours | 7 days |
| High | 7 days | 30 days |
| Medium | | 90 days |
| Low | | next release |

These are targets, not guarantees; a missed one is stated in the release notes. Every security fix is named in the release notes with its identifier, who is affected and the fixed version: there are no silent security fixes. Public credit in the release notes if you want it. There is no paid bounty yet.

**A flaw attackers already use.** We publish a warning, with what to do about it, within 24 hours of learning of it, details within 72 hours and a full account within 14 days of the fix, on the [product page](https://altumptic.com/products/terrako) and in this repository's [security advisories](https://github.com/Altumptic/Terrako/security/advisories). The warning carries four dates: when we learned of it, when we warned, when it was fixed and when the full account appeared.

Good-faith research within the policy is covered by the safe harbor described at <https://altumptic.com/security>: test only your own accounts and data, stop as soon as you reach anyone else's, do not degrade a service, keep no more than you need to show the issue, and give reasonable time to fix before publishing.

## Impersonation

Anything that asks for a recovery phrase, a private key, a password, a payment or remote access to your computer in the name of Altumptic or Terrako is not from this project. Download Terrako only from the [GitHub releases](https://github.com/Altumptic/Terrako/releases) and check it as described in [docs/VERIFY.md](docs/VERIFY.md).

## Audit status

No independent audit of any release has been done (`AUDIT:NONE`). Known limits are listed in the README and in [docs/SECURITY-DESIGN.md](docs/SECURITY-DESIGN.md).

## Supported versions

| Version | Released | Channel | Security fixes |
| --- | --- | --- | --- |
| 0.12.0 | 2026-12-28 | Early (0.y.z) | yes: the latest release only |
| 0.11.0 | 2026-12-22 | Early (0.y.z) | until 2027-01-27 (30 days after 0.12.0); the fixes are in 0.12.0, so update |
| 0.10.0 | 2026-12-21 | Early (0.y.z) | until 2027-01-21 (30 days after 0.11.0) |
| 0.10.0-rc.2, 0.10.0-rc.1 | 2026-12-18, 2026-11-14 | Release candidate | no: replaced by 0.10.0 |
| 0.9.0 | 2026-11-14 | Early (0.y.z) | until 2027-01-19 (30 days after 0.10.0) |
| older | | Early (0.y.z) | end of life |

Dates are real; a change to this table is dated in the CHANGELOG.

Terrako is in the Early channel (version 0.y.z): every fix, security fixes included, ships in a new release, and nothing is backported to an older one (see [docs/RELEASING.md](docs/RELEASING.md) for versioning and why). A version listed with an end date is supported until that date: a flaw found in it is fixed in the newest release, and you get the fix by updating. A date published here is never moved earlier. 0.12.0 and later are supported until the next release is out. A security fix ships as a patch release as soon as it is verified, with the advisory in the CHANGELOG. Releases are published at <https://github.com/Altumptic/Terrako/releases>; [docs/VERIFY.md](docs/VERIFY.md) shows how to check that a download is genuine.
