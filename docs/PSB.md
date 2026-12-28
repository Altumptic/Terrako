# Strata (Altumptic Product Security Baseline): Terrako

Terrako is in class C, local-first tooling (a reverse-engineering tool, offline, no account). Class C requires PSB-Core plus supply chain. This page records how each requirement is met, with evidence, and lists every exception with an expiry date.

Status key: ✅ met · ⚠️ met with an exception · ➖ not applicable to class C · ❌ not met

Claim: **Built to Strata 1.2, class C, self-assessed on 2026-12-28**, with the exceptions listed below. Strata (<https://altumptic.com/standards>) is the Altumptic Product Security Baseline; 1.2 adds explicit crypto migration planning (CRY-3), signed tags / release locks (REL-8/9), dependency age checks (DEP-2), and AI/MCP transparency controls (AI-1/2). Nobody independent has audited this page.

## Labels

`PSB-C` · `EARLY` · `SIGNED` · `ATTESTED` · `SBOM` · `NO-TELEMETRY` · `LOCAL-FIRST` · `AUDIT:NONE` · `DISCLOSURE:OK`

`EARLY` is the version label of a 0.y.z release: fixes ship in the newest release only ([SECURITY.md](../SECURITY.md#supported-versions)). `SIGNED` means signed checksums: `SHA256SUMS` carries a Sigstore keyless signature whose identity is this repository's release workflow (see [VERIFY.md](VERIFY.md)). The Windows executables themselves are **not** Authenticode-signed yet (exception PSB-EX-1), and the macOS builds are ad-hoc signed rather than Developer ID-signed and notarised (exception PSB-EX-5).

## 0. Principles

| | Requirement | Status | Evidence |
| --- | --- | --- | --- |
| P1 | Open by default | ✅ | All code Apache-2.0 in this repository; no closed components |
| P2 | Least data | ✅ | No telemetry, no accounts, no network by itself; the only user-started connections are the update check, the optional assistant and a GDB server you connect the debugger to ([SECURITY-DESIGN.md § Network](SECURITY-DESIGN.md#network)) |
| P3 | Prove, don't claim | ✅ | Signed checksums, attestations, SBOM, tests named in [SECURITY-DESIGN.md](SECURITY-DESIGN.md) |
| P4 | Fail closed | ✅ | Untrusted IPC senders, unchosen file paths and declined confirmations are refused, never bypassed |
| P5 | Authorized scope only | ✅ | A tool for analysing software you are allowed to analyse; the debugger only starts programs the user chooses and warns before every start |
| P6 | Name the limits | ✅ | Known limits and non-goals in [SECURITY-DESIGN.md](SECURITY-DESIGN.md); roadmap lists what is missing |

## 2. Cryptography and data protection

| Requirement | Status | Notes |
| --- | --- | --- |
| Allowed algorithms only | ✅ | SHA-256 for identity and integrity; Sigstore (ECDSA P-256 with Fulcio, justified by the Sigstore ecosystem) for signatures. MD5 / SHA-1 are displayed for file identification only, never for a security decision |
| Every algorithm listed, with what replaces RSA and elliptic curves (1.2, CRY-3) | ✅ | [SECURITY-DESIGN.md § Hashes and crypto](SECURITY-DESIGN.md#hashes-and-crypto); `scripts/security-docs.test.mjs` |
| Keys and secrets | ➖ | The product holds no keys of its own. The optional AI assistant can store the user's own API key, encrypted with the OS keystore (`safeStorage`) and never exposed to the page. CI uses OIDC tokens for signing; the optional Authenticode certificate would live in GitHub encrypted secrets |
| Data at rest | ➖ | Only the user's own annotations and recent-file list, stored locally ([data stored](SECURITY-DESIGN.md#data-stored)) |
| Data in transit | ➖ | No network traffic unless the user connects the debugger to a GDB server (confirmed in a native dialog, [§ Remote debugging](SECURITY-DESIGN.md#remote-debugging)), presses Check for updates (one request to the GitHub release list, [§ Update check](SECURITY-DESIGN.md#update-check)) or configures the optional AI assistant: loopback by default, `https://` otherwise, with native consent ([SECURITY-DESIGN.md § AI assistant](SECURITY-DESIGN.md#ai-assistant)). The MCP server (`paranoia mcp`) uses stdio only ([SECURITY-DESIGN.md § MCP server](SECURITY-DESIGN.md#mcp-server)) |

Where reports go: vulnerabilities, corrections and fake sites or apps to **security@altumptic.com** (PGP for exploit details; see [SECURITY.md](../SECURITY.md)), bugs and feature requests to GitHub issues. Terrako collects no usage data, so there are no analytics to send anywhere.

MD5 and SHA-1 appear in the program only to identify files (the hashes and the import hash that other tools and databases use, such as VirusTotal); nothing is signed, authenticated or protected with them. Everything the project signs or verifies uses SHA-256 and Sigstore.

## 3. Release authenticity

| Requirement | Status | Evidence |
| --- | --- | --- |
| `SHA256SUMS` | ✅ | Publish job, `.github/workflows/ci.yml` |
| Signed checksums, published identity | ✅ | `SHA256SUMS.sigstore.json` (cosign keyless, Rekor log); identity documented in [VERIFY.md](VERIFY.md) |
| Provenance | ✅ | `actions/attest-build-provenance` for every package and `SHA256SUMS` |
| SBOM | ✅ | CycloneDX JSON for Rust crates and npm packages, attached to the release and attested (v0.5.1's SBOM lacked the npm packages; fixed from v0.6.0) |
| Security changes in release notes | ✅ | Release checklist below |
| Windows Authenticode | ⚠️ | PSB-EX-1 |
| macOS Developer ID signing and notarisation | ⚠️ | PSB-EX-5 |

## §14: versions and releases

| Rule | Status | Evidence |
| --- | --- | --- |
| Semantic Versioning, pre-releases as `-rc.N` | ✅ | `scripts/release.mjs check` |
| One version everywhere (tag, file names, `--version`, About, README) | ✅ | From 0.10.0-rc.2 the files carry the candidate suffix and `scripts/release.mjs check --tag` fails the release when the tag differs. 0.10.0-rc.1, published earlier, says `0.10.0` inside |
| Pre-releases are never "Latest"; an update never offers one to a stable user | ✅ | `scripts/release.mjs`, `electron/update.test.cjs` |
| Stable means checked (14 / 7 / 1 day candidate, no open Critical or High) | ➖ | Early (0.y.z) line: no Stable release yet. CI already refuses a final tag without a candidate of that age (`scripts/release.mjs rc-gate`) |
| Releases are built and signed by CI from a signed tag | ⚠️ | CI builds, signs and attests every file from the tag (`ci.yml` publish job; nothing is uploaded by hand). The tags are annotated but not cryptographically signed: the check is wired (`scripts/verify-tag.mjs`) and enforces once `keys/allowed_signers` lists a key. PSB-EX-9 |
| Honest, dated notes; no silent security fixes | ✅ | CHANGELOG, release notes template |
| Nothing is deleted | ✅ | A bad release is withdrawn with a notice |
| The platform locks each release (1.2, REL-8) | ⚠️ | The publish job uploads to a draft, publishes it when complete and verifies the lock (`ci.yml`); GitHub release immutability must be enabled in repository settings by the owner (PSB-EX-11) |
| Support table with real dates | ✅ | [SECURITY.md](../SECURITY.md#supported-versions) |
| Response targets (acknowledgement 72 h; Critical 72 h / 7 days, High 7 / 30 days, Medium 90 days; exploited flaws 24 h / 72 h / 14 days) | ✅ | [SECURITY.md](../SECURITY.md#what-you-can-expect) |
| Every security fix has an identifier, who is affected and the fixed version (1.2, VUL-3) | ✅ | `scripts/release.mjs check --tag` refuses a *Security* line without them |
| Marketing words forbidden by the baseline ("military-grade", "unhackable", "100% anonymous", "AI-secured") | ✅ | Not used anywhere in the repository; checked by `scripts/release.mjs check` |

## 5. Hardened surfaces (desktop)

| Requirement | Status | Evidence |
| --- | --- | --- |
| Minimal OS permissions, explained | ✅ | No admin rights, all permission requests denied ([SECURITY-DESIGN.md § OS permissions](SECURITY-DESIGN.md#os-permissions)) |
| Auto-update only from a signed channel | ➖ | No auto-update. A user-started check tells you a newer release exists and opens its page; download and verification stay manual |
| No debug builds on stable | ✅ | DevTools disabled in packaged builds; Electron fuses disable `RunAsNode`, `NODE_OPTIONS`, `--inspect`; asar integrity enforced |
| CSP without eval | ⚠️ | `script-src 'self' 'wasm-unsafe-eval'`, no `'unsafe-eval'`, no inline script (PSB-EX-2 for `'wasm-unsafe-eval'`) |
| Renderer isolation | ⚠️ | Sandbox, `contextIsolation`, no Node integration, sender checks on every IPC handler, file allow-list, native confirmations; Electron's extra `file://` privileges kept (PSB-EX-3) |

## 6. Privacy

| Requirement | Status | Notes |
| --- | --- | --- |
| Data inventory | ✅ | [SECURITY-DESIGN.md § Data stored](SECURITY-DESIGN.md#data-stored) |
| No silent PII | ✅ | The recent-files list stores full paths locally; this is stated in the inventory |
| No analytics SDKs | ✅ | None in the dependency tree (see SBOM) |
| Export / delete | ✅ | Delete the app's data folder: `%APPDATA%\Paranoia` on Windows, `~/.config/Paranoia` on Linux, `~/Library/Application Support/Paranoia` on macOS |

## 7. Secure development lifecycle

| Requirement | Status | Evidence |
| --- | --- | --- |
| AI is off until set up and changes nothing without a yes (1.2, AI-1) | ✅ | A sample that carries instructions changes nothing: `a_sample_that_tries_to_instruct_changes_nothing` (`crates/paranoia-cli/src/mcp.rs`) and "an instruction hidden in a sample stays data" (`apps/desktop/electron/ai.test.cjs`). The assistant sends nothing until an endpoint is set |
| The MCP server lists every tool it offers (1.2, AI-2) | ✅ | `scripts/smoke-cli.mjs` compares `tools/list` with the table in [MCP.md](MCP.md) on every push |
| Threat model | ✅ | [SECURITY-DESIGN.md](SECURITY-DESIGN.md) (not required for class C, provided anyway) |
| Pinned dependencies | ✅ | `Cargo.lock`, `package-lock.json`; GitHub Actions pinned to commit SHAs |
| Audit in CI, critical CVEs block release | ✅ | `audit` job: `cargo audit`, and `npm audit` through `scripts/npm-audit-gate.mjs` (any advisory fails; none is accepted today, and an accepted one would carry an expiry date); the publish job depends on it |
| CI secrets short-lived | ✅ | Signing and attestations use OIDC; release job has the only write permissions |
| Release build apart from outside code (1.2, REL-9) | ✅ | No `pull_request_target`, no cache in the jobs that build a release, write rights only in `publish`, which installs nothing: `scripts/workflow-policy.test.mjs` |
| Second pair of eyes on security diffs | ⚠️ | Single-maintainer project: security-relevant changes are recorded in commit messages and release notes (founder sign-off) |
| Negative tests for untrusted input | ✅ | Noise and mutation tests in `paranoia-core` (decoders, loaders, type and `.pat` parsers) |

## 8. Vulnerability disclosure

| Requirement | Status | Evidence |
| --- | --- | --- |
| Policy and `security.txt` | ✅ | <https://altumptic.com/security>, <https://altumptic.com/.well-known/security.txt> (Terrako is in scope) |
| Contact with current PGP key | ✅ | [SECURITY.md](../SECURITY.md) |
| GitHub Security Advisories for OSS | ✅ | Private vulnerability reporting is enabled on the repository (checked 2026-12-18); email stays available ([SECURITY.md](../SECURITY.md)) |

## Exceptions

| ID | Deviation | Why | Compensating control | Expires |
| --- | --- | --- | --- | --- |
| PSB-EX-1 | Windows executables are not Authenticode-signed | No code-signing certificate yet ([SIGNING.md](SIGNING.md)) | `SHA256SUMS` + Sigstore signature + GitHub attestations; stated on the README and in every release | 2027-04-30 |
| PSB-EX-2 | CSP allows `'wasm-unsafe-eval'` | The browser build runs the engine as WebAssembly; the directive allows compiling WebAssembly only, not JavaScript `eval` | No `'unsafe-eval'`, no inline script; the desktop app uses the native engine | 2027-04-30 (review: split desktop and web CSP) |
| PSB-EX-3 | Electron fuse `grantFileProtocolExtraPrivileges` left on | The app is loaded from `file://` and starts workers from it | Navigation blocked, no remote content, CSP; plan: move to a custom `app://` protocol | 2027-04-30 |
| PSB-EX-5 | macOS builds are ad-hoc signed, not Developer ID-signed or notarised | No Apple Developer Program membership / Developer ID certificate yet ([SIGNING.md](SIGNING.md)); CI signing and notarisation are wired but gated on secrets | `SHA256SUMS` + Sigstore signature + GitHub attestations cover the `.dmg`/`.zip`; the Gatekeeper limitation is stated in the README and [VERIFY.md](VERIFY.md); the app runs after the user allows it once | 2027-04-30 |
| PSB-EX-9 | Release tags are not cryptographically signed | No maintainer signing key is set up yet | `main` accepts only signed commits through reviewed pull requests; every release file carries a Sigstore-signed checksum and a build attestation that name the workflow and commit. The release workflow checks tag signatures as soon as `keys/allowed_signers` lists a key, and fails without one after the expiry date (`scripts/verify-tag.mjs`) | 2027-04-30 |
| PSB-EX-11 | Platform release immutability (REL-8) is not yet enabled on GitHub | Repository setting controlled by the owner | Publish job uploads to a draft, publishes atomically, verifies checksums, and attaches Sigstore signatures + build provenance | 2027-04-30 |

An exception without an expiry date is a violation of the baseline; these are reviewed before every release.

Closed on 2026-12-28: PSB-EX-4, 7, 8 and 10 (advisories in `minimatch`, `glob` and `plist`, used by the packaging tools). The advisory database now lists each of them only for other versions than the ones in `package-lock.json`, and `npm audit` reports nothing for that lockfile. No dependency changed.

## Release checklist

- [ ] PSB class and labels current on README
- [ ] No deprecated crypto on new paths
- [ ] `SHA256SUMS`, signature, attestations and SBOM present on the release (CI)
- [ ] Verify guide run on a clean machine
- [ ] Fail-closed behaviour covered (IPC checks, confirmations)
- [ ] No new telemetry or network access
- [ ] Limits, exceptions and audit status updated
- [ ] SECURITY.md contacts valid; `security.txt` not expired (expires 2027-12-26)
- [ ] README and release notes match the shipped version and capabilities
