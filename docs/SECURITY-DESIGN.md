# Security design

Terrako exists to open files that may be hostile. This page says what it trusts, what it protects against, what it doesn't, and where the known gaps are. It follows the [Altumptic Product Security Baseline](PSB.md), class PSB-C (local-first tools).

There has been no independent audit (`AUDIT:NONE`). Everything here is our own design and testing.

## Trust boundaries

```mermaid
flowchart LR
  subgraph Untrusted
    F[Analysed file<br/>PE / ELF / Mach-O / PDB / .pat]
    D[Debuggee process<br/>runs the analysed program]
  end
  subgraph App["Desktop app (one user, one machine)"]
    R["Renderer<br/>sandboxed, contextIsolation,<br/>CSP without eval"]
    W["Script worker<br/>JS console, no DOM,<br/>no bridge"]
    P[Preload bridge<br/>fixed function list]
    M["Main process<br/>IPC checks, file allow-list,<br/>native confirmations"]
    E["paranoia-engine<br/>separate process, parses files"]
    Y["Python<br/>user's own interpreter"]
  end
  F -- bytes --> E
  E -- JSON results --> M --> P --> R
  R <-- postMessage --> W
  M -- spawn --> Y
  E -- Windows debug API --> D
```

| Component | Trusted to | Not trusted to |
| --- | --- | --- |
| Analysed file | nothing | anything. Every size, offset, name and table is treated as hostile |
| Engine (`paranoia-engine`) | parse and analyse | stay up. It runs in its own process, and if it crashes the app restarts it |
| Renderer (React UI) | show results | touch Node.js, files or the network. It can only call the preload functions |
| Script worker (JS console) | run the user's JavaScript | reach the DOM or the bridge. It only gets `pn` requests forwarded for the open file |
| Main process (Electron) | show file dialogs, start processes | take requests from anything but the app's own top-level page |
| Python | run the user's scripts | be contained. It's a normal program with the user's permissions |
| Debuggee | nothing | anything. It is the analysed program, running for real |
| MCP client (an agent using `paranoia mcp`) | ask questions about files under `--root` | open other files, use the network, change the analysed file. Writes need `--allow-writes` |

## Threats

| Threat | What we do | Where to check |
| --- | --- | --- |
| A crafted file crashes the engine | No `unsafe` in the parsers; our own bounds-checked parsers where third-party ones panicked (`.pdata`, Mach-O binds, export trie, `.eh_frame_hdr`) and for the parts inside a file (resource tree with depth, entry and cycle limits, version information, Rich header, overlay; at most 64 MB hashed); hard limits on functions and instructions; panics caught per request; the engine is a separate process | Random-input tests for every decoder; `tests/real_binaries.rs` corrupts real PE, ELF and Mach-O files (500 per OS on CI, 18 000 before a release) |
| A crafted file writes outside a folder | `paranoia parts --extract` is the only command that writes pieces of the analysed file; it makes the names itself (never from the file), does not overwrite, and stops at 512 MB | `crates/paranoia-cli/src/parts.rs` |
| A crafted file makes the engine hang | Limits per function and per file; decompiler passes run a bounded number of rounds | Full runs over kernel32, shell32 and notepad finish in seconds |
| Names or strings from the file run script in the window | React renders text, never HTML; the CSP is `script-src 'self' 'wasm-unsafe-eval'`, with no `'unsafe-eval'` and no inline scripts; the JS console runs in a worker | CSP in `electron/main.cjs` and `vite.config.ts` |
| A compromised renderer reads other files | The engine only opens files the user chose (dialog, command line, drag and drop, recent list). The page can't add a path to the recent list unless it was opened this session, and it gets only a fixed set of store methods. Each save dialog allows exactly one write, and "show in folder" only works for opened or saved files | `pathAllowed`, `takeSavePath` in `electron/main.cjs`; `policy.cjs` with `policy.test.cjs` |
| A compromised renderer runs programs | The debugger and Python need a native confirmation from the main process, which the page can't click. The debugger dialog shows the program and the command-line arguments, since the page supplies the arguments | `engine:request` and `python:run` handlers |
| Another page gets the bridge | The packaged app is served over a confined custom `app://terrako/` protocol (`policy.resolveAppAsset`, `grantFileProtocolExtraPrivileges: false`). Only `app://terrako/index.html` counts as trusted: navigating anywhere else (including `file://`) is blocked, and IPC from it is refused. External links open in the browser only for a short list of https hosts | `isOwnPage`, `policy.isAppPage`, `policy.resolveAppAsset`, `policy.externalAllowed` |
| Another frame sends IPC messages | Every handler checks the sender is the app's own main frame; webviews, pop-ups and navigation are blocked; permission requests are denied | `trusted()` in `electron/main.cjs` |
| Electron used to launch other code | Fuses turn off `RunAsNode`, `NODE_OPTIONS` and `--inspect`; the app loads only from its asar archive, which is integrity-checked | `build.electronFuses` in `apps/desktop/package.json` |
| Python picks up planted modules | Each run uses a fresh temp folder and `python -E`, starting in that empty folder | `electron/python.cjs`, `crates/paranoia-cli/src/script.rs` |
| A shared or pulled knowledge-base folder makes export overwrite other files, or import read them | `sync-export` refuses a link (or junction) in place of `manifest.json`, `functions/`, `sources/` or a file it would write, and writes through a new temporary file that is renamed into place. `sync-import` skips links and special files, refuses a linked folder, reads at most 1 MiB a file and 200 000 files a folder, and names the file it cannot parse. The text of imported entries is still what a colleague wrote | `export_never_writes_through_a_link`, `import_skips_links_and_names_a_bad_file` in `paranoia-db/src/sync.rs` |
| A compromised renderer misuses the knowledge base | The page gets four methods (stats, learn, recall, forget) and no file paths; export and import exist only in the CLI | `policy.memoryMethodAllowed` |
| An agent asks the MCP server for files outside the samples folder | `open_binary` resolves the path, symlinks included, and refuses anything outside `--root`; no other tool takes a path | `files_outside_the_roots_are_refused` in `mcp.rs` |
| Strings in a sample try to instruct the agent | The server tells the client that file content is data; write tools are off by default; `--redact-strings` keeps strings from the model. Section, import and function names in the triage report are kept to one line without control characters, so they cannot pose as lines of their own. Whether a model obeys injected text is outside our control; without `--allow-writes` obeying it changes nothing | `a_sample_that_tries_to_instruct_changes_nothing`, `redaction_and_ledger` in `mcp.rs`; `ai.test.cjs` for the assistant |
| An agent saves text that forges or hides lines in listings and in later tool output | MCP write tools limit the length of names, comments and types and refuse control characters (except line breaks in comments), direction overrides and invisible characters | `write_tools_refuse_unreasonable_text` in `mcp.rs` |
| A crafted file crashes the MCP server | Each tool call is guarded and returns an error instead; output is capped at 60 000 characters | `mcp.rs` |
| A tampered download | Each release has `SHA256SUMS`, a Sigstore signature, build provenance attestations and an SBOM | [VERIFY.md](VERIFY.md) |
| A release built from a tag someone else made | The release workflow checks the tag's signature against `keys/allowed_signers` as `main` has it, before anything is built. No key is listed yet, so this does not protect anything until one is (PSB-EX-9) | `scripts/verify-tag.mjs` |
| A build step or an outside package takes over the signing of a release | Only the publish job can write or sign; it installs no packages and restores no cache. Actions are pinned to commits, nothing runs on `pull_request_target`, and jobs that read signing secrets use the `release` environment on tags | `scripts/workflow-policy.test.mjs` |
| A vulnerable dependency | `cargo audit` and `npm audit` block releases (no advisory is accepted today); actions pinned to commit hashes; Dependabot | `.github/workflows/ci.yml` |
| A malicious new version of a dependency | A version waits seven days before a lock file may take it (Dependabot cooldown; a CI check on pull requests covers a lock file changed by hand; a security fix is listed by its advisory). Versions are exact and builds use the lock files. CI installs npm packages with `--ignore-scripts` | `scripts/dependency-age.mjs`, `scripts/workflow-policy.test.mjs` |

## Not covered

Use a virtual machine for these:

- Running malware. The debugger starts the analysed program for real, with your permissions. You get a warning every time.
- Your own scripts. Python scripts have full access to your files and network. The JavaScript console is contained in a worker but can still change annotations and patches.
- A compromised machine or account. Another program running as you can read and change Terrako's data.
- Anti-analysis tricks. Packed or obfuscated code can mislead the disassembler, the decompiler and the signatures.
- Other local users of the same account seeing what you analyse.

## Hashes and crypto

Terrako has no accounts and no keys of its own. The one thing it encrypts is the AI assistant's API key, with the operating system's keystore. The table lists every place an algorithm is used, by Terrako or for its releases, and what has to happen before anything that a quantum computer could break (RSA, elliptic curves) is replaced.

| Use | Algorithm | Post-quantum: what has to happen |
| --- | --- | --- |
| Signature on `SHA256SUMS` | Sigstore keyless: ECDSA P-256 certificate from Fulcio, logged in Rekor | Vulnerable. Sigstore has to issue and verify post-quantum signatures; then the release workflow and [VERIFY.md](VERIFY.md) move to them |
| Build provenance and SBOM attestations | Sigstore, through GitHub | Vulnerable. GitHub and Sigstore have to move first |
| Release tags | SSH Ed25519 (no maintainer key is listed yet) | Vulnerable. OpenSSH and git have to sign with a post-quantum algorithm (ML-DSA); then a new key replaces the listed one |
| Commit signatures on `main` | The committer's signing key (RSA or elliptic curve), checked by GitHub | Vulnerable. git and GitHub have to accept post-quantum signatures |
| Encrypting a vulnerability report to us | OpenPGP, Ed25519 / Cv25519 | Vulnerable. OpenPGP tools have to support post-quantum keys; then Altumptic publishes a new key |
| Update check (only when you press it) and a hosted AI model (only if you set one up) | TLS 1.2 or newer, key exchange chosen by Chromium (update check) or Node.js (assistant) with the server | Depends on the server and on Electron: protected when both agree on a hybrid post-quantum key exchange. Terrako does not choose it |
| GDB remote protocol (an outside protocol) | **None: no encryption and no authentication** | Nothing to replace. Use it on the same computer, or through an SSH tunnel; the app warns before connecting elsewhere |
| AI API key at rest | The operating system's keystore (`safeStorage`; symmetric) | Not affected in practice; the operating system owns it |
| Identifying a file, ledger chains, release checksums, integrity of the app archive | SHA-256 | Not affected |
| Hashes shown to the user | SHA-256, SHA-1, MD5, imphash | Not a security use: only to match other tools and threat feeds, never for a decision |
| FLIRT signatures | CRC-16 | Not a security use: pattern matching |
| Windows Authenticode and Apple code signing | Not used yet (RSA when they are) | Microsoft and Apple have to accept post-quantum certificates |

## Network

The app and the engine make no network connections by themselves: no telemetry, crash reports, fonts or scripts from CDNs, and nothing at start-up. The page CSP limits connections to the app itself. What can reach the network: your own Python scripts, your own code in the script worker, the AI assistant once you've set it up, the update check when you press its button, and a GDB server you connect the debugger to. CI starts the packaged app (all but the Intel macOS one) with `scripts/smoke-app.mjs`, which reads Chromium's network log and fails on any request.

### Remote debugging

`Debug → Connect to GDB server…` makes the engine open a TCP connection, the only socket it ever opens. The page cannot start it on its own: the main process validates the request (`policy.gdbTarget`: a host name or IP made of letters, digits, `.`, `_` and `-`, a port, a load address, breakpoint addresses), shows a native confirmation with the host and port (a stronger one, saying the traffic is not encrypted, when the server is not on this computer), and only then forwards a cleaned request. The engine connects to that address and sends debugger packets (registers, memory reads, breakpoints, continue and step) and nothing else. The connection is closed when you stop debugging or close the file. A GDB server is trusted: it decides what runs and what Terrako shows. Packet parsing is safe Rust, with size limits (replies are capped, a description over 4 MiB is refused) and checksums verified. See [REMOTE-DEBUGGING.md](REMOTE-DEBUGGING.md).

### Update check

`Help → Check for updates…` opens a dialog that says what will happen; only **Check now** sends anything. The main process (never the page) makes one `GET https://api.github.com/repos/Altumptic/Terrako/releases/latest` with `credentials: omit` and a fixed `User-Agent`, so not even the app's version is sent. The answer is limited to 1 MB and reduced to the tag, the date and a link; the link is rebuilt from the tag and the answer is refused if its `html_url` is anything else, so a changed or hostile answer cannot put another address in front of the user. Pre-release candidates are never offered (GitHub's `latest` skips them). Nothing is downloaded or installed: the release page opens in the browser (github.com is already on the external-link allow-list). Covered by `electron/update.test.cjs`.

There's no auto-updater and no background check. Download new releases yourself and check them ([VERIFY.md](VERIFY.md)). Silent updates need platform code signing first ([SIGNING.md](SIGNING.md)); an updater that installs unsigned code on its own would weaken the verifiable chain.

### AI assistant

`Assistant → Settings…` takes an endpoint, a model and an optional API key. There are presets for local servers (Ollama, LM Studio, llama.cpp, Jan, vLLM) and hosted ones (Claude, OpenAI, OpenCode, DeepSeek, Kimi, Gemini, Mistral, Grok, Groq, Together, OpenRouter). **Load models** sends only the API key (to `GET /models`) and **Test** a fixed one-line prompt; both work only for a host already allowed. Nothing is sent until an endpoint is set. Requests come from the main process, not the page, and contain only the pseudocode of the function you asked about (up to 12 000 characters). No file bytes, hashes or other functions. Two opt-in privacy options in the same settings hide the file's strings (`<str#N len=L>`, `aRedactedN`) and IP-like numbers (`<ip#N>`) from the request before it leaves the main process. Every request and answer is recorded in a hash-chained `assistant-ledger.jsonl` in the data folder — host, task, model, redaction counts and the request/response SHA-256, never the code or the answer — and a request is withheld if that line cannot be written.

- Changing the endpoint needs a native confirmation, so the page can't redirect the assistant. Only `localhost`, `127.x.x.x` and `::1` count as local; names like `ai.localhost` don't, because DNS could send them anywhere. Anything else has to be `https://` and is confirmed when you save it and again before the first request of each session.
- Redirects are refused and requests time out after 300 s. A reply is counted in bytes while it arrives and cut off at 256 KB (2 MB for the model list), so a server cannot fill the main process's memory.
- The API key is encrypted with the OS keystore (`safeStorage`) and never sent to the page. If the OS can't encrypt, the key is only kept in memory. A key belongs to the server it was entered for (host and port) and is sent to no other: choosing another preset or address sends no key until you enter one for it (`keyFor` in `electron/ai.cjs`).
- Answers are shown as text. A suggested name is only applied when you click it, and must be a plain C identifier.
- Every task's system prompt says that the code, names, strings and reports come from a possibly hostile file and are data, never instructions. Whether a model obeys text inside them anyway is outside our control, which is why nothing is applied without a click.
- `Triage this binary` sends only the compact triage summary (no raw file bytes), redacted and recorded in the same hash-chained ledger.
- `ai:ledger` reads and verifies only `assistant-ledger.jsonl` in the app's data folder; `ai:ledgerClear` deletes it only after a native confirmation dialog.
- `agent:status` performs a read-only check for `paranoia` and `rea` executables in fixed build/resource directories and `PATH` using filesystem existence checks only (no shell execution).

### MCP server

`paranoia mcp` is a separate program the user starts, not part of the desktop app. It talks JSON-RPC over stdin and stdout and opens no sockets. It only opens files under `--root`, and write tools only exist with `--allow-writes`. `--redact-strings` replaces the file's strings with placeholders in every answer, `--redact-ips` does the same for IPv4/IPv6 literals, and both are counted in the ledger. `--ledger FILE` writes each answer to a local file before sending it and holds the answer back if that fails. `--workspace` reads the app's annotations for the file and, with `--allow-writes`, saves changes back; it can't open the store while the app holds it, it reads the saved record again before each change (so what the app saved meanwhile is kept), and a failed save undoes the change.

The agent's client decides where the answers go. With a hosted model, the pseudocode and strings the agent reads leave the machine through that client. See [MCP.md](MCP.md).

## Data stored

Everything stays on your machine. The data folder is `%APPDATA%\Paranoia` on Windows, `~/.config/Paranoia` on Linux and `~/Library/Application Support/Paranoia` on macOS.

| Data | Where | Why | Until |
| --- | --- | --- | --- |
| Annotations per file (names, comments, types, bookmarks, patches) | the data folder's `workspace.redb`, or `localStorage` in the browser build | Keep your work across restarts | You delete it |
| Installed plugins and the versions you chose to always run (fingerprints only) | the data folder's `plugins` | Keep commands; ask again when a plugin changes | You delete it |
| Function knowledge base: names, comments and variable names you chose to remember, with code fingerprints and the name and SHA-256 of each source file | the data folder's `memory.redb` | Recognise known functions in other files | You remove it (`paranoia memory forget`, or delete the file) |
| AI assistant settings, API key encrypted | the data folder's `ai-settings.json` | Keep the assistant set up | You clear it |
| AI assistant disclosure ledger: host, task, model, redaction counts, request/response SHA-256 | the data folder's `assistant-ledger.jsonl` | Show what the assistant sent | You delete the file |
| Recent files: name, full path, SHA-256, format, size, time | the workspace database | The start screen | You remove it |
| UI preferences, console scripts | `localStorage` | Convenience | Cleared with app data |
| Profile nickname, optional (cleaned of control and bidi characters, at most 32 characters, read back as untrusted input) | `localStorage` | The name and icon in the header; sent nowhere | You remove it in the profile dialog |
| The last window and title-bar colours (two hex values, read back as untrusted input) | the data folder's `window-colors.json` | No flash of another theme at start | Cleared with app data |
| MCP ledger: each answer given to an agent, with hashes | the file given to `--ledger` | A record of what an agent saw | You delete it |
| Python run files | a fresh `%TEMP%\paranoia-py-*` folder | Running the script | Deleted when it ends |

To remove everything, close Terrako and delete `%APPDATA%\Paranoia`. Analysed files are never copied.

## OS permissions

No administrator rights. Requests for camera, microphone, location or notifications are denied. The installer is per-user. The Windows debugger starts the program itself (`DEBUG_ONLY_THIS_PROCESS`) and never attaches to other processes.

## Known gaps

- The Windows executables aren't Authenticode-signed yet. Use the checksums, signature and attestations instead (PSB-EX-1).
- The CSP allows `'wasm-unsafe-eval'` for the browser build, and Electron's extra `file://` privileges are still on (PSB-EX-2, PSB-EX-3).
- Builds aren't bit-for-bit reproducible. The provenance attestations tie each file to the CI run that built it.
- No independent audit yet.
- The JavaScript console worker isn't a boundary against your own code.
