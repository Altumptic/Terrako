# Roadmap

Terrako is a local workbench for reverse engineering from Altumptic. It explains what a program does and what it is made of, points at places that may be vulnerable, and lets an AI agent work on the same file as the analyst, with the analyst in control. It is for people who cannot upload their samples anywhere.

The same list in Ukrainian: [ROADMAP.uk.md](ROADMAP.uk.md). Components reused instead of written here: [REUSE.md](REUSE.md).

## Principles

1. **Safe on hostile files.** Crashes and hangs on bad input come before any feature ([FUZZING.md](FUZZING.md)). Text taken from a sample is untrusted input, for the interface and for a model.
2. **Every claim has evidence.** A capability, a finding or a sentence in a report points at the address it comes from. A guess is labelled as a guess.
3. **The model proposes, the analyst decides.** AI is off until it is turned on, changes nothing without a yes, and what it changes can be undone.
4. **Offline unless asked.** No accounts, no telemetry, no background network traffic. What leaves the machine is the user's action, can be redacted and is written to a ledger ([PRIVACY.md](PRIVACY.md)).
5. **Two languages:** English and Ukrainian.
6. **Reuse before writing.** A maintained component with a compatible licence beats new code. GPL and AGPL code is never linked or bundled.
7. **Measured, not asserted** ([BENCHMARK.md](BENCHMARK.md), [VERIFICATION.md](VERIFICATION.md)).

## The plan

✅ done · 🟡 partly · ⏳ not yet. A step is done when its check passes on CI.

### 1. Altumptic foundation

| | Step | Done when |
| --- | --- | --- |
| ✅ | New logo everywhere, real screenshots taken again | Every picture of the app in the repository is a capture of this version |
| 🟡 | [Strata 1.2](https://altumptic.com/docs/strata-1-2): signed tags, immutable releases, a week as a public candidate, a week's wait for new dependencies | [PSB.md](PSB.md) claims 1.2 with the date and every exception with its expiry (owner must enable GitHub release immutability & signing key) |
| ✅ | No accounts, no telemetry | |
| 🟡 | Isolation and security: close the Strata exceptions | No exception left that code can close |
| ✅ | Speed: limits for start-up and for opening files | CI fails when a limit is passed (`scripts/perf-budget.mjs`) |

### 2. Look and comfort

| | Step | Done when |
| --- | --- | --- |
| ✅ | Six themes: light, dark, two high-contrast, vyshyvanka, vyshyvanka night | The contrast test passes for all six |
| ✅ | Two languages, English and Ukrainian | Both dictionaries have the same keys; tutorials, glossary and reports exist in both |
| ✅ | Embroidery in the interface, never under code | Visible in the frame of the welcome screen, dividers, loading and empty states |
| ✅ | An embroidered signature for every file, from its SHA-256 | The same file gives the same square here and on altumptic.com/stitch |
| ✅ | An embroidered QR code in reports | A QR reader reads it back in a test |
| ✅ | An animated welcome screen | It can be skipped, and reduced motion switches it off |
| ✅ | A local profile: nickname and icon | Stored on this machine only |
| ✅ | Deep settings: panels, keyboard shortcuts, code colours, profiles | A profile can be saved, loaded and reset; core shortcuts can be rebound |
| ✅ | Tutorials and explanations of the terms | A guided first analysis on the built-in training sample (`terrako-training.exe`) |

### 3. AI

| | Step | Done when |
| --- | --- | --- |
| ✅ | Any model, hosted or local | |
| ✅ | The assistant uses the analysis tools itself | Bounded read-only tool loop with redacted outputs and tool chips shown to the user |
| ✅ | An outside agent works in the open app (MCP) | Opt-in loopback `live-app.json` bridge (`--live`); writes refresh the open UI and are undoable |
| 🟡 | A terminal for `claude`, `codex` and others | Runs allowlisted AI CLIs (prompt mode with `--continue` & live `--mcp-config`) and local `powershell`/`cmd`/`bash` without popup windows |
| ✅ | Changes only with a yes, undo, a ledger of what was sent | A test hides an instruction in a sample and nothing changes |
| 🟡 | [REA](https://github.com/morluto/rea) beside Terrako for what Terrako does not read: JavaScript and Electron apps, websites, .NET, Android, recorded traffic. The dialog adds it for an outside agent | Companion tools linked in Connect dialog; Terrako provider PR ready in fork |

### 4. Understanding a program

| | Step | Done when |
| --- | --- | --- |
| ✅ | What it is made of: compiler, libraries, versions, resources | Libraries with versions (Go, Cargo, SONAME) exported as CycloneDX 1.5 SBOM |
| ✅ | What it can do: network, files, encryption, autostart | Each ability points at the code or data it comes from |
| ✅ | A verdict: what the program is for, what is suspicious and why | Every line has evidence; it is never a bare "safe" or "malicious" |
| ✅ | How it works: structure and flow, with export | Call-graph module map exported as Mermaid |
| ✅ | A report in English or Ukrainian, with the signature and the QR code | Markdown and offline HTML with embroidered SHA-256 signature and sewn QR |

### 5. Weaknesses

| | Step | Done when |
| --- | --- | --- |
| ✅ | Protections of the file (ASLR, DEP, CFG and others) | |
| ✅ | Dangerous places in the code, with the address and the evidence | Context-aware call-site scanner (static vs dynamic args, stack buffers, format strings) |
| ✅ | Known vulnerabilities (CVE) of the libraries | OSV batch lookup using detected Go/Cargo/SONAME versions, only when asked |
| ✅ | Triage of a finding with AI | Arguments for and against, with call-site disassembly and addresses |

### 6. Live analysis

| | Step | Done when |
| --- | --- | --- |
| ✅ | Debugger: Windows, Linux, remote over GDB | |
| ✅ | Watching calls, files and network traffic while the program runs | Frida hook script when installed, or built-in debugger API call tracer |
| ✅ | Trying whether it runs, only in an isolated environment | Refuses without `bwrap`/`firejail`/Windows Sandbox (network-disabled read-only `.wsb`) |
| ✅ | Linking recorded traffic to the code (HAR) | Each matched URL/host leads to the string and referencing function |

### 7. Git, if wanted

| | Step | Done when |
| --- | --- | --- |
| ✅ | Export of the knowledge base (CLI and in-app dialog) | Exports/imports `memory.redb`, annotations, SBOM and report |
| ✅ | Uses the Git installed on the machine; everything else works without it | Optional `git init`, `git status`, `git commit` in local folder |

### 8. More formats

| | Step | Done when |
| --- | --- | --- |
| ✅ | APK and Java | Native ZIP/DEX metadata + runs installed `jadx` when present |
| ✅ | .NET | Native CLR/BSJB metadata + runs installed `ilspycmd` when present |
| ✅ | Packers | Native packer reasons + runs installed `diec` when present |

### Version 1.0

Needs the owner: an independent security audit, paid certificates for Windows and macOS, a promise of stable file formats.

## Engine quality, alongside everything

- Widen what the x86-64 comparison generates (`rol`, `adc`, string instructions, 8-bit shifts, calls, stack variables, jump tables) and fix what it finds
- Signatures against symbols on Go, Rust and clang binaries (target: 90 % right); a corpus of clang, Rust, MSVC and Mach-O binaries on CI
- 32-bit PE: "SafeSEH" is reported whenever a load configuration exists; read the handler table instead
- Base-address guess and Cortex-M logic measured on real firmware; function memory on more version pairs
- Mach-O, stripped C++ and a malware corpus (as hashes) in the benchmark
- COFF and OMF object files, NE and LE; MIPS jump tables reached through `$gp`
- Debuggers for Linux 32-bit, ARM32 and macOS; plugin panels and a gallery; referenced-function signature checks; a screen-reader audit; Flathub

What exactly is left in the older items: [OPEN-WORK.md](OPEN-WORK.md). Released versions: [CHANGELOG](../CHANGELOG.md).

## What works today

✅ done · 🟡 partly · ⏳ not yet

| Feature | | Notes |
| --- | --- | --- |
| PE, ELF, Mach-O | ✅ | Universal binaries, chained fixups, forwarders, TLS callbacks |
| Raw images and firmware | 🟡 | Flat `.bin`, Intel HEX and S-record with the CPU and base you give (or a guess); Cortex-M vector table. See [FIRMWARE.md](FIRMWARE.md). The base-address guess and the Cortex-M logic are tested on synthetic images, not yet on real firmware; function discovery in raw x86-64 and AArch64 dumps was measured on seven dumps cut from real programs (94.8–99.8 % on six, 63.7 % on MinGW Rust) |
| COFF/OMF, DEX, NE/LE | ⏳ | |
| x86, x86-64 | ✅ | |
| AArch64 | ✅ | `adrp`-based references; calls through `adrp` + `add` + `blr` are followed |
| ARM32, Thumb-2 | ✅ | Mixed ARM/Thumb images, tracked per address |
| RISC-V | ✅ | RV32/RV64 IMAFDC, compressed instructions |
| MIPS | ✅ | 32/64-bit, both byte orders, delay slots |
| PowerPC | ✅ | 32/64-bit, both byte orders, common AltiVec/VSX |
| Function discovery | ✅ | Entry, exports, symbols, `.pdata`, ELF `.eh_frame_hdr`, Mach-O `LC_FUNCTION_STARTS`, Go's function table. A stripped GNU `ls` goes from 18 functions to 446 with the unwind table (recorded in the CHANGELOG entry for function discovery from `.eh_frame_hdr`); a stripped Go program keeps all its functions and names |
| Analysis options | ✅ | Unreferenced-function search, built-in signatures, shortest string, SSA passes, and user-marked non-returning functions (plus built-in Rust/Go/Rattle panic/abort recognition) |
| Function memory | ✅ | Binary diff and a local knowledge base of named functions, with measured accuracy. Remembers the struct types its typed variables need. See [FUNCTION-MEMORY.md](FUNCTION-MEMORY.md) |
| Switch tables | 🟡 | x86: absolute, MSVC RVA and PIC relative tables. ARM32, Thumb-2, AArch64, RISC-V, MIPS, PowerPC: the shapes gcc writes. Not yet: MIPS `$gp`-relative tables |
| C++ classes | 🟡 | MSVC RTTI in PE (x86, x64): class names, bases, virtual tables, virtual functions named by class, also when stripped. Itanium (GCC, Clang) from symbols or, when stripped, from `type_info` objects through relative relocations (x86-64, AArch64). In pseudocode `this` has its class, members are named by offset and virtual calls on known objects name the slot. See [CPP.md](CPP.md) |
| Listing, graph, cross references | ✅ | |
| Rename, comments, bookmarks | ✅ | Also pseudocode variables (`N` on a selected variable) |
| Define code, data, strings; create functions | ✅ | |
| Auto names, demangling | ✅ | IDA-style names; MSVC, Itanium, Rust and Rattle `.thunk`/`.shortcut` demangling; toolchain detection for Rust, Go (`.go.buildinfo`), Rattle and C/C++ |
| Search | ✅ | Bytes, text, immediates |
| Hex view, patching, assembler | ✅ | NOP/invert/force-jump on x86 and AArch64; an x86 assembler for anything else |
| Pseudocode, x86/x64 | 🟡 | Typed variables, API constants, loops and `switch`, struct member access, types across calls. The default C view is built from SSA (C·SSA: `if`/`else`, loops, `switch` with case bodies, types you set, struct members, API constants); the line-based C view stays one click away |
| Pseudocode, ARM32 and Thumb-2 | 🟡 | Experimental, same engine as AArch64 (AAPCS). Conditional instructions and `it` blocks are values. Compared with QEMU on random and on gcc-compiled functions ([VERIFICATION.md](VERIFICATION.md)); scalar VFP (single and double: arithmetic, loads and stores, conversions, compares, `vpush`/`vpop`) is lifted and compared with QEMU on random gcc-compiled `float`/`double` functions ([VERIFICATION.md](VERIFICATION.md#floating-point)); NEON stays text; not compared with real firmware |
| Pseudocode, RISC-V, MIPS, PowerPC | 🟡 | Experimental, same engine. Compared with QEMU on gcc-compiled functions: RISC-V 64, MIPS in both byte orders, PowerPC 32 and PowerPC 64 little-endian. Scalar floating point is lifted (single and double: arithmetic, loads and stores, compares and the branches on them, conversions between precisions, calls with float arguments and results) , unit-tested and compared with QEMU on random gcc-compiled `float`/`double` functions ([VERIFICATION.md](VERIFICATION.md#floating-point)); PowerPC integer/float conversions and RISC-V `fmadd` stay text. Jump tables as gcc writes them (not MIPS `$gp`-relative ones), imported functions often unnamed on MIPS and RISC-V |
| Pseudocode, AArch64 | 🟡 | Experimental, built from the SSA form. Types come from the prototypes of called libc and WinAPI functions and from the types you set (`Y`: signature, declaration, `->field`), and they follow calls (a caller's typed argument types the callee's parameter, a callee's result type types the variable that stores it). Compared with QEMU on 60 000 random functions of the supported instructions ([VERIFICATION.md](VERIFICATION.md#aarch64)). Scalar floating point is lifted and compared with QEMU on random gcc-compiled `float`/`double` functions ([VERIFICATION.md](VERIFICATION.md#floating-point)); half precision, whole-register vector operations and fused multiply-add are lifted, operations on parts of a vector register stay text ([OPEN-WORK.md](OPEN-WORK.md)) |
| Operand display (`H` `R` `B` `M`) | ✅ | Windows and POSIX enums applied to API arguments |
| Local types, structs, enums | ✅ | C declarations; apply a struct to data |
| Stack frames | ✅ | Same names as the pseudocode |
| API prototypes | ✅ | 366 entries in `crates/paranoia-core/src/protos.rs`: WinAPI, libc, POSIX and bionic, Apple and Android APIs (counted in the source) |
| FLIRT signatures | ✅ | IDA `.sig` (v5–10) and `.pat`; writes `.pat`. Referenced-function checks not used yet |
| Ready-made signatures | ✅ | MSVC x64 static CRT (4 664), Rust std (580) and musl libc (1 023) packs built in, ≥99 % precision when measured on independent builds; Go names come from the pclntab. See [SIGNATURES.md](SIGNATURES.md) |
| Benchmark | ✅ | Reproducible comparison with Ghidra on real binaries: coverage, naming, call-name agreement, time. Raw JSON and the failures are included. See [BENCHMARK.md](BENCHMARK.md) |
| Case studies | ✅ | Three worked walk-throughs with commands and hashes: a stripped Go binary, an MSVC `/MT` binary and a real version diff. See [CASE-STUDIES.md](CASE-STUDIES.md) |
| PDB, DWARF | ✅ | Names, globals, source lines, struct/union/enum types |
| Call graph | ✅ | |
| Scripting | ✅ | Python (`idc`/`idautils` names), JavaScript, headless batch mode |
| Plugins | ✅ | Commands only. See [PLUGINS.md](PLUGINS.md) |
| AI assistant | ✅ | Local or hosted models, model list, connection test, binary triage, apply-as-comment, opt-in string/IP redaction, hash-chained disclosure ledger viewer, and REA/MCP Connect hub. See [ASSISTANT.md](ASSISTANT.md) |
| MCP server | ✅ | Read-only by default (`triage_summary`, `list_types`, `read_bytes`), write tools (`set_prototype`, `set_var_type`) gated by `--allow-writes`, redaction, disclosure log, names shared with the app. See [MCP.md](MCP.md) |
| Debugger | 🟡 | Local Windows (x64, 32-bit), Linux x86-64 and Linux ARM64 programs. The ARM64 one is new and tested on CI's ARM runner only. A GDB remote client reaches `gdbserver` and QEMU targets ([REMOTE-DEBUGGING.md](REMOTE-DEBUGGING.md)); no local macOS debugger |
| IDC export, undo/redo | ✅ | |
| Triage first screen | ✅ | Shown immediately in Overview on open (and via `paranoia triage`): toolchain/language, packer verdict, code breakdown, suspicious API clusters, top user functions and top referenced strings |
| Collaboration | 🟡 | Local-first git export/import for the knowledge base (`paranoia memory sync-export` / `sync-import`, per-function merge) and per-binary workspace annotations (`paranoia workspace export` / `import`) |

## Editions

The engine, the CLI and the desktop app are open source under Apache-2.0 and will stay that way. A paid edition with team features may come later. It would be built on top of the open version without removing anything from it.
