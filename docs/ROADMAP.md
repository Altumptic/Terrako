# Roadmap

Terrako is becoming a local workbench for reverse engineering: it explains what a program does and what it is made of, points at places that may be vulnerable, and lets an AI agent work on the same file as the analyst, with the analyst in control. It is for people who cannot upload their samples anywhere: incident responders, malware analysts, security engineers.

This page lists what works today and what comes next. Components that are reused instead of written here, and their licences, are in [REUSE.md](REUSE.md).

## Principles

1. **Safe on hostile files.** Crashes and hangs on bad input come before any feature ([FUZZING.md](FUZZING.md)). Text taken from a sample (strings, symbol names, paths) is untrusted input, for the interface and for a model.
2. **Every claim has evidence.** A capability, a finding or a sentence in a report points at the address it comes from. A guess is labelled as a guess.
3. **The model proposes, the engine checks.** AI never adds facts to the analysis on its own, and what it changes can be seen and undone.
4. **Offline unless asked.** No telemetry, no background network traffic. Anything that leaves the machine is the user's action, can be redacted and is written to a ledger ([PRIVACY.md](PRIVACY.md)).
5. **Reuse before writing.** A maintained component with a compatible licence beats new code. GPL and AGPL code is never linked or bundled.
6. **Measured, not asserted.** Accuracy claims come from a reproducible run with the failures included ([BENCHMARK.md](BENCHMARK.md)).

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
| Pseudocode, AArch64 | 🟡 | Experimental, built from the SSA form. Types come from the prototypes of called libc and WinAPI functions and from the types you set (`Y`: signature, declaration, `->field`), and they follow calls (a caller's typed argument types the callee's parameter, a callee's result type types the variable that stores it). Compared with QEMU on 60 000 random functions of the supported instructions ([VERIFICATION.md](VERIFICATION.md#aarch64)). Scalar floating point is lifted and compared with QEMU on random gcc-compiled `float`/`double` functions ([VERIFICATION.md](VERIFICATION.md#floating-point)); vectors, half precision and fused multiply-add stay text |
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

### Not there yet

- No vulnerability findings: only the list of compiler and linker protections, and a per-function question to the assistant.
- Capabilities come from a fixed list of import names; statically linked and runtime-resolved calls are missed.
- No identification of third-party libraries and their versions, no SBOM of the analysed file.
- The in-app assistant is one request and one reply: it cannot use the engine's tools.
- An outside agent cannot work in the open app: the workspace is locked while the app runs.
- No terminal, no web traffic, no .NET, Java or Android code.

## Next

Milestones are in order. Version numbers are targets. A step counts as done when its check passes on CI.

### 0.12.x: ground work

- [ ] Toolchain: move CI from Rust 1.94.1 to a version that builds the components below (capa-rs needs 1.95)
- [ ] Before 31 January 2027: fix or renew the dependency-audit exceptions that expire then ([PSB.md](PSB.md))
- [ ] 32-bit PE: "SafeSEH" is reported whenever a load configuration exists; read the handler table instead
- [ ] Widen what the x86-64 comparison generates (`rol`, `adc`, string instructions, 8-bit shifts, calls, stack variables, jump tables) and fix what it finds
- [ ] Check signatures against symbols on Go, Rust and clang binaries (target: 90 % right)
- [ ] A corpus of clang, Rust, MSVC and Mach-O binaries on CI

### 0.13: understand a program

- [ ] Capability rules: compare capa-rs with capa on a sample set, then run capa-rules in the engine, or capa as an external tool if the port falls short
- [ ] YARA-X scanning, with rules chosen by their licence
- [ ] Third-party libraries and versions, from version strings and function signatures; export as a CycloneDX SBOM
- [ ] PE resources, version information and overlay
- [ ] Program map: functions grouped into parts by the call graph and their capabilities
- [ ] "How this program works": a report (Markdown, HTML) built from the analysis, every statement linked to an address; a model may reword it, not add to it

Done when: the report is produced for the walkthrough's programs and three larger ones, and the difference from capa on the sample set is published.

### 0.14: work with an agent

- [ ] MCP server attached to the running app: the agent and the analyst see the same names and comments; agent changes are marked, can be undone and go to the ledger
- [ ] MCP tools: paging, batches with an error per item, resources and prompts, capabilities and findings; patching and scripts only behind their own switch
- [ ] A terminal in the app (xterm.js, node-pty) where the user runs their own agent CLI, already pointed at Terrako's MCP server; off until turned on, and its working folder is never the sample's folder
- [ ] In-app assistant: streaming, and a tool loop over read-only engine tools, for local and hosted models
- [ ] Tests with samples whose strings try to instruct the model: no change to the analysis without the analyst's approval
- [ ] Later: an Agent Client Protocol panel for structured chat and approvals

The terminal changes the trust model, so [SECURITY-DESIGN.md](SECURITY-DESIGN.md) is updated before any of its code.

Done when: an agent started in the terminal explains a function and renames it in the open app, on Windows, Linux and macOS.

### 0.15: find weaknesses

- [ ] One model for a finding (address, evidence, CWE, confidence, state), a panel, SARIF export
- [ ] Checks on the SSA form: unbounded copies, non-constant format strings, commands built from strings, unchecked allocation sizes
- [ ] Known vulnerabilities of identified libraries, from OSV data downloaded only when the user asks
- [ ] Assistant triage of a finding: arguments for and against with addresses; it stays a candidate until reproduced
- [ ] Measured on the NIST Juliet test suite compiled to binaries: precision and recall published, misses listed
- [ ] Later: flows from input to dangerous call across functions; emulation (icicle-emu, after a trial); fuzzing harness export; dynamic instrumentation (Frida), opt-in

Done when: the Juliet numbers are in the repository and every finding in the app opens the code that caused it.

### 0.16: more formats, through tools the user installs

- [ ] One adapter for external tools: find, check the version, run after confirmation, read the result
- [ ] Detect It Easy (packers, compilers), jadx (Java, APK), ILSpy (.NET), FLOSS (obfuscated strings)

Done when: opening an APK or a .NET assembly shows its code through the adapter, and says which tool to install when it is missing.

### 0.17: programs and their network traffic

- [ ] Import HAR files (browser developer tools, mitmproxy, agent capture tools) and list the endpoints
- [ ] Link each URL, host and header to the strings and functions of the binary that use them
- [ ] A guide for using browser and capture tools from the terminal with an agent, with their telemetry off and what each sends to the model
- [ ] Later: a capture window of our own, isolated from the app and off by default

Done when: for a sample client program and its recorded traffic, each endpoint leads to the function that calls it.

### Towards 1.0

- Stable file formats, command line, MCP and query interfaces
- Signed packages: Windows Authenticode and macOS notarisation (both need paid certificates), Flathub
- A screen-reader audit and an independent security audit
- Base-address guess and Cortex-M logic measured on real firmware; function memory measured on more version pairs
- Mach-O, stripped C++ and a malware corpus (as hashes) in the benchmark
- Debuggers for Linux 32-bit, ARM32 and macOS; plugin panels and a gallery; referenced-function signature checks
- COFF and OMF object files, NE and LE executables; MIPS jump tables reached through `$gp`

What exactly is left in the older items, and who can do it: [OPEN-WORK.md](OPEN-WORK.md). Versions already released are described in the [CHANGELOG](../CHANGELOG.md).

## Editions

The engine, the CLI and the desktop app are open source under Apache-2.0 and will stay that way. A paid edition with team features may come later. It would be built on top of the open version without removing anything from it.
