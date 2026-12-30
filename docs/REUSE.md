# Components to reuse

What the [roadmap](ROADMAP.md) takes from others instead of writing it. Licences, versions and activity were read from each project's own pages on 28 December 2026; read the `LICENSE` file again before adding any of them, and add bundled ones to the third-party notices.

"Linked" or "bundled" means it ships with Terrako. "External" means the user installs it and Terrako only runs it.

## Planned

| Component | For | Licence | How | Watch out for |
| --- | --- | --- | --- | --- |
| [capa-rules](https://github.com/mandiant/capa-rules) | What a program can do | Apache-2.0 | Data | Rule format changes |
| [capa-rs](https://crates.io/crates/capa) | Running those rules | Apache-2.0 | Linked, if the trial passes | A third-party port, behind capa; needs Rust 1.95 |
| [capa](https://github.com/mandiant/capa) | The same, as a fallback and the reference | Apache-2.0 | External | Python, slow |
| [YARA-X](https://github.com/VirusTotal/yara-x) | Pattern scanning | BSD-3-Clause | Linked | Binary size |
| [YARA-Forge](https://github.com/YARAHQ/yara-forge) rules | Rules for it | Per rule | Data, filtered | Each rule keeps its author's licence |
| [rmcp](https://github.com/modelcontextprotocol/rust-sdk) | MCP protocol | Apache-2.0 | Linked, if it replaces enough code | Fast-moving major versions |
| [xterm.js](https://github.com/xtermjs/xterm.js), [node-pty](https://github.com/microsoft/node-pty) | Terminal | MIT | Bundled | A native module; content security policy and bundle budget |
| [Agent Client Protocol](https://github.com/agentclientprotocol) | Agent panel | Apache-2.0 | Linked | Adapters are installed by the user |
| [OSV](https://osv.dev) data | Known vulnerabilities | Per source | Data, on request | Some sources restrict reuse |
| [icicle-emu](https://github.com/icicle-emu/icicle-emu) | Emulation | MIT or Apache-2.0 | Linked, after a trial | No releases yet |
| [Detect It Easy](https://github.com/horsicq/Detect-It-Easy) | Packers and compilers | MIT | External | |
| [jadx](https://github.com/skylot/jadx) | Java and Android | Apache-2.0 | External | Needs Java |
| [ILSpy](https://github.com/icsharpcode/ILSpy) | .NET | MIT | External | Needs .NET |
| [FLOSS](https://github.com/mandiant/flare-floss) | Obfuscated strings | Apache-2.0 | External | Slow |
| [mitmproxy](https://github.com/mitmproxy/mitmproxy) | Recording traffic | MIT | External | Its certificate is installed by the user, never by us |
| [REA](https://github.com/morluto/rea) | JavaScript, web, .NET, Android and recorded traffic, for the agent or the assistant | MIT | External, installed by the user or fetched by `npx` | 200 MB; needs Node.js 22.23, 24.22 or newer; reads files itself, outside Terrako's redaction. It has no Terrako provider: one exists only in an old fork |
| [reverse-api-engineer](https://github.com/kalil0321/reverse-api-engineer) | Traffic to API client, driven by an agent | MIT | External | Captured pages and requests go to the model the user chose; Windows is best effort |
| [Playwright MCP](https://github.com/microsoft/playwright-mcp), [chrome-devtools-mcp](https://github.com/ChromeDevTools/chrome-devtools-mcp) | A browser for the agent | Apache-2.0, BSD-3-Clause | External | chrome-devtools-mcp collects usage statistics unless switched off |

Ideas for the MCP tools come from [ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp) (MIT) and [ReVa](https://github.com/cyberkaida/reverse-engineering-assistant) (Apache-2.0): the design, not the code.

## Not taken

| Component | Why |
| --- | --- |
| Unicorn, Qiling | GPL-2.0 |
| AFL++ | AGPL-3.0 |
| cve-bin-tool | GPL-3.0; OSV data covers the need |
| cwe_checker | LGPL-3.0 and needs Ghidra; may be offered as an external tool later |
| Semgrep's maintained rules | Their licence does not allow redistribution |
| Claude Agent SDK | Proprietary terms; the user's own agent CLI in the terminal does the job |
| [Blood Browser](https://github.com/context-dot-dev/blood-browser) | MIT, but pre-alpha, not audited, and on Windows its MCP server needs WSL or Docker. Look again when that changes |
