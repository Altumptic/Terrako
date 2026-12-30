//! Context-aware scanner for dangerous code patterns and missing binary protections, each
//! backed by an address and [`Evidence`]. Inspects the instructions and static-string references
//! immediately preceding each call site so safe constant uses (e.g. `printf("hi")` or
//! `CreateProcessW("C:\\app.exe", ...)`) are not reported as blanket High-severity risks.
//! Pure Rust, no I/O, safe on hostile inputs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::evidence::{Evidence, EvidenceKind};
use crate::facts::{api_family, normalize_api, Facts, FnFacts};
use crate::Binary;

/// How urgent a weakness finding is to inspect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WeaknessSeverity {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WeaknessCategory {
    MemoryCopy,
    FormatString,
    CommandExecution,
    ProcessInjection,
    DynamicLoad,
    WeakCrypto,
    InsecureTemp,
    MissingProtection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeaknessFinding {
    pub id: String,
    pub category: WeaknessCategory,
    pub severity: WeaknessSeverity,
    pub title: String,
    pub reason: String,
    pub evidence: Vec<Evidence>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WeaknessSummary {
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeaknessReport {
    pub summary: WeaknessSummary,
    pub findings: Vec<WeaknessFinding>,
}

#[derive(Debug, Clone, Default)]
struct CallSiteContext {
    has_static_string_arg: bool,
    targets_stack_buf: bool,
    has_const_len: bool,
    null_first_arg: bool,
}

struct ApiRule {
    id: &'static str,
    category: WeaknessCategory,
    base_severity: WeaknessSeverity,
    title: &'static str,
    reason: &'static str,
    names: &'static [&'static str],
}

const API_RULES: &[ApiRule] = &[
    ApiRule {
        id: "always-unsafe-input",
        category: WeaknessCategory::MemoryCopy,
        base_severity: WeaknessSeverity::High,
        title: "Unbounded input function (gets)",
        reason: "Reads input with no destination length bound; always vulnerable to buffer overflow.",
        names: &["gets", "_getws"],
    },
    ApiRule {
        id: "unbounded-copy",
        category: WeaknessCategory::MemoryCopy,
        base_severity: WeaknessSeverity::High,
        title: "Unbounded string or buffer copy",
        reason: "Copies without a destination size bound; dynamic source data can overflow the buffer.",
        names: &["strcpy", "wcscpy", "strcat", "wcscat", "vsprintf", "swprintf", "lstrcpy", "lstrcat"],
    },
    ApiRule {
        id: "stack-buffer-copy",
        category: WeaknessCategory::MemoryCopy,
        base_severity: WeaknessSeverity::High,
        title: "Variable-length write into stack buffer",
        reason: "Writes into a stack frame buffer with no small constant length detected before the call.",
        names: &["memcpy", "memmove", "strncpy", "recv", "read", "ReadFile"],
    },
    ApiRule {
        id: "format-string",
        category: WeaknessCategory::FormatString,
        base_severity: WeaknessSeverity::High,
        title: "Non-constant format string",
        reason:
            "No static format string reference was found near this call; attacker-controlled format specifiers can read or write memory.",
        names: &["printf", "fprintf", "sprintf", "snprintf", "syslog", "wprintf"],
    },
    ApiRule {
        id: "shell-exec",
        category: WeaknessCategory::CommandExecution,
        base_severity: WeaknessSeverity::High,
        title: "Shell command execution",
        reason: "Passes a command string to a shell; untrusted arguments lead to command injection.",
        names: &["system", "_wsystem", "popen", "_popen", "_wpopen", "WinExec"],
    },
    ApiRule {
        id: "command-exec",
        category: WeaknessCategory::CommandExecution,
        base_severity: WeaknessSeverity::Medium,
        title: "Process creation API",
        reason: "Starts an external process; review executable path quoting and argument origin.",
        names: &["CreateProcess", "ShellExecute", "ShellExecuteEx", "execve", "execl"],
    },
    ApiRule {
        id: "process-injection",
        category: WeaknessCategory::ProcessInjection,
        base_severity: WeaknessSeverity::High,
        title: "Remote process memory or thread API",
        reason: "Allocates, writes or starts execution in another process; review target handle origin.",
        names: &["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtWriteVirtualMemory", "QueueUserAPC"],
    },
    ApiRule {
        id: "dynamic-load",
        category: WeaknessCategory::DynamicLoad,
        base_severity: WeaknessSeverity::Medium,
        title: "Dynamic library loading",
        reason: "Loads a module at runtime; relative names or untrusted paths risk DLL/SO hijacking.",
        names: &["LoadLibrary", "LoadLibraryEx", "dlopen"],
    },
    ApiRule {
        id: "weak-crypto",
        category: WeaknessCategory::WeakCrypto,
        base_severity: WeaknessSeverity::Medium,
        title: "Weak hash or predictable PRNG",
        reason: "MD5/SHA-1 or libc rand() are unsuitable for security-sensitive tokens or integrity checks.",
        names: &["MD5Init", "MD5_Init", "SHA1_Init", "rand", "srand", "RtlRandom", "RtlRandomEx"],
    },
    ApiRule {
        id: "insecure-temp",
        category: WeaknessCategory::InsecureTemp,
        base_severity: WeaknessSeverity::Low,
        title: "Predictable temporary file name",
        reason: "Generates a temporary path before opening it, creating a race condition (TOCTOU).",
        names: &["tmpnam", "_tmpnam", "tempnam", "_tempnam", "mktemp", "_mktemp", "GetTempFileName"],
    },
];

const MAX_EVIDENCE: usize = 16;
const CONTEXT_WINDOW: u64 = 36;

fn match_rule(api: &str) -> Option<&'static ApiRule> {
    let norm = normalize_api(api);
    let fam = api_family(api);
    API_RULES.iter().find(|r| r.names.iter().any(|&n| n.eq_ignore_ascii_case(norm) || n.eq_ignore_ascii_case(fam)))
}

fn parse_small_imm(text: &str) -> bool {
    let t = text.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).is_ok_and(|v| v > 0 && v <= 0x10000);
    }
    t.parse::<u64>().is_ok_and(|v| v > 0 && v <= 0x10000)
}

fn parse_zero_imm(text: &str) -> bool {
    let t = text.trim();
    t == "0" || t == "0x0" || t == "0X0"
}

fn evaluate_site(rule: &ApiRule, ctx: &CallSiteContext) -> Option<(WeaknessSeverity, String)> {
    match rule.id {
        "always-unsafe-input" => Some((WeaknessSeverity::High, "unbounded input".into())),
        "unbounded-copy" => {
            if ctx.has_static_string_arg && !ctx.targets_stack_buf {
                Some((WeaknessSeverity::Low, "static literal copy".into()))
            } else if ctx.has_static_string_arg {
                Some((WeaknessSeverity::Low, "static literal into stack buffer".into()))
            } else if ctx.targets_stack_buf {
                Some((WeaknessSeverity::High, "dynamic source into stack buffer".into()))
            } else {
                Some((WeaknessSeverity::High, "no static source bound detected".into()))
            }
        }
        "stack-buffer-copy" => {
            if ctx.targets_stack_buf && !ctx.has_const_len {
                Some((WeaknessSeverity::High, "stack buffer with non-constant length".into()))
            } else {
                None
            }
        }
        "format-string" => {
            if ctx.has_static_string_arg {
                None
            } else {
                Some((WeaknessSeverity::High, "no static format string near call".into()))
            }
        }
        "shell-exec" => {
            if ctx.has_static_string_arg {
                Some((WeaknessSeverity::Medium, "static command string".into()))
            } else {
                Some((WeaknessSeverity::High, "dynamic command string".into()))
            }
        }
        "command-exec" => {
            if ctx.has_static_string_arg {
                Some((WeaknessSeverity::Low, "static executable/argument literal".into()))
            } else if ctx.null_first_arg {
                Some((WeaknessSeverity::Medium, "NULL application name with dynamic command line".into()))
            } else {
                Some((WeaknessSeverity::Medium, "dynamic process arguments".into()))
            }
        }
        _ => {
            let note = if ctx.has_static_string_arg { "static argument detected" } else { "review arguments" };
            Some((rule.base_severity, note.into()))
        }
    }
}

impl Binary {
    fn inspect_call_site(&self, fn_va: u64, site_va: u64, fn_facts: &FnFacts) -> CallSiteContext {
        let lo = site_va.saturating_sub(CONTEXT_WINDOW).max(fn_va);
        let mut ctx = CallSiteContext {
            has_static_string_arg: fn_facts.strings.iter().any(|&(_, from_va)| from_va >= lo && from_va <= site_va),
            ..CallSiteContext::default()
        };

        let block_insns = self
            .function_graph(fn_va)
            .and_then(|g| g.blocks.into_iter().find(|b| site_va >= b.start && site_va < b.end))
            .map(|b| b.instructions);
        let insns = match block_insns {
            Some(v) => v,
            None => match self.disassemble(lo, 16) {
                Ok(v) => v,
                Err(_) => return ctx,
            },
        };
        for insn in &insns {
            if insn.address >= site_va {
                break;
            }
            if insn.address < lo {
                continue;
            }
            let ops: String = insn.operands.iter().map(|t| t.t.as_str()).collect();
            let ops_lc = ops.to_ascii_lowercase();
            let mnem = insn.mnemonic.to_ascii_lowercase();

            // Static string reference hinted directly by comment/operand annotation.
            if insn.comment.as_deref().is_some_and(|c| c.contains('"')) {
                ctx.has_static_string_arg = true;
            }

            // Stack buffer passed as argument (`lea rcx, [rbp-...]`, `lea rdi, [rsp+...]`, etc.).
            if matches!(mnem.as_str(), "lea" | "add")
                && (ops_lc.starts_with("rcx")
                    || ops_lc.starts_with("rdi")
                    || ops_lc.starts_with("eax")
                    || ops_lc.starts_with("edx")
                    || ops_lc.starts_with("rax")
                    || ops_lc.starts_with("rdx"))
                && (ops_lc.contains("[rbp") || ops_lc.contains("[rsp") || ops_lc.contains("[ebp") || ops_lc.contains("[esp"))
            {
                ctx.targets_stack_buf = true;
            }
            if mnem == "push" && (ops_lc.contains("[rbp") || ops_lc.contains("[ebp") || ops_lc.contains("rbp")) {
                ctx.targets_stack_buf = true;
            }

            // Length register (`rdx`, `edx`, `r8`, `r8d`) set to a small constant immediate.
            if mnem == "mov" {
                if let Some((dst, src)) = ops_lc.split_once(',') {
                    let dst = dst.trim();
                    if matches!(dst, "rdx" | "edx" | "r8" | "r8d") && parse_small_imm(src) {
                        ctx.has_const_len = true;
                    }
                    if matches!(dst, "rcx" | "ecx" | "rdi" | "edi") && parse_zero_imm(src) {
                        ctx.null_first_arg = true;
                    }
                }
            }
            if mnem == "xor" {
                if let Some((dst, src)) = ops_lc.split_once(',') {
                    let dst = dst.trim();
                    let src = src.trim();
                    if dst == src && matches!(dst, "rcx" | "ecx" | "rdi" | "edi") {
                        ctx.null_first_arg = true;
                    }
                }
            }
        }
        ctx
    }

    /// Finds dangerous API call sites (calibrated by call-site context) and missing binary
    /// hardening mitigations, each with concrete [`Evidence`].
    pub fn weaknesses(&self) -> WeaknessReport {
        let facts = Facts::build(self);
        let mut by_rule: BTreeMap<&'static str, (&'static ApiRule, WeaknessSeverity, Vec<Evidence>)> = BTreeMap::new();

        for (&fn_va, fn_facts) in &facts.functions {
            for u in &fn_facts.apis {
                let Some(rule) = match_rule(&u.api) else { continue };
                let ctx = self.inspect_call_site(fn_va, u.site, fn_facts);
                let Some((site_sev, note)) = evaluate_site(rule, &ctx) else { continue };

                let entry = by_rule.entry(rule.id).or_insert_with(|| (rule, site_sev, Vec::new()));
                // Keep the highest urgency observed for this rule (enum High < Medium < Low).
                if site_sev < entry.1 {
                    entry.1 = site_sev;
                }
                if entry.2.len() < MAX_EVIDENCE {
                    let label =
                        if u.module.is_empty() { format!("{} ({note})", u.api) } else { format!("{}!{} ({note})", u.module, u.api) };
                    let ev = Evidence::at_address(EvidenceKind::Call, u.site, &label).in_function(fn_va, &fn_facts.name);
                    if !entry.2.contains(&ev) {
                        entry.2.push(ev);
                    }
                }
            }
        }

        let mut findings: Vec<WeaknessFinding> = by_rule
            .into_values()
            .map(|(rule, severity, evidence)| WeaknessFinding {
                id: rule.id.to_string(),
                category: rule.category,
                severity,
                title: rule.title.to_string(),
                reason: rule.reason.to_string(),
                evidence,
            })
            .collect();

        // Check missing binary protections reported by the loader.
        // Windows inbox binaries (e.g. cmd.exe, ping.exe) carry catalog signatures in CatRoot
        // rather than an embedded PE Security Directory, so lack of an embedded certificate is
        // not a weakness on them; Force integrity and AppContainer are optional opt-in modes.
        let info = self.info();
        let parts = self.parts();
        let is_windows_inbox = parts.version.iter().any(|kv| kv.key.eq_ignore_ascii_case("CompanyName") && kv.value.contains("Microsoft"))
            && parts.version.iter().any(|kv| kv.key.eq_ignore_ascii_case("ProductName") && kv.value.contains("Windows"));
        for m in &info.mitigations {
            let skip = m.enabled
                || matches!(m.name.as_str(), "Stripped" | "Encrypted" | "Force integrity" | "AppContainer")
                || (m.name == "Authenticode" && is_windows_inbox);
            if !skip {
                findings.push(WeaknessFinding {
                    id: format!("no-{}", m.name.to_ascii_lowercase().replace(' ', "-")),
                    category: WeaknessCategory::MissingProtection,
                    severity: if matches!(m.name.as_str(), "ASLR" | "DEP" | "DEP / NX" | "NX" | "Stack Canary") {
                        WeaknessSeverity::Medium
                    } else {
                        WeaknessSeverity::Low
                    },
                    title: format!("{} is disabled", m.name),
                    reason: if m.detail.is_empty() { format!("Binary lacks {} hardening.", m.name) } else { m.detail.clone() },
                    evidence: vec![Evidence::at_address(EvidenceKind::Header, info.entry, &m.name)],
                });
            }
        }

        findings.sort_by(|a, b| a.severity.cmp(&b.severity).then(a.id.cmp(&b.id)));

        let mut summary = WeaknessSummary::default();
        for f in &findings {
            match f.severity {
                WeaknessSeverity::High => summary.high += 1,
                WeaknessSeverity::Medium => summary.medium += 1,
                WeaknessSeverity::Low => summary.low += 1,
            }
        }
        summary.total = findings.len();

        WeaknessReport { summary, findings }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::testpe::{put32, TestPe, SECTION_RVA};

    const BASE: u64 = 0x1_4000_1000;
    const SLOT: u64 = BASE + 0x160;

    fn build_call_pe(import: &str, asm_lines: &str, string_at_1a0: Option<&[u8]>) -> Vec<u8> {
        let mut pe = TestPe { code: true, entry: SECTION_RVA, ..TestPe::default() };
        let mut offset = 0u64;
        for line in asm_lines.split(';') {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let bytes = crate::asm_x86::assemble(trimmed, BASE + offset, 64).expect("assemble");
            pe.data[offset as usize..offset as usize + bytes.len()].copy_from_slice(&bytes);
            offset += bytes.len() as u64;
        }
        let d = &mut pe.data;
        put32(d, 0x100, SECTION_RVA + 0x140);
        put32(d, 0x10c, SECTION_RVA + 0x180);
        put32(d, 0x110, SECTION_RVA + 0x160);
        put32(d, 0x140, SECTION_RVA + 0x190);
        put32(d, 0x160, SECTION_RVA + 0x190);
        d[0x180..0x18d].copy_from_slice(b"KERNEL32.dll\0");
        d[0x192..0x192 + import.len()].copy_from_slice(import.as_bytes());
        if let Some(s) = string_at_1a0 {
            d[0x1c0..0x1c0 + s.len()].copy_from_slice(s);
        }
        pe.dirs[1] = (SECTION_RVA + 0x100, 40);
        pe.build()
    }

    #[test]
    fn matches_dangerous_and_safe_apis() {
        let strcpy = match_rule("strcpy").expect("strcpy rule");
        assert_eq!(strcpy.id, "unbounded-copy");
        assert_eq!(strcpy.base_severity, WeaknessSeverity::High);

        let shell = match_rule("ShellExecuteW").expect("ShellExecuteW rule");
        assert_eq!(shell.id, "command-exec");
        assert_eq!(shell.base_severity, WeaknessSeverity::Medium);

        assert!(match_rule("GetTickCount").is_none());
        assert_eq!(match_rule("printf").expect("printf").id, "format-string");
    }

    #[test]
    fn create_process_with_static_literal_is_low_not_high() {
        let pe = build_call_pe(
            "CreateProcessW",
            &format!("lea rcx, [rip+{:#x}]; call qword ptr [rip+{SLOT:#x}]; ret", BASE + 0x1c0),
            Some(b"notepad.exe\0"),
        );
        let mut bin = Binary::load("cp_static.exe", pe).expect("parse pe");
        bin.analyze();
        let rep = bin.weaknesses();
        let f = rep.findings.iter().find(|f| f.id == "command-exec").expect("command-exec finding");
        assert_eq!(f.severity, WeaknessSeverity::Low, "static CreateProcessW should be Low: {:?}", f);
    }

    #[test]
    fn create_process_with_null_app_and_dynamic_cmd_is_medium() {
        let pe = build_call_pe("CreateProcessW", &format!("xor ecx, ecx; call qword ptr [rip+{SLOT:#x}]; ret"), None);
        let mut bin = Binary::load("cp_dyn.exe", pe).expect("parse pe");
        bin.analyze();
        let rep = bin.weaknesses();
        let f = rep.findings.iter().find(|f| f.id == "command-exec").expect("command-exec finding");
        assert_eq!(f.severity, WeaknessSeverity::Medium);
    }

    #[test]
    fn printf_static_format_is_unflagged_dynamic_is_high() {
        let static_pe = build_call_pe(
            "printf",
            &format!("lea rcx, [rip+{:#x}]; call qword ptr [rip+{SLOT:#x}]; ret", BASE + 0x1c0),
            Some(b"hello world\0"),
        );
        let mut bin_static = Binary::load("pf_static.exe", static_pe).expect("parse pe");
        bin_static.analyze();
        assert!(bin_static.weaknesses().findings.iter().all(|f| f.id != "format-string"), "static format string should not be flagged");

        let dyn_pe = build_call_pe("printf", &format!("mov rcx, rbx; call qword ptr [rip+{SLOT:#x}]; ret"), None);
        let mut bin_dyn = Binary::load("pf_dyn.exe", dyn_pe).expect("parse pe");
        bin_dyn.analyze();
        let f = bin_dyn.weaknesses().findings.into_iter().find(|f| f.id == "format-string").expect("dynamic format string");
        assert_eq!(f.severity, WeaknessSeverity::High);
    }

    #[test]
    fn reports_missing_protections_on_synthetic_pe() {
        let pe = TestPe { code: true, ..Default::default() }.build();
        let mut bin = Binary::load("unhardened.exe", pe).expect("parse pe");
        bin.analyze();
        let rep = bin.weaknesses();
        assert!(rep.findings.iter().any(|f| f.category == WeaknessCategory::MissingProtection));
        // Optional opt-in flags (Force integrity, AppContainer) must not be reported as vulnerabilities.
        assert!(
            rep.findings.iter().all(|f| f.id != "no-force-integrity" && f.id != "no-appcontainer"),
            "optional opt-in flags should not be findings: {:?}",
            rep.findings
        );
    }
}
