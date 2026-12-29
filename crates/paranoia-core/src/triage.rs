//! Structured first-screen binary triage: language/toolchain, packer verdict,
//! code composition, suspicious API clusters, top referenced strings and top
//! user functions. Pure Rust, no I/O, safe on hostile inputs.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::evidence::{Evidence, EvidenceKind};
use crate::facts::{api_family, ApiUse, Facts};
use crate::model::ToolchainInfo;
use crate::parts::clean;
use crate::Binary;

/// Packer or obfuscation assessment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackerVerdict {
    /// `"clean"`, `"review"` or `"likely_packed"`.
    pub level: String,
    pub summary: String,
    pub reasons: Vec<String>,
    pub max_exec_entropy: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FunctionBreakdown {
    pub total: usize,
    pub user: usize,
    pub library: usize,
    pub thunks: usize,
    pub named: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityMatch {
    pub name: String,
    pub library: String,
    pub address: u64,
    /// Functions that use the import, directly or through its stub.
    pub callers: usize,
    /// Where it is used (the first few uses), or the import's slot when no use was found.
    #[serde(default)]
    pub evidence: Vec<Evidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityCluster {
    pub category: String,
    /// `"high"`, `"medium"` or `"info"`.
    pub severity: String,
    pub matches: Vec<CapabilityMatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageString {
    pub address: Option<u64>,
    pub offset: u64,
    pub value: String,
    pub xrefs: usize,
    /// Indicator tags such as `"url"`, `"ip"`, `"path"`, `"registry"` or `"command"`.
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageFunction {
    pub address: u64,
    pub name: String,
    pub size: u64,
    pub instructions: usize,
    pub xrefs: usize,
    pub capabilities: Vec<String>,
    pub callees: Vec<String>,
    pub strings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageReport {
    pub toolchain: ToolchainInfo,
    pub packer: PackerVerdict,
    pub functions: FunctionBreakdown,
    pub capabilities: Vec<CapabilityCluster>,
    pub top_strings: Vec<TriageString>,
    pub top_functions: Vec<TriageFunction>,
}

/// Most uses listed per import.
const MAX_EVIDENCE: usize = 8;

struct CapRule {
    category: &'static str,
    severity: &'static str,
    apis: &'static [&'static str],
}

const CAP_RULES: &[CapRule] = &[
    CapRule {
        category: "Process injection",
        severity: "high",
        apis: &[
            "VirtualAllocEx",
            "WriteProcessMemory",
            "CreateRemoteThread",
            "CreateRemoteThreadEx",
            "NtMapViewOfSection",
            "NtUnmapViewOfSection",
            "QueueUserAPC",
            "SetThreadContext",
            "ResumeThread",
            "ptrace",
            "process_vm_writev",
        ],
    },
    CapRule {
        category: "Persistence",
        severity: "high",
        apis: &[
            "RegSetValueExA",
            "RegSetValueExW",
            "RegCreateKeyExA",
            "RegCreateKeyExW",
            "CreateServiceA",
            "CreateServiceW",
            "ChangeServiceConfigA",
            "ChangeServiceConfigW",
            "StartServiceA",
            "StartServiceW",
            "SHSetValueA",
            "SHSetValueW",
        ],
    },
    CapRule {
        category: "Credential & privilege",
        severity: "high",
        apis: &[
            "AdjustTokenPrivileges",
            "OpenProcessToken",
            "LookupPrivilegeValueA",
            "LookupPrivilegeValueW",
            "CredReadA",
            "CredReadW",
            "CryptUnprotectData",
            "MiniDumpWriteDump",
            "LsaRetrievePrivateData",
            "setuid",
            "setgid",
        ],
    },
    CapRule {
        category: "Anti-debug & evasion",
        severity: "medium",
        apis: &[
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
            "OutputDebugStringA",
            "OutputDebugStringW",
            "VirtualProtect",
            "VirtualProtectEx",
            "mprotect",
            "Sleep",
            "NtDelayExecution",
        ],
    },
    CapRule {
        category: "Network & C2",
        severity: "medium",
        apis: &[
            "WSAStartup",
            "socket",
            "connect",
            "send",
            "recv",
            "InternetOpenA",
            "InternetOpenW",
            "InternetConnectA",
            "InternetConnectW",
            "HttpSendRequestA",
            "HttpSendRequestW",
            "WinHttpOpen",
            "WinHttpConnect",
            "URLDownloadToFileA",
            "URLDownloadToFileW",
            "getaddrinfo",
            "DnsQuery_A",
            "DnsQuery_W",
        ],
    },
    CapRule {
        category: "Cryptography",
        severity: "medium",
        apis: &[
            "CryptEncrypt",
            "CryptDecrypt",
            "CryptAcquireContextA",
            "CryptAcquireContextW",
            "BCryptEncrypt",
            "BCryptDecrypt",
            "BCryptGenRandom",
            "EVP_EncryptInit_ex",
            "EVP_DecryptInit_ex",
        ],
    },
    CapRule {
        category: "Execution & shell",
        severity: "medium",
        apis: &[
            "CreateProcessA",
            "CreateProcessW",
            "ShellExecuteA",
            "ShellExecuteW",
            "ShellExecuteExA",
            "ShellExecuteExW",
            "WinExec",
            "system",
            "execve",
            "execvp",
            "popen",
            "fork",
        ],
    },
    CapRule {
        category: "Dynamic resolution",
        severity: "info",
        apis: &[
            "LoadLibraryA",
            "LoadLibraryW",
            "LoadLibraryExA",
            "LoadLibraryExW",
            "GetProcAddress",
            "LdrGetProcedureAddress",
            "dlopen",
            "dlsym",
        ],
    },
];

/// Imports that nearly every program has: alone they say little (saving a setting is not
/// persistence, waiting or debug-logging is not evasion), so they are marked `info`.
const WEAK_ALONE: &[&str] =
    &["RegSetValueEx", "RegCreateKeyEx", "SHSetValue", "Sleep", "NtDelayExecution", "VirtualProtect", "mprotect", "OutputDebugString"];

/// Thread-control APIs that are ordinary on their own (`CreateProcessW` with `CREATE_SUSPENDED`
/// followed by `ResumeThread`) and only indicate process injection when paired with a primary
/// remote-memory or remote-execution API (`VirtualAllocEx`, `WriteProcessMemory`, …).
const INJECTION_AUX: &[&str] = &["ResumeThread", "SetThreadContext"];

fn is_primary_injection(name: &str) -> bool {
    let family = api_family(name);
    rule_for_api(name).is_some_and(|r| r.category == "Process injection") && !INJECTION_AUX.contains(&family)
}

/// How much a use of this import alone asks for attention.
fn severity_of(rule: &CapRule, name: &str) -> &'static str {
    if WEAK_ALONE.contains(&api_family(name)) {
        "info"
    } else {
        rule.severity
    }
}

const PACKER_SECTIONS: &[&str] = &["upx0", "upx1", ".upx", ".aspack", ".vmp0", ".vmp1", ".themida", ".enigma", ".mpress", ".petite"];

fn rule_for_api(name: &str) -> Option<&'static CapRule> {
    let family = api_family(name);
    CAP_RULES.iter().find(|r| r.apis.iter().any(|a| api_family(a) == family))
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    }
}

fn looks_like_ipv4(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        // An assembly or file version (`version="6.0.0.0"`, `Version=4.0.0.0`) is not an address.
        let before = s[..start].trim_end_matches(['"', '\'', ' ']).as_bytes();
        if before.len() >= 8 && before[before.len() - 8..].eq_ignore_ascii_case(b"version=") {
            continue;
        }
        let tok = &s[start..i];
        let mut parts = tok.split('.');
        let nums: Vec<&str> = parts.by_ref().collect();
        if nums.len() == 4 && nums.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u16>().is_ok_and(|n| n <= 255)) {
            return true;
        }
    }
    false
}

fn string_tags(s: &str) -> Vec<String> {
    let low = s.to_ascii_lowercase();
    let mut tags = Vec::new();
    let xml = low.trim_start().starts_with("<?xml") || low.trim_start().starts_with("<assembly");
    if !xml
        && (low.contains("http://")
            || low.contains("https://")
            || low.contains("ws://")
            || low.contains("wss://")
            || low.contains("ftp://"))
    {
        tags.push("url".into());
    }
    if !xml && looks_like_ipv4(s) {
        tags.push("ip".into());
    }
    if low.contains("hklm\\")
        || low.contains("hkcu\\")
        || low.contains("hkey_")
        || low.contains("software\\microsoft\\windows\\currentversion\\run")
    {
        tags.push("registry".into());
    }
    if low.contains("c:\\") || low.contains("\\windows\\") || low.contains("/etc/") || low.contains("/usr/") || low.contains("/bin/") {
        tags.push("path".into());
    }
    if low.contains("cmd.exe")
        || low.contains("powershell")
        || low.contains("/bin/sh")
        || low.contains("/bin/bash")
        || low.contains("chmod ")
    {
        tags.push("command".into());
    }
    tags
}

fn assess_packer(bin: &Binary) -> PackerVerdict {
    let info = bin.info();
    let mut likely = false;
    let mut review = false;
    let mut reasons = Vec::new();
    let mut max_exec_entropy = 0.0f64;

    for s in &info.sections {
        let low = s.name.trim().to_ascii_lowercase();
        // The name is chosen by the file's author: escaped, so it stays one line without terminal codes.
        let name = s.name.chars().take(64).collect::<String>().escape_debug().to_string();
        if PACKER_SECTIONS.iter().any(|p| low == *p || low.starts_with(p)) {
            likely = true;
            reasons.push(format!("Known packer section `{name}`"));
        }
        if s.perms.x {
            if s.entropy > max_exec_entropy {
                max_exec_entropy = s.entropy;
            }
            if s.entropy > 7.2 && s.raw_size >= 512 {
                likely = true;
                reasons.push(format!("Executable section `{name}` has high entropy ({:.2})", s.entropy));
            } else if s.entropy > 6.8 && s.raw_size >= 512 {
                review = true;
                reasons.push(format!("Executable section `{name}` has elevated entropy ({:.2})", s.entropy));
            }
            if s.perms.w {
                review = true;
                reasons.push(format!("Section `{name}` is writable and executable (W+X)"));
            }
        }
    }

    if info.entropy > 7.2 && info.imports.len() < 10 && info.file_size >= 4096 {
        likely = true;
        reasons.push(format!("Whole-file entropy is {:.2} with only {} imports", info.entropy, info.imports.len()));
    } else if info.imports.is_empty() && max_exec_entropy > 6.5 {
        review = true;
        reasons.push("No imports and elevated code entropy".into());
    }

    let (level, summary) = if likely {
        ("likely_packed", "Likely packed or encrypted — inspect entropy and unpack before deep analysis.")
    } else if review {
        ("review", "Needs review — elevated entropy or writable executable sections found.")
    } else {
        ("clean", "No strong packer indicators detected.")
    };
    PackerVerdict { level: level.into(), summary: summary.into(), reasons, max_exec_entropy }
}

fn is_auto_name(name: &str) -> bool {
    name.starts_with("sub_") || name.starts_with("fn_") || name.starts_with("go_func_")
}

/// Builds a structured triage report from the binary's current analysis state.
pub fn build(bin: &Binary) -> TriageReport {
    let info = bin.info();
    let funcs = bin.functions();

    let mut breakdown = FunctionBreakdown { total: funcs.len(), ..FunctionBreakdown::default() };
    for f in &funcs {
        if f.is_import_thunk {
            breakdown.thunks += 1;
        } else if f.library {
            breakdown.library += 1;
        } else {
            breakdown.user += 1;
        }
        if !is_auto_name(&f.name) && !f.is_import_thunk {
            breakdown.named += 1;
        }
    }

    // Capabilities grouped by category.
    let facts = Facts::build(bin);
    let mut uses: HashMap<u64, Vec<(u64, &ApiUse)>> = HashMap::new();
    for (&function, f) in &facts.functions {
        for u in &f.apis {
            uses.entry(u.slot).or_default().push((function, u));
        }
    }
    let has_primary_injection = info.imports.iter().any(|imp| is_primary_injection(&imp.name));
    let mut cap_groups: BTreeMap<&'static str, (&'static str, Vec<CapabilityMatch>)> = BTreeMap::new();
    for imp in &info.imports {
        let Some(rule) = rule_for_api(&imp.name) else { continue };
        if rule.category == "Process injection" && INJECTION_AUX.contains(&api_family(&imp.name)) && !has_primary_injection {
            continue;
        }
        let severity = severity_of(rule, &imp.name);
        let entry = cap_groups.entry(rule.category).or_insert((severity, Vec::new()));
        // A group is as serious as its most serious import.
        if severity_rank(severity) < severity_rank(entry.0) {
            entry.0 = severity;
        }
        if entry.1.iter().any(|m| m.name == clean(&imp.name) && m.address == imp.address) {
            continue;
        }
        let mut sites = uses.get(&imp.address).filter(|_| imp.address != 0).cloned().unwrap_or_default();
        sites.sort_by_key(|(_, u)| u.site);
        let mut callers: Vec<u64> = sites.iter().map(|(f, _)| *f).collect();
        callers.sort_unstable();
        callers.dedup();
        let mut evidence: Vec<Evidence> = sites
            .iter()
            .take(MAX_EVIDENCE)
            .map(|(f, u)| {
                let text = if u.module.is_empty() { u.api.clone() } else { format!("{}!{}", u.module, u.api) };
                Evidence::at_address(EvidenceKind::Call, u.site, &text).in_function(*f, &facts.functions[f].name)
            })
            .collect();
        if evidence.is_empty() && imp.address != 0 {
            evidence.push(Evidence::at_address(EvidenceKind::Import, imp.address, &imp.name));
        }
        entry.1.push(CapabilityMatch {
            name: clean(&imp.name),
            library: clean(&imp.library),
            address: imp.address,
            callers: callers.len(),
            evidence,
        });
    }
    let mut capabilities: Vec<CapabilityCluster> = cap_groups
        .into_iter()
        .map(|(category, (severity, mut matches))| {
            matches.sort_by(|a, b| b.callers.cmp(&a.callers).then_with(|| a.name.cmp(&b.name)));
            CapabilityCluster { category: category.into(), severity: severity.into(), matches }
        })
        .collect();
    capabilities.sort_by(|a, b| {
        severity_rank(&a.severity)
            .cmp(&severity_rank(&b.severity))
            .then_with(|| b.matches.len().cmp(&a.matches.len()))
            .then_with(|| a.category.cmp(&b.category))
    });

    // Top referenced strings.
    let mut scored_strings: Vec<(usize, usize, TriageString)> = Vec::new();
    for s in bin.strings() {
        let tags = string_tags(&s.value);
        let tag_bonus = tags.len() * 10;
        let score = s.xrefs.saturating_mul(2).saturating_add(tag_bonus);
        if s.xrefs > 0 || !tags.is_empty() {
            let clipped: String = s.value.chars().take(160).collect();
            scored_strings.push((
                score,
                s.xrefs,
                TriageString { address: s.address, offset: s.offset, value: clipped, xrefs: s.xrefs, tags },
            ));
        }
    }
    scored_strings.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)).then_with(|| a.2.offset.cmp(&b.2.offset)));
    let top_strings: Vec<TriageString> = scored_strings.into_iter().take(25).map(|(_, _, s)| s).collect();

    // Top user functions ranked by capability hits, callees, strings and xrefs.
    let mut calls = bin.callees_by_function();
    let mut scored_fns: Vec<(usize, TriageFunction)> = Vec::new();
    for f in funcs.iter().filter(|f| !f.is_import_thunk && !f.library) {
        let mut callees = calls.remove(&f.address).unwrap_or_default();
        callees.sort_by_key(|c| (!c.is_import, std::cmp::Reverse(c.count)));
        let own = facts.functions.get(&f.address);
        // Imports used directly or through a stub, then callees known by name (statically linked).
        let used = own.iter().flat_map(|f| &f.apis).map(|u| u.api.as_str());
        let mut caps: Vec<String> = Vec::new();
        let mut weights: BTreeMap<&str, usize> = BTreeMap::new();
        for name in used.chain(callees.iter().map(|c| c.name.as_str())) {
            let Some(rule) = rule_for_api(name) else { continue };
            if rule.category == "Process injection" && INJECTION_AUX.contains(&api_family(name)) && !has_primary_injection {
                continue;
            }
            let weight = match severity_of(rule, name) {
                "high" => 25,
                "medium" => 12,
                _ => 4,
            };
            if !caps.iter().any(|c| c == rule.category) {
                caps.push(rule.category.to_string());
            }
            let best = weights.entry(rule.category).or_default();
            *best = (*best).max(weight);
        }
        let cap_score: usize = weights.values().sum();
        let mut strings: Vec<String> = Vec::new();
        for (address, _) in own.iter().flat_map(|f| &f.strings) {
            let Some(&i) = bin.string_by_va.get(address) else { continue };
            let short: String = bin.strings()[i].value.chars().take(60).collect();
            if strings.len() < 4 && !strings.contains(&short) {
                strings.push(short);
            }
        }
        let score = cap_score + strings.len() * 6 + f.xrefs.min(20) * 2 + f.instructions.min(200) / 20;
        let callee_names: Vec<String> = callees.into_iter().take(8).map(|c| clean(&c.name)).collect();
        scored_fns.push((
            score,
            TriageFunction {
                address: f.address,
                name: clean(&f.name),
                size: f.size,
                instructions: f.instructions,
                xrefs: f.xrefs,
                capabilities: caps,
                callees: callee_names,
                strings,
            },
        ));
    }
    scored_fns.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.xrefs.cmp(&a.1.xrefs)).then_with(|| a.1.address.cmp(&b.1.address)));
    let top_functions: Vec<TriageFunction> = scored_fns.into_iter().take(20).map(|(_, f)| f).collect();

    TriageReport {
        toolchain: info.toolchain.clone(),
        packer: assess_packer(bin),
        functions: breakdown,
        capabilities,
        top_strings,
        top_functions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_urls_ips_registry_and_commands() {
        let t = string_tags("https://example.com/beacon 192.168.10.5");
        assert!(t.contains(&"url".to_string()));
        assert!(t.contains(&"ip".to_string()));
        assert!(string_tags("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run").contains(&"registry".to_string()));
        assert!(string_tags("powershell -enc AAAA").contains(&"command".to_string()));
        assert!(string_tags("/etc/passwd").contains(&"path".to_string()));
        assert!(string_tags("plain message").is_empty());
        assert!(!looks_like_ipv4("999.1.2.3"));
        assert!(!looks_like_ipv4("<assemblyIdentity version=\"6.0.0.0\" />"));
        assert!(!looks_like_ipv4("mscorlib, Version=4.0.0.0, Culture=neutral"));
        assert!(looks_like_ipv4("version=6.0.0.0 server=10.0.0.1"));
        assert!(!string_tags("<?xml version='1.0'?><a v='1.2.3.4'/>").contains(&"ip".to_string()));
        assert!(!looks_like_ipv4("1.2.3"));
    }

    #[test]
    fn classifies_known_apis() {
        assert_eq!(rule_for_api("__imp_CreateRemoteThread@12").map(|r| r.category), Some("Process injection"));
        assert_eq!(rule_for_api("RegSetValueExW").map(|r| r.severity), Some("high"));
        assert_eq!(rule_for_api("GetProcAddress").map(|r| r.severity), Some("info"));
        assert!(rule_for_api("strlen").is_none());
    }

    #[test]
    fn resume_thread_alone_is_not_process_injection() {
        let mut bin = Binary::load("t", crate::facts::tests::thunked("ResumeThread")).unwrap();
        bin.analyze();
        let rep = build(&bin);
        assert!(
            rep.capabilities.iter().all(|c| c.category != "Process injection"),
            "ResumeThread alone must not trigger Process injection: {:?}",
            rep.capabilities
        );
    }

    #[test]
    fn triage_runs_on_current_test_binary() {
        let exe = ["C:/Windows/System32/notepad.exe", "/bin/gzip", "/bin/ls"]
            .iter()
            .map(std::path::PathBuf::from)
            .find(|p| p.is_file())
            .unwrap_or_else(|| std::env::current_exe().unwrap());
        let mut bin = Binary::load("sample", std::fs::read(exe).unwrap()).unwrap();
        bin.analyze();
        let rep = build(&bin);
        assert!(rep.functions.total > 0);
        assert_eq!(rep.functions.total, rep.functions.user + rep.functions.library + rep.functions.thunks);
        assert!(matches!(rep.packer.level.as_str(), "clean" | "review" | "likely_packed"));
        assert!(!rep.toolchain.language.is_empty());
        // The one-pass map says the same as asking function by function.
        let all = bin.callees_by_function();
        for f in bin.functions() {
            let key = |v: &[crate::tools::Callee]| v.iter().map(|c| (c.address, c.count, c.is_import, c.name.clone())).collect::<Vec<_>>();
            assert_eq!(key(&bin.callees(f.address)), all.get(&f.address).map(|v| key(v)).unwrap_or_default(), "{:#x}", f.address);
        }
    }
}
