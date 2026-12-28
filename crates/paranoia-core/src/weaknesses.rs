//! Dangerous code patterns and missing binary protections, each backed by an address and
//! [`Evidence`]. Pure Rust, no I/O, safe on hostile inputs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::evidence::{Evidence, EvidenceKind};
use crate::facts::{api_family, normalize_api, Facts};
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

struct ApiRule {
    id: &'static str,
    category: WeaknessCategory,
    severity: WeaknessSeverity,
    title: &'static str,
    reason: &'static str,
    names: &'static [&'static str],
}

const API_RULES: &[ApiRule] = &[
    ApiRule {
        id: "unbounded-copy",
        category: WeaknessCategory::MemoryCopy,
        severity: WeaknessSeverity::High,
        title: "Unbounded string or buffer copy",
        reason: "Copies without a destination size bound; if the source is attacker-controlled, this overflows the buffer.",
        names: &["strcpy", "wcscpy", "strcat", "wcscat", "gets", "_getws", "sprintf", "vsprintf", "swprintf", "lstrcpy", "lstrcat"],
    },
    ApiRule {
        id: "command-exec",
        category: WeaknessCategory::CommandExecution,
        severity: WeaknessSeverity::High,
        title: "Shell or process execution",
        reason: "Spawns an external command or shell; untrusted arguments lead to command injection.",
        names: &[
            "system",
            "_wsystem",
            "popen",
            "_popen",
            "_wpopen",
            "WinExec",
            "ShellExecute",
            "ShellExecuteEx",
            "CreateProcess",
            "execve",
            "execl",
        ],
    },
    ApiRule {
        id: "process-injection",
        category: WeaknessCategory::ProcessInjection,
        severity: WeaknessSeverity::High,
        title: "Remote process memory or thread API",
        reason: "Allocates, writes or starts execution in another process; review target handle origin.",
        names: &["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtWriteVirtualMemory", "QueueUserAPC"],
    },
    ApiRule {
        id: "dynamic-load",
        category: WeaknessCategory::DynamicLoad,
        severity: WeaknessSeverity::Medium,
        title: "Dynamic library loading",
        reason: "Loads a module at runtime; relative names or untrusted paths risk DLL/SO hijacking.",
        names: &["LoadLibrary", "LoadLibraryEx", "dlopen"],
    },
    ApiRule {
        id: "weak-crypto",
        category: WeaknessCategory::WeakCrypto,
        severity: WeaknessSeverity::Medium,
        title: "Weak hash or predictable PRNG",
        reason: "MD5/SHA-1 or libc rand() are unsuitable for security-sensitive tokens or integrity checks.",
        names: &["MD5Init", "MD5_Init", "SHA1_Init", "rand", "srand", "RtlRandom", "RtlRandomEx"],
    },
    ApiRule {
        id: "insecure-temp",
        category: WeaknessCategory::InsecureTemp,
        severity: WeaknessSeverity::Low,
        title: "Predictable temporary file name",
        reason: "Generates a temporary path before opening it, creating a race condition (TOCTOU).",
        names: &["tmpnam", "_tmpnam", "tempnam", "_tempnam", "mktemp", "_mktemp", "GetTempFileName"],
    },
];

const MAX_EVIDENCE: usize = 16;

fn match_rule(api: &str) -> Option<&'static ApiRule> {
    let norm = normalize_api(api);
    let fam = api_family(api);
    API_RULES.iter().find(|r| r.names.iter().any(|&n| n.eq_ignore_ascii_case(norm) || n.eq_ignore_ascii_case(fam)))
}

impl Binary {
    /// Finds dangerous API call sites and missing binary hardening mitigations, each with
    /// concrete [`Evidence`].
    pub fn weaknesses(&self) -> WeaknessReport {
        let facts = Facts::build(self);
        let mut by_rule: BTreeMap<&'static str, (&'static ApiRule, Vec<Evidence>)> = BTreeMap::new();

        for (&fn_va, fn_facts) in &facts.functions {
            for u in &fn_facts.apis {
                let Some(rule) = match_rule(&u.api) else { continue };
                let entry = by_rule.entry(rule.id).or_insert_with(|| (rule, Vec::new()));
                if entry.1.len() < MAX_EVIDENCE {
                    let label = if u.module.is_empty() { u.api.clone() } else { format!("{}!{}", u.module, u.api) };
                    let ev = Evidence::at_address(EvidenceKind::Call, u.site, &label).in_function(fn_va, &fn_facts.name);
                    if !entry.1.contains(&ev) {
                        entry.1.push(ev);
                    }
                }
            }
        }

        let mut findings: Vec<WeaknessFinding> = by_rule
            .into_values()
            .map(|(rule, evidence)| WeaknessFinding {
                id: rule.id.to_string(),
                category: rule.category,
                severity: rule.severity,
                title: rule.title.to_string(),
                reason: rule.reason.to_string(),
                evidence,
            })
            .collect();

        // Check missing binary protections reported by the loader.
        let info = self.info();
        for m in &info.mitigations {
            if !m.enabled && !matches!(m.name.as_str(), "Stripped" | "Encrypted") {
                findings.push(WeaknessFinding {
                    id: format!("no-{}", m.name.to_ascii_lowercase().replace(' ', "-")),
                    category: WeaknessCategory::MissingProtection,
                    severity: if matches!(m.name.as_str(), "ASLR" | "DEP" | "NX" | "Stack Canary") {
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
    use crate::loader::testpe::TestPe;

    #[test]
    fn matches_dangerous_and_safe_apis() {
        let strcpy = match_rule("strcpy").expect("strcpy rule");
        assert_eq!(strcpy.id, "unbounded-copy");
        assert_eq!(strcpy.severity, WeaknessSeverity::High);

        let shell = match_rule("ShellExecuteW").expect("ShellExecuteW rule");
        assert_eq!(shell.id, "command-exec");

        assert!(match_rule("GetTickCount").is_none());
        assert!(match_rule("strncpy").is_none());
    }

    #[test]
    fn reports_missing_protections_on_synthetic_pe() {
        let pe = TestPe { code: true, ..Default::default() }.build();
        let mut bin = Binary::load("unhardened.exe", pe).expect("parse pe");
        bin.analyze();
        let rep = bin.weaknesses();
        assert!(rep.findings.iter().any(|f| f.category == WeaknessCategory::MissingProtection));
    }
}
