//! Detected libraries, CycloneDX 1.5 SBOM, evidence-backed Program Verdict, call-graph
//! structure map, and bilingual (`en` / `uk`) Markdown report. Pure Rust, no I/O.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::evidence::{Evidence, EvidenceKind};
use crate::model::Format;
use crate::Binary;

/// A dependency or module identified from Go build info, Rust crate paths, or SONAME imports.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedLibrary {
    pub name: String,
    pub version: Option<String>,
    pub ecosystem: String,
    pub purl: Option<String>,
    pub source: String,
}

/// One notable capability or indicator supporting a [`ProgramVerdict`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerdictItem {
    pub label: String,
    pub severity: String,
    pub evidence: Vec<Evidence>,
}

/// Structured, evidence-backed summary of what a program appears to be for and what stands out.
/// Never outputs a bare "safe" or "malicious" claim.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgramVerdict {
    pub role: String,
    pub summary: String,
    pub evidence: Vec<Evidence>,
    pub notable: Vec<VerdictItem>,
    pub caveat: String,
}

/// A node in the exported program structure map.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructureNode {
    pub address: u64,
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub callers: usize,
    pub callees: usize,
}

/// A directed edge between two functions or an import.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructureEdge {
    pub from: u64,
    pub from_name: String,
    pub to: u64,
    pub to_name: String,
    pub to_import: bool,
}

/// Call-graph structure map with a ready-to-paste Mermaid diagram.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructureMap {
    pub entry: u64,
    pub nodes: Vec<StructureNode>,
    pub edges: Vec<StructureEdge>,
    pub mermaid: String,
}

const MAX_NODES: usize = 60;
const MAX_EDGES: usize = 120;
const MAX_LIBS: usize = 200;

fn safe_id(va: u64) -> String {
    format!("f_{va:x}")
}

fn safe_label(s: &str) -> String {
    s.chars()
        .take(48)
        .map(|c| match c {
            '"' | '[' | ']' | '(' | ')' | '\n' | '\r' => ' ',
            _ => c,
        })
        .collect()
}

/// Splits a Rust crate folder name like `serde_json-1.0.132` into `("serde_json", "1.0.132")`.
fn split_crate_version(seg: &str) -> Option<(String, String)> {
    let idx = seg.rfind('-')?;
    let (name, ver) = seg.split_at(idx);
    let ver = &ver[1..];
    if name.len() >= 2
        && ver.starts_with(|c: char| c.is_ascii_digit())
        && ver.contains('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && ver.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'+')
    {
        Some((name.to_string(), ver.to_string()))
    } else {
        None
    }
}

/// Extracts a version from SONAMEs like `libssl.so.3` or `libz.so.1.2.13`.
fn parse_soname_version(lib: &str) -> Option<(String, String)> {
    let (base, ver) = lib.split_once(".so.")?;
    if !base.is_empty() && ver.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        Some((base.to_string(), ver.to_string()))
    } else {
        None
    }
}

/// Parses a leading semver-like token (`1.2.3`, `3.0.2`, `1.2.13-rc1`) without regex.
fn parse_leading_version(s: &str) -> Option<String> {
    let trimmed = s.trim_start();
    let end = trimmed.find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')).unwrap_or(trimmed.len());
    let cand = trimmed[..end].trim_end_matches('.');
    if cand.len() >= 3 && cand.starts_with(|c: char| c.is_ascii_digit()) && cand.contains('.') && cand.len() <= 32 {
        Some(cand.to_string())
    } else {
        None
    }
}

/// Extracts well-known embedded C/C++ library version banners mapped to OSV `OSS-Fuzz` package names.
fn detect_version_banner(raw: &str) -> Option<(&'static str, String)> {
    if let Some(pos) = raw.find("OpenSSL ") {
        if let Some(ver) = parse_leading_version(&raw[pos + "OpenSSL ".len()..]) {
            return Some(("openssl", ver));
        }
    }
    if let Some(pos) = raw.find("libcurl/") {
        if let Some(ver) = parse_leading_version(&raw[pos + "libcurl/".len()..]) {
            return Some(("curl", ver));
        }
    }
    if let Some(pos) = raw.find("SQLite version ") {
        if let Some(ver) = parse_leading_version(&raw[pos + "SQLite version ".len()..]) {
            if ver.starts_with("3.") {
                return Some(("sqlite3", ver));
            }
        }
    }
    if let Some(pos) = raw.find("libpng version ") {
        if let Some(ver) = parse_leading_version(&raw[pos + "libpng version ".len()..]) {
            return Some(("libpng", ver));
        }
    }
    if let Some(pos) = raw.find("zlib ") {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("deflate") || lower.contains("inflate") || lower.contains("zlib version") || lower.contains("copyright") {
            if let Some(ver) = parse_leading_version(&raw[pos + "zlib ".len()..]) {
                return Some(("zlib", ver));
            }
        }
    }
    None
}

impl Binary {
    /// Identifies libraries and versions from Go build info, Rust registry paths in strings,
    /// and imported DLL/SO/dylib modules.
    pub fn detected_libraries(&self) -> Vec<DetectedLibrary> {
        let mut out: Vec<DetectedLibrary> = Vec::new();
        let mut seen: BTreeSet<(String, String, Option<String>)> = BTreeSet::new();
        let mut push = |lib: DetectedLibrary| {
            if out.len() >= MAX_LIBS {
                return;
            }
            if seen.insert((lib.ecosystem.clone(), lib.name.to_ascii_lowercase(), lib.version.clone())) {
                out.push(lib);
            }
        };

        // 1. Go modules from build info.
        let parts = self.parts();
        for m in &parts.go_modules {
            let ver = (!m.version.is_empty() && m.version != "(devel)").then(|| m.version.clone());
            let purl = ver.as_ref().map(|v| format!("pkg:golang/{}@{}", m.path, v));
            push(DetectedLibrary { name: m.path.clone(), version: ver, ecosystem: "Go".into(), purl, source: "go.buildinfo".into() });
        }

        // 2. Rust crates inferred from embedded cargo registry paths.
        for s in self.strings() {
            let val = s.value.replace('\\', "/");
            for marker in ["cargo/registry/src/", "crates.io-"] {
                let mut rest = val.as_str();
                while let Some(pos) = rest.find(marker) {
                    let after = &rest[pos + marker.len()..];
                    rest = after;
                    let mut segs = after.split('/').filter(|x| !x.is_empty());
                    // `cargo/registry/src/<index>/<crate-ver>/...` vs `crates.io-<hash>/<crate-ver>/...`
                    let candidate = if marker.starts_with("cargo/") { segs.nth(1) } else { segs.next() };
                    if let Some((name, ver)) = candidate.and_then(split_crate_version) {
                        let purl = format!("pkg:cargo/{name}@{ver}");
                        push(DetectedLibrary {
                            name,
                            version: Some(ver),
                            ecosystem: "crates.io".into(),
                            purl: Some(purl),
                            source: "string_path".into(),
                        });
                    }
                }
            }
        }

        // 2b. Embedded C/C++ library version banners mapped to OSV OSS-Fuzz coordinates.
        for s in self.strings() {
            if let Some((pkg, ver)) = detect_version_banner(&s.value) {
                push(DetectedLibrary {
                    name: pkg.into(),
                    version: Some(ver),
                    ecosystem: "OSS-Fuzz".into(),
                    purl: None,
                    source: "version-string".into(),
                });
            }
        }

        // 3. Imported native modules (PE DLLs, ELF SONAMEs, Mach-O dylibs).
        for lib in &self.info().libraries {
            let cleaned = lib.rsplit('/').next().unwrap_or(lib).trim();
            if cleaned.is_empty() {
                continue;
            }
            if let Some((base, ver)) = parse_soname_version(cleaned) {
                push(DetectedLibrary {
                    name: base,
                    version: Some(ver),
                    ecosystem: "native".into(),
                    purl: None,
                    source: "import_soname".into(),
                });
            } else {
                let name = cleaned.strip_suffix(".dll").or_else(|| cleaned.strip_suffix(".DLL")).unwrap_or(cleaned).to_string();
                push(DetectedLibrary { name, version: None, ecosystem: "native".into(), purl: None, source: "import".into() });
            }
        }

        out
    }

    /// Exports a CycloneDX 1.5 JSON Software Bill of Materials (SBOM) for this binary.
    pub fn sbom(&self) -> Value {
        let info = self.info();
        let triage = self.triage();
        let parts = self.parts();
        let libs = self.detected_libraries();

        let components: Vec<Value> = libs
            .iter()
            .map(|l| {
                let mut obj = json!({
                    "type": "library",
                    "name": l.name,
                    "properties": [
                        { "name": "terrako:ecosystem", "value": l.ecosystem },
                        { "name": "terrako:source", "value": l.source }
                    ]
                });
                if let Some(v) = &l.version {
                    obj["version"] = json!(v);
                }
                if let Some(p) = &l.purl {
                    obj["purl"] = json!(p);
                }
                obj
            })
            .collect();

        let mut props = vec![
            json!({ "name": "terrako:format", "value": format!("{:?}", info.format) }),
            json!({ "name": "terrako:arch", "value": format!("{:?}", info.arch) }),
            json!({ "name": "terrako:bits", "value": info.bits.to_string() }),
            json!({ "name": "terrako:language", "value": triage.toolchain.language }),
        ];
        if let Some(c) = &triage.toolchain.compiler {
            props.push(json!({ "name": "terrako:compiler", "value": c }));
        }

        let mut main_comp = json!({
            "type": "application",
            "name": info.file_name,
            "hashes": [
                { "alg": "SHA-256", "content": info.hashes.sha256 }
            ],
            "properties": props
        });
        if let Some(v) = parts.file_version.or(parts.product_version) {
            main_comp["version"] = json!(v);
        }

        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "tools": [
                    { "vendor": "Altumptic", "name": "Terrako", "version": env!("CARGO_PKG_VERSION") }
                ],
                "component": main_comp
            },
            "components": components
        })
    }

    /// Synthesises an evidence-backed verdict describing the likely program role and what
    /// stands out for manual review. Never outputs a bare "safe" or "malicious" label.
    pub fn verdict(&self, lang: &str) -> ProgramVerdict {
        let uk = lang.eq_ignore_ascii_case("uk");
        let info = self.info();
        let triage = self.triage();
        let weak = self.weaknesses();
        let parts = self.parts();

        let libs_lc: Vec<String> = info.libraries.iter().map(|l| l.to_ascii_lowercase()).collect();
        let has_lib = |pat: &str| libs_lc.iter().any(|l| l.contains(pat));
        let has_import = |pat: &str| info.imports.iter().any(|i| i.name.to_ascii_lowercase().contains(pat));
        let has_cap = |pat: &str| triage.capabilities.iter().any(|c| c.category.to_ascii_lowercase().contains(pat));

        let is_gui =
            has_lib("user32") || has_lib("gdi32") || has_lib("comctl32") || has_lib("appkit") || has_lib("libgtk") || has_lib("libqt");
        let is_service = has_import("startservicectrldispatcher") || has_import("registerservicectrlhandler") || has_import("sd_notify");
        let is_net = has_cap("network") || has_lib("ws2_32") || has_lib("wininet") || has_lib("winhttp") || has_lib("libcurl");
        let is_dll = info.kind.to_ascii_lowercase().contains("shared")
            || info.kind.to_ascii_lowercase().contains("library")
            || info.file_name.to_ascii_lowercase().ends_with(".dll")
            || info.file_name.to_ascii_lowercase().ends_with(".so");

        let (role, mut evidence) = if info.format == Format::Raw {
            (
                if uk { "Прошивка або сирий образ пам'яті" } else { "Firmware or raw binary image" }.to_string(),
                vec![Evidence::at_address(EvidenceKind::Header, info.entry, &info.kind)],
            )
        } else if is_dll {
            (
                if uk { "Спільна бібліотека (DLL / SO / dylib)" } else { "Shared library (DLL / SO / dylib)" }.to_string(),
                vec![Evidence::at_address(EvidenceKind::Header, info.entry, &info.kind)],
            )
        } else if is_service {
            (
                if uk { "Фонова служба або демон" } else { "Background service or daemon" }.to_string(),
                vec![Evidence::at_address(EvidenceKind::Header, info.entry, "Service dispatcher import")],
            )
        } else if is_gui {
            (
                if uk { "Графічний застосунок (GUI)" } else { "Graphical application (GUI)" }.to_string(),
                vec![Evidence::at_address(EvidenceKind::Header, info.entry, "UI library import")],
            )
        } else if is_net {
            (
                if uk { "Мережева утиліта або клієнт/сервер" } else { "Network utility or client/server" }.to_string(),
                vec![Evidence::at_address(EvidenceKind::Header, info.entry, "Network API imports")],
            )
        } else {
            (
                if uk { "Консольний виконуваний файл (CLI)" } else { "Console executable (CLI)" }.to_string(),
                vec![Evidence::at_address(EvidenceKind::Header, info.entry, &info.kind)],
            )
        };

        if let Some(m) = &parts.manifest {
            if let Some(lvl) = &m.level {
                evidence.push(Evidence::at_offset(EvidenceKind::Resource, m.offset, &format!("manifest level={lvl}")));
            }
        }

        let mut notable: Vec<VerdictItem> = Vec::new();
        for c in &triage.capabilities {
            if c.severity == "high" || c.severity == "medium" {
                let ev: Vec<Evidence> = c
                    .matches
                    .iter()
                    .take(4)
                    .map(|m| m.evidence.first().cloned().unwrap_or_else(|| Evidence::at_address(EvidenceKind::Import, m.address, &m.name)))
                    .collect();
                notable.push(VerdictItem { label: c.category.clone(), severity: c.severity.clone(), evidence: ev });
            }
        }
        for f in &weak.findings {
            if f.severity == crate::weaknesses::WeaknessSeverity::High {
                notable.push(VerdictItem {
                    label: f.title.clone(),
                    severity: "high".into(),
                    evidence: f.evidence.iter().take(3).cloned().collect(),
                });
            }
        }
        if triage.packer.level != "clean" {
            notable.push(VerdictItem {
                label: if uk {
                    format!("Ознаки пакувальника: {}", triage.packer.summary)
                } else {
                    format!("Packer note: {}", triage.packer.summary)
                },
                severity: "medium".into(),
                evidence: vec![Evidence::at_address(EvidenceKind::Header, info.entry, &triage.packer.level)],
            });
        }

        let tc = if triage.toolchain.language.is_empty() { "—".to_string() } else { triage.toolchain.language.clone() };
        let summary = if uk {
            format!(
                "За заголовками та імпортами файл виглядає як «{role}» ({tc}, {} функцій, {} помітних ознак). Кожна ознака посилається на адресу для перевірки.",
                triage.functions.total,
                notable.len()
            )
        } else {
            format!(
                "Based on headers and imports, this file looks like a {role} ({tc}, {} functions, {} notable indicators). Every indicator links to an address for manual review.",
                triage.functions.total,
                notable.len()
            )
        };
        let caveat = if uk {
            "Це автоматичний висновок із доказами, а не гарантія безпечності чи шкідливості. Перевірте наведені адреси вручну."
        } else {
            "This is an evidence-backed assessment, not a guarantee of safety or malice. Review the cited addresses manually."
        }
        .to_string();

        ProgramVerdict { role, summary, evidence, notable, caveat }
    }

    /// Builds a compact call-graph structure map (user functions and their import/call edges)
    /// plus a Mermaid `flowchart LR` diagram for export.
    pub fn structure_map(&self) -> StructureMap {
        let info = self.info();
        let funcs = self.functions();
        let mut by_addr: BTreeMap<u64, &crate::model::FunctionSummary> = BTreeMap::new();
        for f in &funcs {
            if !f.library {
                by_addr.insert(f.address, f);
            }
        }

        let mut edges = Vec::new();
        let mut used = BTreeSet::new();
        let mut out_count: BTreeMap<u64, usize> = BTreeMap::new();
        let mut in_count: BTreeMap<u64, usize> = BTreeMap::new();

        for (&va, f) in &by_addr {
            if edges.len() >= MAX_EDGES {
                break;
            }
            for c in self.callees(va) {
                if edges.len() >= MAX_EDGES {
                    break;
                }
                if !c.is_import && !by_addr.contains_key(&c.address) {
                    continue;
                }
                *out_count.entry(va).or_default() += 1;
                *in_count.entry(c.address).or_default() += 1;
                used.insert(va);
                used.insert(c.address);
                edges.push(StructureEdge { from: va, from_name: f.name.clone(), to: c.address, to_name: c.name, to_import: c.is_import });
            }
        }

        let mut nodes: Vec<StructureNode> = by_addr
            .values()
            .filter(|f| used.contains(&f.address) || f.address == info.entry)
            .take(MAX_NODES)
            .map(|f| StructureNode {
                address: f.address,
                name: f.name.clone(),
                kind: if f.address == info.entry { "entry".into() } else { "function".into() },
                size: f.size,
                callers: *in_count.get(&f.address).unwrap_or(&0),
                callees: *out_count.get(&f.address).unwrap_or(&0),
            })
            .collect();

        // Include referenced imports as external nodes.
        let mut seen_imports = BTreeSet::new();
        for e in &edges {
            if e.to_import && seen_imports.insert(e.to) && nodes.len() < MAX_NODES + 40 {
                nodes.push(StructureNode {
                    address: e.to,
                    name: e.to_name.clone(),
                    kind: "import".into(),
                    size: 0,
                    callers: *in_count.get(&e.to).unwrap_or(&0),
                    callees: 0,
                });
            }
        }

        let mut mermaid = String::from("flowchart LR\n");
        let node_set: BTreeSet<u64> = nodes.iter().map(|n| n.address).collect();
        for n in &nodes {
            let lbl = safe_label(&n.name);
            if n.kind == "import" {
                mermaid.push_str(&format!("  {}([\"{lbl}\"])\n", safe_id(n.address)));
            } else {
                mermaid.push_str(&format!("  {}[\"{lbl}\"]\n", safe_id(n.address)));
            }
        }
        for e in &edges {
            if node_set.contains(&e.from) && node_set.contains(&e.to) {
                mermaid.push_str(&format!("  {} --> {}\n", safe_id(e.from), safe_id(e.to)));
            }
        }

        StructureMap { entry: info.entry, nodes, edges, mermaid }
    }

    /// Generates an evidence-backed Markdown report in English (`"en"`) or Ukrainian (`"uk"`).
    pub fn report(&self, lang: &str) -> String {
        let uk = lang.eq_ignore_ascii_case("uk");
        let info = self.info();
        let triage = self.triage();
        let weak = self.weaknesses();
        let map = self.structure_map();
        let verdict = self.verdict(lang);
        let libs = self.detected_libraries();

        let mut out = String::new();
        let tc = match (triage.toolchain.language.as_str(), triage.toolchain.compiler.as_deref()) {
            (l, Some(c)) if !l.is_empty() && !c.is_empty() => format!("{l} ({c})"),
            (l, _) if !l.is_empty() => l.to_string(),
            (_, Some(c)) if !c.is_empty() => c.to_string(),
            _ => String::from("—"),
        };
        if uk {
            out.push_str(&format!("# Звіт аналізу: {}\n\n", info.file_name));
            out.push_str(&format!("- **SHA-256:** `{}`\n", info.hashes.sha256));
            out.push_str(&format!("- **Формат / Архітектура:** `{:?}` / `{:?}` ({}-bit)\n", info.format, info.arch, info.bits));
            out.push_str(&format!("- **Точка входу:** `{:#x}`\n", info.entry));
            out.push_str(&format!("- **Інструментарій:** {tc}\n"));
            out.push_str(&format!("- **Пакувальник:** {} (`{}`)\n\n", triage.packer.summary, triage.packer.level));
            out.push_str(&format!("## Висновок\n\n- **Роль:** {}\n- {}\n- _{}_\n\n", verdict.role, verdict.summary, verdict.caveat));
        } else {
            out.push_str(&format!("# Analysis Report: {}\n\n", info.file_name));
            out.push_str(&format!("- **SHA-256:** `{}`\n", info.hashes.sha256));
            out.push_str(&format!("- **Format / Architecture:** `{:?}` / `{:?}` ({}-bit)\n", info.format, info.arch, info.bits));
            out.push_str(&format!("- **Entry point:** `{:#x}`\n", info.entry));
            out.push_str(&format!("- **Toolchain:** {tc}\n"));
            out.push_str(&format!("- **Packer check:** {} (`{}`)\n\n", triage.packer.summary, triage.packer.level));
            out.push_str(&format!("## Verdict\n\n- **Role:** {}\n- {}\n- _{}_\n\n", verdict.role, verdict.summary, verdict.caveat));
        }

        if !libs.is_empty() {
            out.push_str(if uk { "## Виявлені бібліотеки (SBOM)\n\n" } else { "## Detected Libraries (SBOM)\n\n" });
            for l in libs.iter().take(40) {
                let v = l.version.as_deref().unwrap_or("—");
                out.push_str(&format!("- `{}` (`{v}`, {}, {})\n", l.name, l.ecosystem, l.source));
            }
            out.push('\n');
        }

        out.push_str(if uk { "## Можливості (з доказами)\n\n" } else { "## Capabilities (with evidence)\n\n" });
        if triage.capabilities.is_empty() {
            out.push_str(if uk {
                "Підозрілих кластерів API не виявлено.\n\n"
            } else {
                "No suspicious API clusters detected.\n\n"
            });
        } else {
            for c in &triage.capabilities {
                out.push_str(&format!("### {} ({})\n", c.category, c.severity));
                for m in &c.matches {
                    let addr = m.evidence.first().and_then(|e| e.address).unwrap_or(m.address);
                    out.push_str(&format!("- `{}` ({}) — `{addr:#x}` ({} callers)\n", m.name, m.library, m.callers));
                }
                out.push('\n');
            }
        }

        out.push_str(if uk { "## Вразливості та захисти\n\n" } else { "## Weaknesses & Protections\n\n" });
        if weak.findings.is_empty() {
            out.push_str(if uk { "Критичних знахідок не виявлено.\n\n" } else { "No findings.\n\n" });
        } else {
            for f in &weak.findings {
                let addr = f.evidence.first().and_then(|e| e.address).unwrap_or(info.entry);
                out.push_str(&format!("- **[{:?}] {}** (`{addr:#x}`): {}\n", f.severity, f.title, f.reason));
            }
            out.push('\n');
        }

        out.push_str(if uk { "## Схема роботи\n\n" } else { "## Structure & Flow\n\n" });
        out.push_str("```mermaid\n");
        out.push_str(&map.mermaid);
        out.push_str("```\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::testpe::TestPe;

    #[test]
    fn generates_bilingual_report_verdict_and_sbom() {
        let mut pe_cfg = TestPe { code: true, ..Default::default() };
        let marker = b"cargo/registry/src/index.crates.io-6f17d22bba15001f/serde_json-1.0.132/src/lib.rs\0";
        pe_cfg.data[0x1a0..0x1a0 + marker.len()].copy_from_slice(marker);
        let mut bin = Binary::load("sample.exe", pe_cfg.build()).expect("parse pe");
        bin.analyze();

        let en = bin.report("en");
        assert!(en.contains("# Analysis Report: sample.exe"));
        assert!(en.contains("## Verdict"));
        assert!(en.contains("```mermaid\nflowchart LR"));

        let uk = bin.report("uk");
        assert!(uk.contains("# Звіт аналізу: sample.exe"));
        assert!(uk.contains("## Висновок"));
        assert!(uk.contains("## Схема роботи"));

        let libs = bin.detected_libraries();
        assert!(libs.iter().any(|l| l.name == "serde_json" && l.version.as_deref() == Some("1.0.132") && l.ecosystem == "crates.io"));

        let sbom = bin.sbom();
        assert_eq!(sbom["bomFormat"], "CycloneDX");
        assert_eq!(sbom["specVersion"], "1.5");
        assert!(sbom["components"].as_array().unwrap().iter().any(|c| c["name"] == "serde_json"));
    }

    #[test]
    fn detects_embedded_openssl_version_banner() {
        let mut pe_cfg = TestPe { code: true, ..Default::default() };
        let banner = b"OpenSSL 3.0.2 15 Mar 2022\0";
        pe_cfg.data[0x1a0..0x1a0 + banner.len()].copy_from_slice(banner);
        let mut bin = Binary::load("tls.exe", pe_cfg.build()).expect("parse pe");
        bin.analyze();
        let libs = bin.detected_libraries();
        assert!(
            libs.iter().any(|l| l.name == "openssl"
                && l.version.as_deref() == Some("3.0.2")
                && l.ecosystem == "OSS-Fuzz"
                && l.source == "version-string"),
            "{libs:?}"
        );
    }
}
