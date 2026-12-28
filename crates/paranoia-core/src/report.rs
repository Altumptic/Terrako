//! Program structure map and bilingual (`en` / `uk`) Markdown report backed by addresses
//! and [`Evidence`]. Pure Rust, no I/O.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::Binary;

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

impl Binary {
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
        } else {
            out.push_str(&format!("# Analysis Report: {}\n\n", info.file_name));
            out.push_str(&format!("- **SHA-256:** `{}`\n", info.hashes.sha256));
            out.push_str(&format!("- **Format / Architecture:** `{:?}` / `{:?}` ({}-bit)\n", info.format, info.arch, info.bits));
            out.push_str(&format!("- **Entry point:** `{:#x}`\n", info.entry));
            out.push_str(&format!("- **Toolchain:** {tc}\n"));
            out.push_str(&format!("- **Packer check:** {} (`{}`)\n\n", triage.packer.summary, triage.packer.level));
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
    fn generates_bilingual_report_and_mermaid_map() {
        let pe = TestPe { code: true, ..Default::default() }.build();
        let mut bin = Binary::load("sample.exe", pe).expect("parse pe");
        bin.analyze();

        let en = bin.report("en");
        assert!(en.contains("# Analysis Report: sample.exe"));
        assert!(en.contains("```mermaid\nflowchart LR"));

        let uk = bin.report("uk");
        assert!(uk.contains("# Звіт аналізу: sample.exe"));
        assert!(uk.contains("## Схема роботи"));
    }
}
