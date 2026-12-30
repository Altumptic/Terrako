//! One pass over the analysis that says, for every function, which imports it uses (directly or
//! through an import stub) and which strings it refers to, each with the address of the use.

use std::collections::{BTreeMap, HashMap};

use crate::model::XrefKind;
use crate::Binary;

/// Most uses of imports and strings kept for one function.
const MAX_APIS: usize = 1024;
const MAX_STRINGS: usize = 64;

/// The name an import is matched by: without the `j_` of a stub, `__imp_`, stdcall `@N` or a
/// glibc version (`@@GLIBC_2.2.5`).
pub(crate) fn normalize_api(name: &str) -> &str {
    let name = name.strip_prefix("j_").unwrap_or(name);
    crate::analysis::strip_decoration(name)
}

/// The Windows ANSI and wide forms of a function (`CreateFileA` / `CreateFileW`) as one name.
pub(crate) fn api_family(name: &str) -> &str {
    let name = normalize_api(name);
    match name.strip_suffix(['A', 'W']) {
        Some(stem) if stem.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') => stem,
        _ => name,
    }
}

/// One use of an import by a function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ApiUse {
    /// The normalised import name.
    pub api: String,
    pub module: String,
    /// The instruction that calls, jumps to or takes the address of the import or its stub.
    pub site: u64,
    pub slot: u64,
}

#[derive(Debug, Default)]
pub(crate) struct FnFacts {
    pub name: String,
    pub apis: Vec<ApiUse>,
    /// `(string address, referring instruction)`.
    pub strings: Vec<(u64, u64)>,
}

/// Facts by function start. Import stubs have none of their own: their callers use the import.
#[derive(Debug, Default)]
pub(crate) struct Facts {
    pub functions: BTreeMap<u64, FnFacts>,
}

impl Facts {
    pub(crate) fn build(bin: &Binary) -> Facts {
        let Some(a) = &bin.analysis else { return Facts::default() };
        // What an address stands for: an import slot, or a stub that jumps through one.
        let mut slot_of: HashMap<u64, u64> = bin.import_slots.keys().map(|&s| (s, s)).collect();
        for f in &a.functions {
            if let Some(slot) = f.thunk_slot.filter(|s| bin.import_slots.contains_key(s)) {
                slot_of.insert(f.address, slot);
            }
        }
        let mut uses: Vec<(u64, u64)> = Vec::new();
        let mut strings: Vec<(u64, u64)> = Vec::new();
        for (target, refs) in &a.xrefs {
            if let Some(&slot) = slot_of.get(target) {
                uses.extend(refs.iter().map(|r| (r.from, slot)));
            }
            if bin.string_by_va.contains_key(target) {
                strings.extend(refs.iter().filter(|r| r.kind == XrefKind::Data).map(|r| (r.from, *target)));
            }
        }
        uses.sort_unstable();
        strings.sort_unstable();

        let mut functions = BTreeMap::new();
        for f in a.functions.iter().filter(|f| f.thunk_slot.is_none()) {
            // Blocks may overlap: each reference counts once per function.
            let within = |list: &[(u64, u64)]| {
                let mut found: Vec<(u64, u64)> = Vec::new();
                for b in &f.blocks {
                    let start = list.partition_point(|(from, _)| *from < b.start);
                    found.extend(list[start..].iter().take_while(|(from, _)| *from < b.end).copied());
                }
                found.sort_unstable();
                found.dedup();
                found
            };
            let apis = within(&uses);
            let refs = within(&strings);
            if apis.is_empty() && refs.is_empty() {
                continue;
            }
            let apis = apis
                .into_iter()
                .take(MAX_APIS)
                .filter_map(|(site, slot)| {
                    let import = &bin.info.imports[*bin.import_slots.get(&slot)?];
                    Some(ApiUse { api: normalize_api(&import.name).to_string(), module: import.library.clone(), site, slot })
                })
                .collect();
            let strings = refs.into_iter().take(MAX_STRINGS).map(|(from, string)| (string, from)).collect();
            functions.insert(f.address, FnFacts { name: bin.function_name(f), apis, strings });
        }
        Facts { functions }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::loader::testpe::{put32, TestPe, SECTION_RVA};

    const BASE: u64 = 0x1_4000_1000;
    const SLOT: u64 = BASE + 0x160;

    /// `main` calls a stub and another function; that one calls the stub and the slot directly.
    pub(crate) fn thunked(import: &str) -> Vec<u8> {
        let mut pe = TestPe { code: true, entry: SECTION_RVA, ..TestPe::default() };
        let code = |at: u64, text: &str| crate::asm_x86::assemble(text, BASE + at, 64).unwrap();
        let mut put = |at: u64, text: &str| {
            let mut offset = at as usize;
            for line in text.split(';') {
                let bytes = code(offset as u64, line.trim());
                pe.data[offset..offset + bytes.len()].copy_from_slice(&bytes);
                offset += bytes.len();
            }
        };
        put(0x00, &format!("call {:#x}; call {:#x}; ret", BASE + 0x20, BASE + 0x40));
        put(0x20, &format!("jmp qword ptr [rip+{SLOT:#x}]"));
        put(0x40, &format!("call {:#x}; call qword ptr [rip+{SLOT:#x}]; ret", BASE + 0x20));
        let d = &mut pe.data;
        put32(d, 0x100, SECTION_RVA + 0x140); // lookup table
        put32(d, 0x10c, SECTION_RVA + 0x180); // DLL name
        put32(d, 0x110, SECTION_RVA + 0x160); // address table
        put32(d, 0x140, SECTION_RVA + 0x190);
        put32(d, 0x160, SECTION_RVA + 0x190);
        d[0x180..0x18d].copy_from_slice(b"KERNEL32.dll\0");
        d[0x192..0x192 + import.len()].copy_from_slice(import.as_bytes());
        pe.dirs[1] = (SECTION_RVA + 0x100, 40);
        pe.build()
    }

    #[test]
    fn calls_through_a_stub_belong_to_the_caller() {
        let mut bin = Binary::load("t", thunked("CreateRemoteThread")).unwrap();
        bin.analyze();
        assert_eq!(bin.info().imports[0].address, SLOT);
        let facts = Facts::build(&bin);
        let sites: Vec<(u64, Vec<u64>)> = facts.functions.iter().map(|(f, x)| (*f, x.apis.iter().map(|u| u.site).collect())).collect();
        assert_eq!(sites, [(BASE, vec![BASE]), (BASE + 0x40, vec![BASE + 0x40, BASE + 0x45])], "the stub itself is not a caller");
        assert!(facts.functions.values().flat_map(|f| &f.apis).all(|u| u.api == "CreateRemoteThread" && u.slot == SLOT));

        // Who calls the import: the callers, not the stub.
        let from: Vec<u64> = bin.xrefs_to(SLOT).iter().map(|x| x.from).collect();
        assert_eq!(from, [BASE, BASE + 0x40, BASE + 0x45]);

        let report = bin.triage();
        let m = &report.capabilities[0].matches[0];
        assert_eq!((m.name.as_str(), m.callers), ("CreateRemoteThread", 2));
        assert_eq!(m.evidence.iter().map(|e| e.address.unwrap()).collect::<Vec<_>>(), [BASE, BASE + 0x40, BASE + 0x45]);
        assert_eq!(m.evidence[1].function, Some(BASE + 0x40));
        let main = report.top_functions.iter().find(|f| f.address == BASE).expect("main is listed");
        assert_eq!(main.capabilities, ["Process injection"]);
    }

    #[test]
    fn imports_nearly_every_program_has_are_not_alarming() {
        let severity = |import: &str| {
            let mut bin = Binary::load("t", thunked(import)).unwrap();
            bin.analyze();
            let report = bin.triage();
            (report.capabilities[0].category.clone(), report.capabilities[0].severity.clone())
        };
        assert_eq!(severity("RegSetValueExW"), ("Persistence".into(), "info".into()));
        assert_eq!(severity("CreateServiceW"), ("Persistence".into(), "high".into()));
        assert_eq!(severity("Sleep"), ("Anti-debug & evasion".into(), "info".into()));
        assert_eq!(severity("IsDebuggerPresent"), ("Anti-debug & evasion".into(), "medium".into()));
    }

    #[test]
    fn section_names_from_the_file_cannot_add_lines_to_the_report() {
        let mut file = thunked("Sleep");
        let at = file.windows(6).position(|w| w == b".rdata").unwrap();
        file[at..at + 8].copy_from_slice(b"upx0\n\x1b[m");
        let mut bin = Binary::load("t", file).unwrap();
        bin.analyze();
        let reasons = bin.triage().packer.reasons;
        assert!(reasons.iter().any(|r| r.starts_with("Known packer section `upx0\\n")), "{reasons:?}");
        assert!(reasons.iter().all(|r| !r.chars().any(char::is_control)), "{reasons:?}");
    }

    #[test]
    fn names_compare_without_decoration() {
        assert_eq!(normalize_api("j_CreateFileW"), "CreateFileW");
        assert_eq!(normalize_api("__imp_CreateRemoteThread@12"), "CreateRemoteThread");
        assert_eq!(normalize_api("printf@@GLIBC_2.2.5"), "printf");
        assert_eq!(api_family("j_RegSetValueExW"), "RegSetValueEx");
        assert_eq!(api_family("DnsQuery_A"), "DnsQuery_");
        assert_eq!(api_family("SHA"), "SHA");
        assert_eq!(api_family("net.Dial"), "net.Dial");
    }
}
