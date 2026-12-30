//! Detection and lightweight metadata inspection for external container formats (APK/Java,
//! .NET, packed binaries) that Terrako hands off to optional local tools (`jadx`, `ilspycmd`,
//! `diec`). Pure Rust, bounds-checked, no I/O.

use serde::{Deserialize, Serialize};

use crate::Binary;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalFormatHint {
    /// `"apk_java"`, `"dotnet"`, or `"packer"`.
    pub kind: String,
    /// Recommended external tool binary name (`"jadx"`, `"ilspycmd"`, `"diec"`).
    pub tool: String,
    pub reason: String,
    /// Native metadata extracted without launching the external tool.
    #[serde(default)]
    pub details: Vec<String>,
}

fn u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let b = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let b = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn dex_details(bytes: &[u8]) -> Vec<String> {
    let mut details = Vec::new();
    if let Some(ver) = bytes.get(4..7) {
        let v: String = ver.iter().filter(|&&b| b.is_ascii_alphanumeric()).map(|&b| b as char).collect();
        if !v.is_empty() {
            details.push(format!("DEX version: {v}"));
        }
    }
    if let Some(strings) = u32_le(bytes, 56) {
        details.push(format!("{strings} string(s)"));
    }
    if let Some(types) = u32_le(bytes, 64) {
        details.push(format!("{types} type(s)"));
    }
    if let Some(methods) = u32_le(bytes, 88) {
        details.push(format!("{methods} method(s)"));
    }
    if let Some(classes) = u32_le(bytes, 96) {
        details.push(format!("{classes} class definition(s)"));
    }
    details
}

fn zip_apk_details(bytes: &[u8]) -> Vec<String> {
    let mut details = Vec::new();
    let mut off = 0usize;
    let mut entries = 0usize;
    let mut has_manifest = false;
    let mut has_arsc = false;
    let mut has_meta_inf = false;
    let mut dex_count = 0usize;
    let mut class_count = 0usize;
    let mut embedded_dex: Option<Vec<String>> = None;
    let mut abis: Vec<String> = Vec::new();

    while entries < 256 && off + 30 <= bytes.len() {
        let Some(pos) = bytes[off..].windows(4).position(|w| w == b"PK\x03\x04") else { break };
        let hdr = off + pos;
        let Some(method) = u16_le(bytes, hdr + 8) else { break };
        let Some(name_len) = u16_le(bytes, hdr + 26).map(usize::from) else { break };
        let Some(extra_len) = u16_le(bytes, hdr + 28).map(usize::from) else { break };
        let Some(comp_size) = u32_le(bytes, hdr + 18).map(|v| v as usize) else { break };
        let name_start = hdr + 30;
        let Some(name_end) = name_start.checked_add(name_len) else { break };
        let Some(name_bytes) = bytes.get(name_start..name_end) else { break };
        let data_start = name_end.saturating_add(extra_len);
        let name = String::from_utf8_lossy(name_bytes);
        if name == "AndroidManifest.xml" {
            has_manifest = true;
        } else if name == "resources.arsc" {
            has_arsc = true;
        } else if name.starts_with("META-INF/") {
            has_meta_inf = true;
        } else if name.ends_with(".class") {
            class_count += 1;
        } else if name.ends_with(".dex") {
            dex_count += 1;
            if embedded_dex.is_none() && method == 0 {
                if let Some(dex_slice) = bytes.get(data_start..data_start.saturating_add(112)) {
                    if dex_slice.starts_with(b"dex\n") {
                        embedded_dex = Some(dex_details(dex_slice));
                    }
                }
            }
        } else if let Some(rest) = name.strip_prefix("lib/") {
            if let Some((abi, _)) = rest.split_once('/') {
                if !abi.is_empty() && !abis.iter().any(|a| a == abi) && abis.len() < 8 {
                    abis.push(abi.chars().take(24).collect());
                }
            }
        }
        entries += 1;
        off = data_start.saturating_add(comp_size);
        if off <= hdr {
            break;
        }
    }

    if entries > 0 {
        details.push(format!("{entries} ZIP entry/entries scanned"));
    }
    if has_manifest {
        details.push("AndroidManifest.xml present".into());
    }
    if has_arsc {
        details.push("resources.arsc present".into());
    }
    if has_meta_inf {
        details.push("META-INF/ present".into());
    }
    if dex_count > 0 {
        details.push(format!("{dex_count} DEX file(s)"));
    }
    if class_count > 0 {
        details.push(format!("{class_count} .class file(s)"));
    }
    if let Some(dd) = embedded_dex {
        details.extend(dd);
    }
    if !abis.is_empty() {
        details.push(format!("native libs: {}", abis.join(", ")));
    }
    details
}

fn read_us_strings(sdata: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 1usize; // offset 0 is the empty string entry
    while i < sdata.len() && out.len() < 5 {
        let b0 = sdata[i];
        let (byte_len, hdr_len) = if (b0 & 0x80) == 0 {
            (usize::from(b0), 1usize)
        } else if (b0 & 0xc0) == 0x80 {
            let Some(&b1) = sdata.get(i + 1) else { break };
            (usize::from(b0 & 0x3f) << 8 | usize::from(b1), 2usize)
        } else {
            break;
        };
        let start = i.saturating_add(hdr_len);
        let Some(end) = start.checked_add(byte_len) else { break };
        let Some(raw) = sdata.get(start..end) else { break };
        if byte_len >= 6 {
            let chars_len = byte_len / 2;
            let mut s = String::new();
            let mut printable = true;
            for c in 0..chars_len.min(40) {
                let lo = raw[c * 2];
                let hi = raw[c * 2 + 1];
                let code = u16::from_le_bytes([lo, hi]);
                if (0x20..=0x7e).contains(&code) {
                    s.push(code as u8 as char);
                } else {
                    printable = false;
                    break;
                }
            }
            if printable && s.len() >= 3 {
                out.push(s);
            }
        }
        i = end.max(i + 1);
    }
    out
}

fn packer_signatures(bytes: &[u8], info: &crate::model::BinaryInfo) -> Vec<String> {
    let mut found = Vec::new();
    let sec_names: Vec<String> = info.sections.iter().map(|s| s.name.to_ascii_lowercase()).collect();
    let has_sec = |needle: &str| sec_names.iter().any(|n| n.contains(needle));

    if has_sec("upx0") || has_sec("upx1") || bytes.windows(4).any(|w| w == b"UPX!") {
        found.push("UPX".into());
    }
    if has_sec(".aspack") || has_sec(".adata") {
        found.push("ASPack".into());
    }
    if has_sec(".mpress") {
        found.push("MPRESS".into());
    }
    if has_sec(".themida") {
        found.push("Themida/WinLicense".into());
    }
    if has_sec(".nsp0") || has_sec(".nsp1") {
        found.push("NSPack".into());
    }
    if has_sec("pec2") || bytes.windows(4).any(|w| w == b"PEC2") {
        found.push("PECompact".into());
    }
    if bytes.windows(8).any(|w| w == b"MEI\x0c\x0b\x0a\x0b\x0e") {
        found.push("PyInstaller".into());
    }
    if bytes.windows(8).any(|w| w == b"app.asar") {
        found.push("Electron ASAR".into());
    }
    found
}

fn dotnet_details(bytes: &[u8]) -> Vec<String> {
    let mut details = Vec::new();
    let Some(bsjb) = bytes.windows(4).position(|w| w == b"BSJB") else { return details };
    if let Some(ver_len) = u32_le(bytes, bsjb + 12).map(|v| (v as usize).min(64)) {
        if let Some(raw) = bytes.get(bsjb + 16..bsjb + 16 + ver_len) {
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            let ver: String = raw[..end].iter().filter(|&&b| b.is_ascii_graphic()).map(|&b| b as char).collect();
            if !ver.is_empty() {
                details.push(format!("CLR runtime: {ver}"));
            }
        }
        let aligned = (ver_len + 3) & !3;
        let hdr_off = bsjb + 16 + aligned;
        if let Some(count) = u16_le(bytes, hdr_off + 2).map(|c| c.min(16)) {
            let mut cur = hdr_off + 4;
            let mut streams = Vec::new();
            for _ in 0..count {
                let Some(s_off) = u32_le(bytes, cur) else { break };
                let Some(s_size) = u32_le(bytes, cur + 4) else { break };
                let name_bytes = bytes.get(cur + 8..).unwrap_or(&[]);
                let nend = name_bytes.iter().position(|&b| b == 0).unwrap_or(0).min(32);
                let sname: String = name_bytes[..nend].iter().filter(|&&b| b.is_ascii_graphic()).map(|&b| b as char).collect();
                if !sname.is_empty() {
                    streams.push(sname.clone());
                }
                if sname == "#Strings" {
                    let abs = bsjb.saturating_add(s_off as usize);
                    if let Some(sdata) = bytes.get(abs..abs.saturating_add((s_size as usize).min(2048))) {
                        let sample: Vec<String> = sdata
                            .split(|&b| b == 0)
                            .filter(|p| {
                                p.len() >= 4 && p.len() <= 40 && p.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
                            })
                            .take(6)
                            .map(|p| String::from_utf8_lossy(p).into_owned())
                            .collect();
                        if !sample.is_empty() {
                            details.push(format!("symbols: {}", sample.join(", ")));
                        }
                    }
                } else if sname == "#US" {
                    let abs = bsjb.saturating_add(s_off as usize);
                    if let Some(sdata) = bytes.get(abs..abs.saturating_add((s_size as usize).min(2048))) {
                        let us = read_us_strings(sdata);
                        if !us.is_empty() {
                            details.push(format!("user strings: {}", us.join(", ")));
                        }
                    }
                }
                let step = 8 + ((nend + 1 + 3) & !3);
                cur = cur.saturating_add(step);
            }
            if !streams.is_empty() {
                details.push(format!("streams: {}", streams.join(", ")));
            }
        }
    }
    details
}

impl Binary {
    /// Checks whether this file matches APK/Java, .NET, or a known packer and collects native
    /// metadata so the analyst gets context even before running optional external tools.
    pub fn external_format_hints(&self) -> Vec<ExternalFormatHint> {
        let mut out = Vec::new();
        let bytes = self.file_bytes();
        let name_lower = self.info().file_name.to_ascii_lowercase();

        // 1. APK / JAR / DEX
        if bytes.starts_with(b"dex\n") {
            out.push(ExternalFormatHint {
                kind: "apk_java".into(),
                tool: "jadx".into(),
                reason: "Android DEX bytecode detected; use jadx to decompile to Java.".into(),
                details: dex_details(bytes),
            });
        } else if name_lower.ends_with(".apk")
            || name_lower.ends_with(".jar")
            || name_lower.ends_with(".dex")
            || (bytes.starts_with(b"PK\x03\x04") && bytes.windows(11).any(|w| w == b"classes.dex"))
        {
            out.push(ExternalFormatHint {
                kind: "apk_java".into(),
                tool: "jadx".into(),
                reason: "Android DEX / Java archive detected; use jadx to decompile Dalvik/JVM bytecode.".into(),
                details: zip_apk_details(bytes),
            });
        }

        // 2. .NET assembly (PE CLR metadata signature BSJB)
        if bytes.windows(4).any(|w| w == b"BSJB") && self.info().format == crate::model::Format::Pe {
            let mut details = dotnet_details(bytes);
            if !self.info().libraries.is_empty() {
                let sample_libs: Vec<&str> = self.info().libraries.iter().take(4).map(String::as_str).collect();
                details.push(format!("native imports: {}", sample_libs.join(", ")));
            }
            out.push(ExternalFormatHint {
                kind: "dotnet".into(),
                tool: "ilspycmd".into(),
                reason: ".NET CLR metadata (BSJB) detected; use ILSpy (ilspycmd) for C# decompilation.".into(),
                details,
            });
        }

        // 3. Packer / bundler signatures or high-entropy hint
        let tr = self.triage();
        let sigs = packer_signatures(bytes, self.info());
        if tr.packer.level != "clean" || !sigs.is_empty() {
            let mut details = Vec::new();
            if !sigs.is_empty() {
                details.push(format!("signature: {}", sigs.join(", ")));
            }
            details.extend(tr.packer.reasons.clone());
            if let Some(ov) = self.parts().overlay {
                details.push(format!("overlay: {} bytes at {:#x}", ov.size, ov.offset));
            }
            let summary = if !sigs.is_empty() { sigs.join(", ") } else { tr.packer.summary.clone() };
            out.push(ExternalFormatHint {
                kind: "packer".into(),
                tool: "diec".into(),
                reason: format!("Packer or bundler suspected ({summary}); Detect It Easy (diec) can verify the exact signature."),
                details,
            });
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::testpe::TestPe;

    #[test]
    fn detects_dotnet_bsjb_metadata_details_in_pe() {
        let mut cfg = TestPe { code: true, ..Default::default() };
        let mut bsjb = b"BSJB\x01\x00\x01\x00\x00\x00\x00\x00\x0c\x00\x00\x00v4.0.30319\0\0".to_vec();
        // flags (2) + 1 stream (#~)
        bsjb.extend_from_slice(&[0, 0, 1, 0]);
        bsjb.extend_from_slice(&[0x40, 0, 0, 0, 0x10, 0, 0, 0]);
        bsjb.extend_from_slice(b"#~\0\0");
        cfg.data[0x100..0x100 + bsjb.len()].copy_from_slice(&bsjb);
        let bin = Binary::load("managed.dll", cfg.build()).expect("parse pe");
        let hints = bin.external_format_hints();
        let dotnet = hints.iter().find(|h| h.kind == "dotnet" && h.tool == "ilspycmd").expect("dotnet hint");
        assert!(dotnet.details.iter().any(|d| d.contains("v4.0.30319")), "{:?}", dotnet.details);
        assert!(dotnet.details.iter().any(|d| d.contains("#~")), "{:?}", dotnet.details);
    }

    #[test]
    fn parses_dex_counts_and_us_heap_and_packer_signatures() {
        let mut dex = vec![0u8; 112];
        dex[0..8].copy_from_slice(b"dex\n035\0");
        dex[56..60].copy_from_slice(&12u32.to_le_bytes());
        dex[64..68].copy_from_slice(&4u32.to_le_bytes());
        dex[88..92].copy_from_slice(&9u32.to_le_bytes());
        dex[96..100].copy_from_slice(&2u32.to_le_bytes());
        let dd = dex_details(&dex);
        assert!(dd.iter().any(|d| d.contains("035")), "{dd:?}");
        assert!(dd.iter().any(|d| d.contains("12 string(s)")), "{dd:?}");
        assert!(dd.iter().any(|d| d.contains("4 type(s)")), "{dd:?}");
        assert!(dd.iter().any(|d| d.contains("9 method(s)")), "{dd:?}");
        assert!(dd.iter().any(|d| d.contains("2 class definition(s)")), "{dd:?}");

        // #US heap containing UTF-16LE "Hello" (11 bytes: 5*2 + terminator)
        let mut us = vec![0u8, 11u8];
        for ch in b"Hello" {
            us.push(*ch);
            us.push(0);
        }
        us.push(0);
        assert_eq!(read_us_strings(&us), vec!["Hello".to_string()]);

        // UPX and PyInstaller signature detection
        let mut cfg = TestPe { code: true, ..Default::default() };
        cfg.data[0x120..0x124].copy_from_slice(b"UPX!");
        cfg.data[0x140..0x148].copy_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e");
        let bin = Binary::load("packed.exe", cfg.build()).expect("parse pe");
        let hints = bin.external_format_hints();
        let packer = hints.iter().find(|h| h.kind == "packer").expect("packer hint");
        assert!(packer.details.iter().any(|d| d.contains("UPX") && d.contains("PyInstaller")), "{:?}", packer.details);
    }
}
