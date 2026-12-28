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

fn zip_apk_details(bytes: &[u8]) -> Vec<String> {
    let mut details = Vec::new();
    let mut off = 0usize;
    let mut entries = 0usize;
    let mut has_manifest = false;
    let mut dex_count = 0usize;
    let mut abis: Vec<String> = Vec::new();

    while entries < 64 && off + 30 <= bytes.len() {
        let Some(pos) = bytes[off..].windows(4).position(|w| w == b"PK\x03\x04") else { break };
        let hdr = off + pos;
        let Some(name_len) = u16_le(bytes, hdr + 26).map(usize::from) else { break };
        let Some(extra_len) = u16_le(bytes, hdr + 28).map(usize::from) else { break };
        let Some(comp_size) = u32_le(bytes, hdr + 18).map(|v| v as usize) else { break };
        let name_start = hdr + 30;
        let Some(name_end) = name_start.checked_add(name_len) else { break };
        let Some(name_bytes) = bytes.get(name_start..name_end) else { break };
        let name = String::from_utf8_lossy(name_bytes);
        if name == "AndroidManifest.xml" {
            has_manifest = true;
        } else if name.ends_with(".dex") {
            dex_count += 1;
        } else if let Some(rest) = name.strip_prefix("lib/") {
            if let Some((abi, _)) = rest.split_once('/') {
                if !abi.is_empty() && !abis.iter().any(|a| a == abi) && abis.len() < 8 {
                    abis.push(abi.chars().take(24).collect());
                }
            }
        }
        entries += 1;
        off = name_end.saturating_add(extra_len).saturating_add(comp_size);
        if off <= hdr {
            break;
        }
    }

    if has_manifest {
        details.push("AndroidManifest.xml present".into());
    }
    if dex_count > 0 {
        details.push(format!("{dex_count} DEX file(s)"));
    }
    if !abis.is_empty() {
        details.push(format!("native libs: {}", abis.join(", ")));
    }
    details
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
            let mut details = Vec::new();
            if let Some(ver) = bytes.get(4..7) {
                details.push(format!("DEX version: {}", String::from_utf8_lossy(ver)));
            }
            if let Some(classes) = u32_le(bytes, 96) {
                details.push(format!("{classes} class definition(s)"));
            }
            out.push(ExternalFormatHint {
                kind: "apk_java".into(),
                tool: "jadx".into(),
                reason: "Android DEX bytecode detected; use jadx to decompile to Java.".into(),
                details,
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
            out.push(ExternalFormatHint {
                kind: "dotnet".into(),
                tool: "ilspycmd".into(),
                reason: ".NET CLR metadata (BSJB) detected; use ILSpy (ilspycmd) for C# decompilation.".into(),
                details: dotnet_details(bytes),
            });
        }

        // 3. Packer / high-entropy hint
        let tr = self.triage();
        if tr.packer.level != "clean" {
            let mut details = tr.packer.reasons.clone();
            if let Some(ov) = self.parts().overlay {
                details.push(format!("overlay: {} bytes at {:#x}", ov.size, ov.offset));
            }
            out.push(ExternalFormatHint {
                kind: "packer".into(),
                tool: "diec".into(),
                reason: format!(
                    "Packer or obfuscation suspected ({}); Detect It Easy (diec) can identify the exact packer.",
                    tr.packer.summary
                ),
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
}
