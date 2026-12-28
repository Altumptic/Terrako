//! Detection of external container formats (APK/Java, .NET, packed binaries) that Terrako
//! hands off to optional local tools (`jadx`, `ilspycmd`, `diec`). Pure Rust, no I/O.

use serde::{Deserialize, Serialize};

use crate::Binary;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalFormatHint {
    /// `"apk_java"`, `"dotnet"`, or `"packer"`.
    pub kind: String,
    /// Recommended external tool binary name (`"jadx"`, `"ilspycmd"`, `"diec"`).
    pub tool: String,
    pub reason: String,
}

impl Binary {
    /// Checks whether this file (or its raw bytes) matches APK/Java, .NET, or a known packer
    /// that can be inspected further with an external tool.
    pub fn external_format_hints(&self) -> Vec<ExternalFormatHint> {
        let mut out = Vec::new();
        let bytes = self.file_bytes();
        let name_lower = self.info().file_name.to_ascii_lowercase();

        // 1. APK / JAR / DEX
        if bytes.starts_with(b"dex\n")
            || name_lower.ends_with(".apk")
            || name_lower.ends_with(".jar")
            || name_lower.ends_with(".dex")
            || (bytes.starts_with(b"PK\x03\x04") && bytes.windows(11).any(|w| w == b"classes.dex"))
        {
            out.push(ExternalFormatHint {
                kind: "apk_java".into(),
                tool: "jadx".into(),
                reason: "Android DEX / Java archive detected; use jadx to decompile Dalvik/JVM bytecode.".into(),
            });
        }

        // 2. .NET assembly (PE CLR header directory) or .dll/.exe with BSJB metadata signature
        if bytes.windows(4).any(|w| w == b"BSJB") && self.info().format == crate::model::Format::Pe {
            out.push(ExternalFormatHint {
                kind: "dotnet".into(),
                tool: "ilspycmd".into(),
                reason: ".NET CLR metadata (BSJB) detected; use ILSpy (ilspycmd) for C# decompilation.".into(),
            });
        }

        // 3. Packer / high-entropy hint
        let tr = self.triage();
        if tr.packer.level != "clean" {
            out.push(ExternalFormatHint {
                kind: "packer".into(),
                tool: "diec".into(),
                reason: format!(
                    "Packer or obfuscation suspected ({}); Detect It Easy (diec) can identify the exact packer.",
                    tr.packer.summary
                ),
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
    fn detects_dotnet_bsjb_marker_in_pe() {
        let mut cfg = TestPe { code: true, ..Default::default() };
        cfg.data = b"BSJB\x01\x00\x01\x00".to_vec();
        let bin = Binary::load("managed.dll", cfg.build()).expect("parse pe");
        let hints = bin.external_format_hints();
        assert!(hints.iter().any(|h| h.kind == "dotnet" && h.tool == "ilspycmd"));
    }
}
