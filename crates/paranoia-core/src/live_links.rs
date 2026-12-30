//! Links recorded HTTP traffic (HAR JSON) to strings and functions in the analysed binary.
//! Pure Rust, no I/O, safe on hostile HAR inputs.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Binary;

/// A recorded HTTP request URL/host matched to a string and calling function in the binary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HarLink {
    pub url: String,
    pub host: String,
    pub matched_string: String,
    pub string_address: Option<u64>,
    pub function: Option<u64>,
    pub function_name: Option<String>,
}

const MAX_HAR_ENTRIES: usize = 500;
const MAX_LINKS: usize = 200;

fn extract_host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split(['/', '?', '#', ':']).next().unwrap_or("")
}

impl Binary {
    /// Parses a HAR JSON string and links its request URLs/hosts to strings and their referencing
    /// functions in this binary.
    pub fn link_har(&self, har_json: &str) -> Result<Vec<HarLink>, String> {
        let v: Value = serde_json::from_str(har_json).map_err(|e| format!("invalid HAR JSON: {e}"))?;
        let entries = v
            .get("log")
            .and_then(|l| l.get("entries"))
            .and_then(Value::as_array)
            .ok_or_else(|| String::from("HAR JSON missing log.entries array"))?;

        let strings = self.strings();
        let mut out = Vec::new();

        for entry in entries.iter().take(MAX_HAR_ENTRIES) {
            if out.len() >= MAX_LINKS {
                break;
            }
            let Some(url) = entry.get("request").and_then(|r| r.get("url")).and_then(Value::as_str) else {
                continue;
            };
            let host = extract_host(url);
            if host.len() < 4 {
                continue;
            }
            for s in strings {
                if out.len() >= MAX_LINKS {
                    break;
                }
                if s.value.contains(url) || (!host.is_empty() && s.value.contains(host)) {
                    let (fn_va, fn_name) = s
                        .address
                        .and_then(|va| self.xrefs_to(va).into_iter().next())
                        .map(|x| (x.function, x.function_name))
                        .unwrap_or((None, None));
                    out.push(HarLink {
                        url: url.chars().take(240).collect(),
                        host: host.to_string(),
                        matched_string: s.value.chars().take(160).collect(),
                        string_address: s.address,
                        function: fn_va,
                        function_name: fn_name,
                    });
                    break;
                }
            }
        }

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::testpe::TestPe;

    #[test]
    fn links_har_url_to_binary_string() {
        let mut pe_cfg = TestPe { code: false, ..Default::default() };
        pe_cfg.data = b"https://c2.example.invalid/checkin\0".to_vec();
        let mut bin = Binary::load("net.exe", pe_cfg.build()).expect("parse pe");
        bin.analyze();

        let har = r#"{"log":{"entries":[{"request":{"url":"https://c2.example.invalid/checkin"}}]}}"#;
        let links = bin.link_har(har).expect("link har");
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].host, "c2.example.invalid");
        assert!(links[0].matched_string.contains("c2.example.invalid"));
    }

    #[test]
    fn rejects_invalid_har_without_panicking() {
        let pe = TestPe::default().build();
        let bin = Binary::load("empty.exe", pe).expect("parse pe");
        assert!(bin.link_har("{not-json").is_err());
        assert!(bin.link_har("{}").is_err());
    }
}
