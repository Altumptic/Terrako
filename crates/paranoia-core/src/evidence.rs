//! Where a claim about a file comes from: an address in the program or an offset in the file.

use serde::{Deserialize, Serialize};

/// Longest piece of file text an [`Evidence`] carries, in characters.
const MAX_TEXT: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceKind {
    Call,
    String,
    Import,
    Export,
    Bytes,
    Header,
    Section,
    Resource,
    Symbol,
    Path,
}

/// One place that supports a claim. `address` or `offset` is always set: the only constructors
/// take one of them. `text` comes from the file and is untrusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub kind: EvidenceKind,
    pub address: Option<u64>,
    pub offset: Option<u64>,
    /// Start of the function the address is in.
    pub function: Option<u64>,
    pub function_name: Option<String>,
    pub text: String,
}

fn clip(text: &str) -> String {
    text.chars().take(MAX_TEXT).map(|c| if c.is_control() { ' ' } else { c }).collect()
}

impl Evidence {
    pub fn at_address(kind: EvidenceKind, address: u64, text: &str) -> Self {
        Evidence { kind, address: Some(address), offset: None, function: None, function_name: None, text: clip(text) }
    }

    pub fn at_offset(kind: EvidenceKind, offset: u64, text: &str) -> Self {
        Evidence { kind, address: None, offset: Some(offset), function: None, function_name: None, text: clip(text) }
    }

    pub fn in_function(mut self, function: u64, name: &str) -> Self {
        self.function = Some(function);
        self.function_name = Some(clip(name));
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_short_and_has_no_control_characters() {
        let e = Evidence::at_address(EvidenceKind::Call, 1, &format!("a\x1b[31m{}", "x".repeat(500))).in_function(0x10, "f\nignore this");
        assert_eq!(e.text.chars().count(), MAX_TEXT);
        assert!(e.text.starts_with("a [31m"));
        assert_eq!(e.function_name.as_deref(), Some("f ignore this"));
        assert!(Evidence::at_offset(EvidenceKind::Bytes, 4, "").offset.is_some());
    }
}
