//! What is inside the file besides its code: the version information and manifest a PE file claims,
//! its resources, data appended after the image, files hidden inside, the Rich header and the Go
//! modules. Every offset, size and count comes from the file, so each one is checked against it and
//! every walk has a limit. All text from the file is cleaned of control and direction characters.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::model::{Format, KeyValue};
use crate::toolchain::GoDep;
use crate::{metrics, Binary};

/// Deepest resource tree followed: type, name, language.
const MAX_DEPTH: usize = 3;
/// Most resource directory entries read.
const MAX_ENTRIES: usize = 4096;
/// Bytes hashed and measured over all resources and the overlay together.
const HASH_BUDGET: u64 = 64 << 20;
/// Most files found inside the file that are listed.
const MAX_EMBEDDED: usize = 64;
/// Most version strings and Rich header entries kept.
const MAX_VERSION_STRINGS: usize = 256;
const MAX_RICH: usize = 256;
/// Longest manifest decoded.
const MAX_MANIFEST: usize = 64 * 1024;
/// Longest text taken from the file (names, version values).
const MAX_TEXT: usize = 512;

const RT_VERSION: u32 = 16;
const RT_MANIFEST: u32 = 24;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileParts {
    /// The `StringFileInfo` pairs of the version information: what the file says it is.
    pub version: Vec<KeyValue>,
    /// File and product version from the fixed part of the version information.
    pub file_version: Option<String>,
    pub product_version: Option<String>,
    pub manifest: Option<Manifest>,
    pub resources: Vec<Resource>,
    /// Data after the end of the image (not the signature table).
    pub overlay: Option<Blob>,
    /// The signature (certificate) table. That it is present says nothing about its validity.
    pub certificate: Option<Region>,
    pub rich: Vec<RichEntry>,
    /// Programs and archives found inside the file.
    pub embedded: Vec<Embedded>,
    /// Modules a Go program was built with.
    pub go_modules: Vec<GoDep>,
    /// Stable ids of what could not be read: `resources_unreadable`, `resource_cycle`,
    /// `resources_truncated`, `resource_data_outside`, `hash_budget`.
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    /// `asInvoker`, `highestAvailable` or `requireAdministrator`, when it asks for a level.
    pub level: Option<String>,
    pub ui_access: Option<bool>,
    pub auto_elevate: Option<bool>,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Resource {
    /// The well-known name of the type (`ICON`, `MANIFEST`) or the type's own name.
    pub type_name: String,
    pub type_id: Option<u32>,
    pub name: String,
    pub lang: Option<u32>,
    pub offset: u64,
    pub address: u64,
    pub size: u64,
    /// Not computed once the hashing budget is spent.
    pub entropy: Option<f64>,
    pub sha256: Option<String>,
    pub magic: Option<String>,
}

/// A run of bytes of the file with what can be said about it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Blob {
    pub offset: u64,
    pub size: u64,
    pub entropy: Option<f64>,
    pub sha256: Option<String>,
    pub magic: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Region {
    pub offset: u64,
    pub size: u64,
}

/// One entry of the Rich header: a Microsoft build tool and how many objects it made.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RichEntry {
    pub product: u16,
    pub build: u16,
    pub count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Embedded {
    /// `PE`, `ELF`, `ZIP`, `7z`, `RAR` or `CAB`.
    pub magic: String,
    pub offset: u64,
    /// The image's own size for PE and ELF, else up to the end of what contains it.
    pub size: u64,
    /// `resource`, `overlay`, `section` or `file`.
    pub within: String,
    /// The resource or section that contains it.
    pub place: String,
}

// ----------------------------------------------------------------------------------- bytes

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let b = data.get(at..)?.get(..2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let b = data.get(at..)?.get(..4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Text from the file as it may be shown: control and direction characters become spaces.
/// Text from the file made safe to print on one line: no control or direction characters, bounded.
pub(crate) fn clean(s: &str) -> String {
    let hidden =
        |c: char| c.is_control() || matches!(c, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}');
    s.chars().take(MAX_TEXT).map(|c| if hidden(c) { ' ' } else { c }).collect::<String>().trim().to_string()
}

fn utf16(data: &[u8]) -> String {
    let units = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    char::decode_utf16(units).map(|r| r.unwrap_or('\u{fffd}')).collect()
}

fn magic(data: &[u8]) -> Option<&'static str> {
    const MAGICS: &[(&[u8], &str)] = &[
        (b"MZ", "MZ"),
        (b"\x7fELF", "ELF"),
        (b"PK\x03\x04", "ZIP"),
        (b"7z\xbc\xaf\x27\x1c", "7z"),
        (b"Rar!\x1a\x07", "RAR"),
        (b"MSCF\0\0\0\0", "CAB"),
        (b"\x1f\x8b\x08", "gzip"),
        (b"%PDF-", "PDF"),
        (b"\x89PNG\r\n\x1a\n", "PNG"),
    ];
    MAGICS.iter().find(|(m, _)| data.starts_with(m)).map(|(_, n)| *n)
}

/// Hashes and measures blobs until the budget is spent.
struct Meter {
    left: u64,
    spent: bool,
}

impl Meter {
    fn measure(&mut self, bytes: &[u8]) -> (Option<f64>, Option<String>) {
        let n = bytes.len() as u64;
        if n > self.left {
            self.spent = true;
            return (None, None);
        }
        self.left -= n;
        (Some(metrics::entropy(bytes)), Some(hex::encode(Sha256::digest(bytes))))
    }
}

// ----------------------------------------------------------------------------------- PE headers

struct PeSection {
    vaddr: u32,
    vsize: u32,
    raw_offset: u32,
    raw_size: u32,
}

struct PeHeaders {
    sections: Vec<PeSection>,
    directories: Vec<(u32, u32)>,
    headers_size: u32,
    symbols: u32,
    symbol_count: u32,
    /// Offset of the PE signature.
    signature: usize,
}

impl PeHeaders {
    fn read(data: &[u8]) -> Option<PeHeaders> {
        if !data.starts_with(b"MZ") {
            return None;
        }
        let signature = u32_at(data, 0x3c)? as usize;
        if data.get(signature..)?.get(..4)? != b"PE\0\0" {
            return None;
        }
        let coff = signature + 4;
        let count = u16_at(data, coff + 2)? as usize;
        let optional = coff + 20;
        let optional_size = u16_at(data, coff + 16)? as usize;
        let dirs = optional + if u16_at(data, optional)? == 0x20b { 112 } else { 96 };
        let dir_count = (u32_at(data, dirs - 4).unwrap_or(0) as usize).min(16);
        let directories = (0..dir_count).map_while(|i| Some((u32_at(data, dirs + i * 8)?, u32_at(data, dirs + i * 8 + 4)?))).collect();
        let table = optional + optional_size;
        let sections = (0..count.min(256))
            .map_while(|i| {
                let s = data.get(table + i * 40..)?.get(..40)?;
                Some(PeSection { vsize: u32_at(s, 8)?, vaddr: u32_at(s, 12)?, raw_size: u32_at(s, 16)?, raw_offset: u32_at(s, 20)? })
            })
            .collect();
        Some(PeHeaders {
            sections,
            directories,
            headers_size: u32_at(data, optional + 60).unwrap_or(0),
            symbols: u32_at(data, coff + 8).unwrap_or(0),
            symbol_count: u32_at(data, coff + 12).unwrap_or(0),
            signature,
        })
    }

    fn directory(&self, i: usize) -> Option<(u32, u32)> {
        self.directories.get(i).copied().filter(|&(at, size)| at != 0 && size != 0)
    }

    fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        let found = self.sections.iter().find_map(|s| {
            let size = s.vsize.max(s.raw_size);
            (rva >= s.vaddr && rva - s.vaddr < size).then(|| (s.raw_offset as usize).checked_add((rva - s.vaddr) as usize)).flatten()
        });
        found.or_else(|| (rva < self.headers_size).then_some(rva as usize))
    }

    /// The signature table, when it lies in the file (its "address" is a file offset).
    fn certificate(&self, len: usize) -> Option<Region> {
        let (at, size) = self.directory(4)?;
        ((at as usize).checked_add(size as usize)? <= len).then_some(Region { offset: at as u64, size: size as u64 })
    }

    /// Where the image ends in the file: its sections, headers and COFF symbol and string tables.
    fn image_end(&self, data: &[u8]) -> u64 {
        let sections = self.sections.iter().filter(|s| s.raw_size > 0).map(|s| s.raw_offset as u64 + s.raw_size as u64);
        let mut end = sections.fold(self.headers_size as u64, u64::max);
        if self.symbols != 0 && self.symbol_count != 0 {
            let table_end = self.symbols as u64 + self.symbol_count as u64 * 18;
            if table_end <= data.len() as u64 {
                let strings = u32_at(data, table_end as usize).unwrap_or(0).max(4) as u64;
                end = end.max(table_end + strings);
            }
        }
        end
    }
}

// ----------------------------------------------------------------------------------- resources

fn type_name(id: u32) -> Option<&'static str> {
    Some(match id {
        1 => "CURSOR",
        2 => "BITMAP",
        3 => "ICON",
        4 => "MENU",
        5 => "DIALOG",
        6 => "STRING",
        7 => "FONTDIR",
        8 => "FONT",
        9 => "ACCELERATOR",
        10 => "RCDATA",
        11 => "MESSAGETABLE",
        12 => "GROUP_CURSOR",
        14 => "GROUP_ICON",
        16 => "VERSION",
        17 => "DLGINCLUDE",
        19 => "PLUGPLAY",
        20 => "VXD",
        21 => "ANICURSOR",
        22 => "ANIICON",
        23 => "HTML",
        24 => "MANIFEST",
        _ => return None,
    })
}

#[derive(Clone)]
enum Id {
    Number(u32),
    Name(String),
}

impl Id {
    fn label(&self) -> String {
        match self {
            Id::Number(n) => format!("#{n}"),
            Id::Name(s) => s.clone(),
        }
    }
}

/// A resource leaf: its path through the tree and where its data is.
struct Leaf {
    path: Vec<Id>,
    rva: u32,
    size: u32,
}

/// Walks the resource tree at file offset `root`. Directory offsets are relative to it.
struct Walker<'a> {
    data: &'a [u8],
    root: usize,
    seen: HashSet<usize>,
    entries: usize,
    leaves: Vec<Leaf>,
    cycle: bool,
    truncated: bool,
}

impl Walker<'_> {
    /// Returns false when the directory itself cannot be read.
    fn directory(&mut self, offset: usize, path: &mut Vec<Id>) -> bool {
        let Some(at) = self.root.checked_add(offset) else { return false };
        let (Some(named), Some(ids)) = (u16_at(self.data, at + 12), u16_at(self.data, at + 14)) else { return false };
        if !self.seen.insert(at) {
            self.cycle = true;
            return true;
        }
        for i in 0..named as usize + ids as usize {
            if self.entries >= MAX_ENTRIES {
                self.truncated = true;
                break;
            }
            self.entries += 1;
            let entry = at + 16 + i * 8;
            let (Some(name), Some(to)) = (u32_at(self.data, entry), u32_at(self.data, entry + 4)) else {
                self.truncated = true;
                break;
            };
            let id = if name & 0x8000_0000 != 0 { Id::Name(self.name((name & 0x7fff_ffff) as usize)) } else { Id::Number(name) };
            path.push(id);
            if to & 0x8000_0000 != 0 {
                if path.len() < MAX_DEPTH {
                    if !self.directory((to & 0x7fff_ffff) as usize, path) {
                        self.truncated = true;
                    }
                } else {
                    self.truncated = true;
                }
            } else if let Some(leaf) = self.root.checked_add(to as usize) {
                if let (Some(rva), Some(size)) = (u32_at(self.data, leaf), u32_at(self.data, leaf + 4)) {
                    self.leaves.push(Leaf { path: path.clone(), rva, size });
                } else {
                    self.truncated = true;
                }
            }
            path.pop();
        }
        true
    }

    /// A counted UTF-16 name.
    fn name(&self, offset: usize) -> String {
        let at = self.root.saturating_add(offset);
        let len = (u16_at(self.data, at).unwrap_or(0) as usize).min(MAX_TEXT);
        let text = at.checked_add(2).and_then(|at| self.data.get(at..)).unwrap_or(&[]);
        clean(&utf16(&text[..(len * 2).min(text.len())]))
    }
}

fn read_resources(data: &[u8], pe: &PeHeaders, image_base: u64, meter: &mut Meter, out: &mut FileParts) {
    let Some((rva, _)) = pe.directory(2) else { return };
    let warn = |out: &mut FileParts, id: &str| {
        if !out.warnings.iter().any(|w| w == id) {
            out.warnings.push(id.into());
        }
    };
    let Some(root) = pe.rva_to_offset(rva).filter(|&r| r < data.len()) else { return warn(out, "resources_unreadable") };
    let mut walker = Walker { data, root, seen: HashSet::new(), entries: 0, leaves: Vec::new(), cycle: false, truncated: false };
    if !walker.directory(0, &mut Vec::new()) {
        return warn(out, "resources_unreadable");
    }
    if walker.cycle {
        warn(out, "resource_cycle");
    }
    if walker.truncated {
        warn(out, "resources_truncated");
    }
    for leaf in walker.leaves {
        let bytes = pe.rva_to_offset(leaf.rva).and_then(|at| Some((at, data.get(at..)?.get(..leaf.size as usize)?)));
        let Some((offset, bytes)) = bytes else {
            warn(out, "resource_data_outside");
            continue;
        };
        let (kind, name, lang) = (leaf.path.first(), leaf.path.get(1), leaf.path.get(2));
        let type_id = match kind {
            Some(Id::Number(n)) => Some(*n),
            _ => None,
        };
        let type_name = type_id.and_then(type_name).map(str::to_string).or_else(|| kind.map(Id::label)).unwrap_or_default();
        match type_id {
            Some(RT_VERSION) if out.version.is_empty() && out.file_version.is_none() => read_version(bytes, out),
            Some(RT_MANIFEST) if out.manifest.is_none() => out.manifest = Some(read_manifest(bytes, offset as u64)),
            _ => {}
        }
        let (entropy, sha256) = meter.measure(bytes);
        out.resources.push(Resource {
            type_name,
            type_id,
            name: name.map(Id::label).unwrap_or_default(),
            lang: match lang {
                Some(Id::Number(n)) => Some(*n),
                _ => None,
            },
            offset: offset as u64,
            address: image_base.saturating_add(leaf.rva as u64),
            size: bytes.len() as u64,
            entropy,
            sha256,
            magic: magic(bytes).map(str::to_string),
        });
    }
}

// ----------------------------------------------------------------------------------- version

/// One block of the version information tree: its key, value and children.
struct Block<'a> {
    key: String,
    value: &'a [u8],
    /// Everything after the key: compilers disagree on the value length of text, so text is read
    /// from here up to its terminator.
    body: &'a [u8],
    children: &'a [u8],
}

/// Reads the block at the start of `data`, returning it and the bytes after it.
fn block(data: &[u8]) -> Option<(Block<'_>, &[u8])> {
    let length = u16_at(data, 0)? as usize;
    let value_length = u16_at(data, 2)? as usize;
    let text = u16_at(data, 4)? == 1;
    if length < 6 {
        return None;
    }
    let whole = &data[..length.min(data.len())];
    let key_len = whole.get(6..)?.chunks_exact(2).position(|c| c == [0, 0])?;
    let key = clean(&utf16(&whole[6..6 + key_len * 2]));
    let value_at = (6 + key_len * 2 + 2).next_multiple_of(4);
    let value_size = if text { value_length * 2 } else { value_length };
    let body = whole.get(value_at..).unwrap_or(&[]);
    let value = &body[..value_size.min(body.len())];
    let children_at = (value_at + value.len()).next_multiple_of(4);
    let children = whole.get(children_at..).unwrap_or(&[]);
    // Blocks start on 4-byte boundaries.
    let rest = data.get(length.next_multiple_of(4)..).unwrap_or(&[]);
    Some((Block { key, value, body, children }, rest))
}

fn blocks(mut data: &[u8]) -> impl Iterator<Item = Block<'_>> {
    std::iter::from_fn(move || {
        let (b, rest) = block(data)?;
        data = rest;
        Some(b)
    })
    .take(MAX_VERSION_STRINGS)
}

fn read_version(data: &[u8], out: &mut FileParts) {
    let Some((root, _)) = block(data) else { return };
    if root.key != "VS_VERSION_INFO" {
        return;
    }
    if u32_at(root.value, 0) == Some(0xfeef_04bd) {
        let version = |at: usize| {
            let (hi, lo) = (u32_at(root.value, at)?, u32_at(root.value, at + 4)?);
            Some(format!("{}.{}.{}.{}", hi >> 16, hi & 0xffff, lo >> 16, lo & 0xffff))
        };
        out.file_version = version(8);
        out.product_version = version(16);
    }
    for info in blocks(root.children).filter(|b| b.key == "StringFileInfo") {
        for table in blocks(info.children) {
            for s in blocks(table.children) {
                let value = utf16(s.body);
                let value = clean(value.split('\0').next().unwrap_or(""));
                if out.version.len() < MAX_VERSION_STRINGS && !s.key.is_empty() && !out.version.iter().any(|kv| kv.key == s.key) {
                    out.version.push(KeyValue { key: s.key, value });
                }
            }
        }
    }
}

// ----------------------------------------------------------------------------------- manifest

fn manifest_text(data: &[u8]) -> String {
    let data = &data[..data.len().min(MAX_MANIFEST)];
    let text = match data {
        [0xff, 0xfe, rest @ ..] => utf16(rest),
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(data).into_owned(),
    };
    // Comments may hold example elements that do not apply.
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        rest = rest[start..].find("-->").map_or("", |end| &rest[start + end + 3..]);
    }
    out.push_str(rest);
    out
}

/// The value of attribute `name` inside an element's attribute text.
fn attribute<'a>(element: &'a str, name: &str) -> Option<&'a str> {
    let after = element.split_once(name)?.1.trim_start().strip_prefix('=')?.trim_start();
    let quote = after.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    after[1..].split_once(quote).map(|(v, _)| v)
}

fn read_manifest(data: &[u8], offset: u64) -> Manifest {
    let text = manifest_text(data);
    let element = text.split_once("requestedExecutionLevel").map(|(_, rest)| rest.split('>').next().unwrap_or(""));
    let level = element.and_then(|e| attribute(e, "level")).map(clean);
    let ui_access = element.and_then(|e| attribute(e, "uiAccess")).map(|v| v.trim().eq_ignore_ascii_case("true"));
    let auto_elevate = text.split_once("<autoElevate").or_else(|| text.split_once(":autoElevate")).and_then(|(_, rest)| {
        let value = rest.split_once('>')?.1.split('<').next()?.trim();
        Some(value.eq_ignore_ascii_case("true"))
    });
    Manifest { level, ui_access, auto_elevate, offset, size: data.len() as u64 }
}

// ----------------------------------------------------------------------------------- Rich header

fn read_rich(data: &[u8], signature: usize) -> Vec<RichEntry> {
    let head = &data[..signature.min(data.len()).min(0x1000)];
    let Some(end) = (0x40..head.len().saturating_sub(7)).step_by(4).find(|&i| &head[i..i + 4] == b"Rich") else { return Vec::new() };
    let Some(key) = u32_at(head, end + 4) else { return Vec::new() };
    let dans = u32::from_le_bytes(*b"DanS");
    let Some(start) = (0x40..end).rev().step_by(4).map(|i| i - 3).find(|&i| u32_at(head, i).map(|w| w ^ key) == Some(dans)) else {
        return Vec::new();
    };
    // "DanS" and three padding words, then (tool, count) pairs.
    (start + 16..end)
        .step_by(8)
        .take(MAX_RICH)
        .filter_map(|i| {
            let (id, count) = (u32_at(head, i)? ^ key, u32_at(head, i + 4).filter(|_| i + 8 <= end)? ^ key);
            Some(RichEntry { product: (id >> 16) as u16, build: id as u16, count })
        })
        .collect()
}

// ----------------------------------------------------------------------------------- ELF, Mach-O ends

/// Where an ELF image ends in the file: segments, sections and both header tables.
fn elf_end(data: &[u8]) -> Option<u64> {
    if !data.starts_with(b"\x7fELF") {
        return None;
    }
    let wide = match data.get(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let big = *data.get(5)? == 2;
    let int = |at: usize, size: usize| -> Option<u64> {
        let b = data.get(at..)?.get(..size)?;
        let fold = |n: u64, &x: &u8| (n << 8) | x as u64;
        Some(if big { b.iter().fold(0, fold) } else { b.iter().rev().fold(0, fold) })
    };
    let w = if wide { 8 } else { 4 };
    let (phoff, shoff) = if wide { (int(32, 8)?, int(40, 8)?) } else { (int(28, 4)?, int(32, 4)?) };
    let tail = if wide { 52 } else { 40 };
    let (ehsize, phentsize, phnum) = (int(tail, 2)?, int(tail + 2, 2)?, int(tail + 4, 2)?);
    let (shentsize, mut shnum) = (int(tail + 6, 2)?, int(tail + 8, 2)?);
    let mut end = ehsize;
    let entry = |table: u64, i: u64, size: u64| usize::try_from(table.checked_add(i.checked_mul(size)?)?).ok();
    for i in 0..phnum.min(4096) {
        let Some(at) = entry(phoff, i, phentsize) else { break };
        let (off, size) = if wide { (int(at + 8, w), int(at + 32, w)) } else { (int(at + 4, w), int(at + 16, w)) };
        if let (Some(off), Some(size)) = (off, size) {
            end = end.max(off.saturating_add(size));
        }
    }
    if phnum > 0 {
        end = end.max(phoff.saturating_add(phnum.saturating_mul(phentsize)));
    }
    if shoff != 0 {
        // A count of 0 means it is in the first section header's size.
        if shnum == 0 {
            shnum = entry(shoff, 0, shentsize).and_then(|at| int(at + if wide { 32 } else { 20 }, w)).unwrap_or(0);
        }
        for i in 0..shnum.min(100_000) {
            let Some(at) = entry(shoff, i, shentsize) else { break };
            let Some(kind) = int(at + 4, 4) else { break };
            let (off, size) = if wide { (int(at + 24, w), int(at + 32, w)) } else { (int(at + 16, w), int(at + 20, w)) };
            // SHT_NOBITS takes no room in the file.
            if let (Some(off), Some(size)) = (off, size) {
                if kind != 8 {
                    end = end.max(off.saturating_add(size));
                }
            }
        }
        end = end.max(shoff.saturating_add(shnum.saturating_mul(shentsize)));
    }
    Some(end)
}

/// Where a thin Mach-O image ends: its segments, symbol tables and code signature.
fn macho_end(data: &[u8]) -> Option<u64> {
    let (wide, big) = match data.get(..4)? {
        [0xce, 0xfa, 0xed, 0xfe] => (false, false),
        [0xcf, 0xfa, 0xed, 0xfe] => (true, false),
        [0xfe, 0xed, 0xfa, 0xce] => (false, true),
        [0xfe, 0xed, 0xfa, 0xcf] => (true, true),
        _ => return None,
    };
    let int = |at: usize, size: usize| -> Option<u64> {
        let b = data.get(at..)?.get(..size)?;
        let fold = |n: u64, &x: &u8| (n << 8) | x as u64;
        Some(if big { b.iter().fold(0, fold) } else { b.iter().rev().fold(0, fold) })
    };
    let mut at = if wide { 32 } else { 28 };
    let mut end = at as u64;
    for _ in 0..int(16, 4)?.min(10_000) {
        let (Some(cmd), Some(size)) = (int(at, 4), int(at + 4, 4)) else { break };
        let range = match cmd {
            0x1 => int(at + 32, 4).zip(int(at + 36, 4)),
            0x19 => int(at + 40, 8).zip(int(at + 48, 8)),
            // LC_SYMTAB: symbols, then the string table.
            0x2 => int(at + 16, 4).zip(int(at + 20, 4)),
            // LC_CODE_SIGNATURE.
            0x1d => int(at + 8, 4).zip(int(at + 12, 4)),
            _ => None,
        };
        if let Some((off, len)) = range {
            end = end.max(off.saturating_add(len));
        }
        if size < 8 {
            break;
        }
        at = at.saturating_add(size as usize);
    }
    Some(end)
}

// ----------------------------------------------------------------------------------- overlay

/// The part of `from..to` worth reporting: alignment padding of zeros is not.
fn meaningful(data: &[u8], from: u64, to: u64) -> Option<Region> {
    let bytes = data.get(from as usize..to as usize)?;
    (!bytes.is_empty() && (bytes.len() >= 8 || bytes.iter().any(|&b| b != 0))).then_some(Region { offset: from, size: to - from })
}

fn overlay(data: &[u8], end: u64, certificate: Option<Region>) -> Option<Region> {
    let len = data.len() as u64;
    if end >= len {
        return None;
    }
    match certificate {
        // Data may sit before the signature table or after it; show the larger.
        Some(c) if c.offset >= end => {
            let before = meaningful(data, end, c.offset);
            let after = meaningful(data, c.offset + c.size, len);
            before.into_iter().chain(after).max_by_key(|r| r.size)
        }
        Some(c) => meaningful(data, end.max(c.offset + c.size), len),
        None => meaningful(data, end, len),
    }
}

// ----------------------------------------------------------------------------------- hidden files

/// CRC-32 (IEEE), for the short headers of archives.
fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0u32, |crc, &b| (0..8).fold(crc ^ b as u32, |c, _| (c >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(c & 1))))
}

/// A 7z start header: its checksum covers the 20 bytes after it.
fn seven_zip(data: &[u8]) -> bool {
    data.starts_with(b"7z\xbc\xaf\x27\x1c\0") && data.get(12..32).is_some_and(|h| u32_at(data, 8) == Some(crc32(h)))
}

/// A RAR archive whose first header has a matching checksum. Programs that only recognise archives
/// hold the signature without one.
fn rar(data: &[u8]) -> bool {
    if data.starts_with(b"Rar!\x1a\x07\0") {
        // RAR 4: CRC16, type, flags, size; the main header is type 0x73.
        let size = u16_at(data, 12).unwrap_or(0) as usize;
        data.get(9) == Some(&0x73) && data.get(9..7 + size.max(7)).is_some_and(|h| u16_at(data, 7) == Some(crc32(h) as u16))
    } else if data.starts_with(b"Rar!\x1a\x07\x01\0") {
        // RAR 5: CRC32, then the header size as a variable-length integer and the header.
        let Some(sizes) = data.get(12..15) else { return false };
        let Some(length) = sizes.iter().position(|&b| b < 0x80) else { return false };
        let size = sizes[..=length].iter().rev().fold(0usize, |n, &b| (n << 7) | (b & 0x7f) as usize);
        size > 0 && data.get(12..12 + length + 1 + size).is_some_and(|h| u32_at(data, 8) == Some(crc32(h)))
    } else {
        false
    }
}

/// Whether a file of some kind starts here, checked further than its first bytes.
fn hidden_file(data: &[u8]) -> Option<&'static str> {
    match data.first()? {
        // A cabinet: reserved fields are zero and the format version is 1.3.
        b'M' if data.starts_with(b"MSCF\0\0\0\0") => (data.get(12..16)? == [0; 4] && data.get(24..26)? == [3, 1]).then_some("CAB"),
        b'M' => {
            let pe = u32_at(data, 0x3c)? as usize;
            (data.starts_with(b"MZ") && (0x40..0x1000).contains(&pe) && data.get(pe..)?.starts_with(b"PE\0\0")).then_some("PE")
        }
        0x7f => (data.starts_with(b"\x7fELF") && matches!(data.get(4..7)?, [1 | 2, 1 | 2, 1]) && u16_at(data, 16)? != 0).then_some("ELF"),
        b'P' => {
            // A local file header with a usual version, method and a readable name.
            let name_len = u16_at(data, 26)? as usize;
            let ok = data.starts_with(b"PK\x03\x04")
                && u16_at(data, 4)? <= 63
                && matches!(u16_at(data, 8)?, 0 | 8 | 9 | 12 | 14 | 93 | 98 | 99)
                && (1..=512).contains(&name_len)
                && data.get(30..30 + name_len)?.iter().all(|&b| b >= 0x20);
            ok.then_some("ZIP")
        }
        b'7' => seven_zip(data).then_some("7z"),
        b'R' => rar(data).then_some("RAR"),
        _ => None,
    }
}

/// What holds offset `at`, and where it ends.
fn container(at: u64, out: &FileParts, sections: &[crate::Section], len: u64) -> (&'static str, String, u64) {
    let holds = |offset: u64, size: u64| at >= offset && at - offset < size;
    if let Some(r) = out.resources.iter().find(|r| holds(r.offset, r.size)) {
        return ("resource", format!("{}/{}", r.type_name, r.name), r.offset + r.size);
    }
    if let Some(o) = out.overlay.as_ref().filter(|o| holds(o.offset, o.size)) {
        return ("overlay", String::new(), o.offset + o.size);
    }
    match sections.iter().find(|s| holds(s.offset, s.raw_size)) {
        Some(s) => ("section", clean(&s.name), s.offset.saturating_add(s.raw_size).min(len)),
        None => ("file", String::new(), len),
    }
}

fn find_embedded(data: &[u8], sections: &[crate::Section], out: &mut FileParts) {
    let len = data.len() as u64;
    // A ZIP archive has a header per member, so headers up to the end of what holds the first are
    // skipped. With the limit on the list, no crafted file makes this walk quadratic.
    let mut zip_until = 0u64;
    // Offset 0 is the file itself.
    for at in 1..data.len() {
        if !matches!(data[at], b'M' | 0x7f | b'P' | b'7' | b'R') {
            continue;
        }
        let Some(found) = hidden_file(&data[at..]) else { continue };
        if found == "ZIP" && (at as u64) < zip_until {
            continue;
        }
        let (within, place, end) = container(at as u64, out, sections, len);
        if found == "ZIP" && within != "file" {
            zip_until = end;
        }
        let room = end.saturating_sub(at as u64);
        let image = &data[at..];
        let own = match found {
            "PE" => PeHeaders::read(image).map(|p| p.image_end(image)),
            "ELF" => elf_end(image),
            _ => None,
        };
        let size = own.filter(|&n| n > 0 && n <= len - at as u64).unwrap_or(room);
        out.embedded.push(Embedded { magic: found.into(), offset: at as u64, size, within: within.into(), place });
        if out.embedded.len() >= MAX_EMBEDDED {
            break;
        }
    }
}

// -----------------------------------------------------------------------------------

/// Reads everything listed in [`FileParts`] from the loaded image.
pub fn read(bin: &Binary) -> FileParts {
    let data = bin.data();
    let info = bin.info();
    let mut out = FileParts::default();
    let mut meter = Meter { left: HASH_BUDGET, spent: false };
    let end = match info.format {
        Format::Pe => {
            let pe = PeHeaders::read(data);
            if let Some(pe) = &pe {
                out.certificate = pe.certificate(data.len());
                out.rich = read_rich(data, pe.signature);
                read_resources(data, pe, info.image_base, &mut meter, &mut out);
            }
            pe.map(|p| p.image_end(data))
        }
        Format::Elf => elf_end(data),
        Format::MachO => macho_end(data),
        // A raw image has no header to say where it ends.
        Format::Raw => None,
    };
    if let Some(region) = end.and_then(|end| overlay(data, end, out.certificate)) {
        let bytes = &data[region.offset as usize..(region.offset + region.size) as usize];
        let (entropy, sha256) = meter.measure(bytes);
        out.overlay = Some(Blob { offset: region.offset, size: region.size, entropy, sha256, magic: magic(bytes).map(str::to_string) });
    }
    if info.format != Format::Raw {
        find_embedded(data, &info.sections, &mut out);
    }
    if let Some(go) = crate::toolchain::find_go_buildinfo(data, info) {
        out.go_modules = go.deps;
    }
    if meter.spent {
        out.warnings.push("hash_budget".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::testpe::{put16, put32, TestPe, SECTION_OFFSET, SECTION_RVA};

    fn parts_of(bytes: Vec<u8>) -> FileParts {
        Binary::load("t", bytes).unwrap().parts()
    }

    /// A resource directory with `entries` of `(id, child)`; a child with the high bit is a subdirectory.
    fn directory(data: &mut [u8], at: usize, entries: &[(u32, u32)]) {
        put16(data, at + 14, entries.len() as u16);
        for (i, (id, to)) in entries.iter().enumerate() {
            put32(data, at + 16 + i * 8, *id);
            put32(data, at + 16 + i * 8 + 4, *to);
        }
    }

    const SUB: u32 = 0x8000_0000;

    /// Type → name → language → data, for each `(type id, bytes)`.
    fn with_resources(resources: &[(u32, Vec<u8>)]) -> TestPe {
        let mut data = vec![0u8; 0x2000];
        let types: Vec<(u32, u32)> = resources.iter().enumerate().map(|(i, (t, _))| (*t, SUB | (0x100 + i as u32 * 0x60))).collect();
        directory(&mut data, 0, &types);
        let mut blob = 0x800;
        for (i, (_, bytes)) in resources.iter().enumerate() {
            let base = 0x100 + i * 0x60;
            directory(&mut data, base, &[(1, SUB | (base as u32 + 0x20))]);
            directory(&mut data, base + 0x20, &[(0x409, base as u32 + 0x40)]);
            put32(&mut data, base + 0x40, SECTION_RVA + blob as u32);
            put32(&mut data, base + 0x44, bytes.len() as u32);
            data[blob..blob + bytes.len()].copy_from_slice(bytes);
            blob += bytes.len().next_multiple_of(16);
        }
        let mut pe = TestPe { data, ..TestPe::default() };
        pe.dirs[2] = (SECTION_RVA, 0x2000);
        pe
    }

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
    }

    /// A version block: `key`, a value (text or binary) and children.
    fn vblock(key: &str, value: &[u8], text: bool, children: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0u8; 6];
        b.extend(wide(key));
        b.resize(b.len().next_multiple_of(4), 0);
        b.extend_from_slice(value);
        for c in children {
            b.resize(b.len().next_multiple_of(4), 0);
            b.extend_from_slice(c);
        }
        let length = b.len() as u16;
        put16(&mut b, 0, length);
        put16(&mut b, 2, if text { value.len() as u16 / 2 } else { value.len() as u16 });
        put16(&mut b, 4, u16::from(text));
        b
    }

    fn version_resource() -> Vec<u8> {
        let mut fixed = vec![0u8; 52];
        put32(&mut fixed, 0, 0xfeef_04bd);
        put32(&mut fixed, 8, (10 << 16) | 1);
        put32(&mut fixed, 12, (19041 << 16) | 5);
        put32(&mut fixed, 16, (10 << 16) | 0);
        let strings = [("CompanyName", "Acme \u{202e}Corp"), ("ProductName", "Widget"), ("OriginalFilename", "w.exe")];
        let strings: Vec<Vec<u8>> = strings.iter().map(|(k, v)| vblock(k, &wide(v), true, &[])).collect();
        let table = vblock("040904b0", &[], true, &strings);
        let info = vblock("StringFileInfo", &[], true, &[table]);
        vblock("VS_VERSION_INFO", &fixed, false, &[info])
    }

    const MANIFEST: &str = "\u{feff}<?xml version=\"1.0\"?><assembly><!-- level=\"asInvoker\" requestedExecutionLevel -->\
        <trustInfo><requestedPrivileges><requestedExecutionLevel level='requireAdministrator' uiAccess=\"false\"/>\
        </requestedPrivileges></trustInfo><autoElevate xmlns=\"x\">true</autoElevate></assembly>";

    #[test]
    fn reads_version_manifest_and_resources() {
        let pe = with_resources(&[(16, version_resource()), (24, MANIFEST.as_bytes().to_vec()), (10, b"MZ junk".to_vec())]);
        let p = parts_of(pe.build());
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
        assert_eq!(p.file_version.as_deref(), Some("10.1.19041.5"));
        assert_eq!(p.product_version.as_deref(), Some("10.0.0.0"));
        let value = |k: &str| p.version.iter().find(|kv| kv.key == k).map(|kv| kv.value.clone());
        assert_eq!(value("CompanyName").as_deref(), Some("Acme  Corp"), "direction characters are removed");
        assert_eq!(value("OriginalFilename").as_deref(), Some("w.exe"));
        let m = p.manifest.expect("manifest");
        assert_eq!(m.level.as_deref(), Some("requireAdministrator"));
        assert_eq!((m.ui_access, m.auto_elevate), (Some(false), Some(true)));
        assert_eq!(p.resources.len(), 3);
        let rc = &p.resources[2];
        assert_eq!((rc.type_name.as_str(), rc.name.as_str(), rc.lang), ("RCDATA", "#1", Some(0x409)));
        assert_eq!((rc.size, rc.magic.as_deref()), (7, Some("MZ")));
        assert_eq!(
            rc.offset,
            (SECTION_OFFSET + 0x800 + version_resource().len().next_multiple_of(16) + MANIFEST.len().next_multiple_of(16)) as u64
        );
        assert_eq!(rc.sha256.as_deref().map(str::len), Some(64));
    }

    #[test]
    fn hostile_resource_trees_end_with_a_warning() {
        // A directory that points back to itself.
        let mut pe = TestPe { data: vec![0u8; 0x200], ..TestPe::default() };
        directory(&mut pe.data, 0, &[(3, SUB)]);
        pe.dirs[2] = (SECTION_RVA, 0x200);
        let p = parts_of(pe.build());
        assert_eq!(p.warnings, ["resource_cycle"]);
        // An entry count beyond the file and data outside the file.
        put16(&mut pe.data, 12, 0xffff);
        put16(&mut pe.data, 14, 0xffff);
        let p = parts_of(pe.build());
        assert!(p.warnings.iter().any(|w| w == "resources_truncated"), "{:?}", p.warnings);
        let mut pe = with_resources(&[(10, b"data".to_vec())]);
        put32(&mut pe.data, 0x144, 0x7fff_ffff);
        let p = parts_of(pe.build());
        assert_eq!((p.resources.len(), p.warnings), (0, vec!["resource_data_outside".to_string()]));
        // The directory points outside the file.
        let mut pe = TestPe::default();
        pe.dirs[2] = (0x7fff_0000, 0x100);
        assert_eq!(parts_of(pe.build()).warnings, ["resources_unreadable"]);
    }

    #[test]
    fn truncated_and_damaged_parts_never_panic() {
        let pe = with_resources(&[(16, version_resource()), (24, MANIFEST.as_bytes().to_vec())]);
        let base = pe.build();
        for len in 0..version_resource().len() {
            let mut out = FileParts::default();
            read_version(&version_resource()[..len], &mut out);
        }
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..1500 {
            let mut f = base.clone();
            for _ in 0..1 + rand() % 24 {
                let pos = if round % 2 == 0 { SECTION_OFFSET + (rand() as usize) % 0x1000 } else { (rand() as usize) % f.len() };
                f[pos] = rand() as u8;
            }
            if rand() % 5 == 0 {
                f.truncate((rand() as usize) % f.len());
            }
            if let Ok(bin) = Binary::load("t", f) {
                let _ = bin.parts();
            }
        }
    }

    #[test]
    fn appended_data_is_the_overlay_and_the_signature_table_is_not() {
        let mut pe = TestPe::default();
        assert!(parts_of(pe.build()).overlay.is_none());
        let end = pe.build().len();
        // A signature table appended after the image: not an overlay.
        pe.tail = vec![0u8; 0x40];
        put32(&mut pe.tail, 0, 0x40);
        pe.tail[4..8].copy_from_slice(&[0, 2, 2, 0]);
        pe.dirs[4] = (end as u32, 0x40);
        let p = parts_of(pe.build());
        assert_eq!(p.certificate.map(|c| (c.offset, c.size)), Some((end as u64, 0x40)));
        assert!(p.overlay.is_none(), "{:?}", p.overlay);
        // Data appended after the signature table is.
        pe.tail.extend_from_slice(b"PK\x03\x04\x14\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x05\0\0\0a.txt more");
        let p = parts_of(pe.build());
        let o = p.overlay.expect("overlay");
        assert_eq!((o.offset, o.magic.as_deref()), (end as u64 + 0x40, Some("ZIP")));
        assert_eq!(p.embedded.iter().map(|e| (e.magic.as_str(), e.within.as_str())).collect::<Vec<_>>(), [("ZIP", "overlay")]);
    }

    #[test]
    fn finds_programs_hidden_inside() {
        // A PE inside an RCDATA resource; "MZ" alone is not enough.
        let inner = TestPe { is64: false, ..TestPe::default() }.build();
        let mut pe = with_resources(&[(10, inner.clone())]);
        pe.data[0x1000..0x1002].copy_from_slice(b"MZ");
        let p = parts_of(pe.build());
        assert_eq!(p.embedded.len(), 1, "{:?}", p.embedded);
        let e = &p.embedded[0];
        assert_eq!((e.magic.as_str(), e.within.as_str(), e.place.as_str()), ("PE", "resource", "RCDATA/#1"));
        assert_eq!((e.offset, e.size), ((SECTION_OFFSET + 0x800) as u64, inner.len() as u64));
    }

    /// Archive signatures that stand alone (programs that sniff file types hold them) are not files.
    #[test]
    fn archives_need_a_sound_header() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        let mut seven = b"7z\xbc\xaf\x27\x1c\0\x04".to_vec();
        let start = [1u8; 20];
        seven.extend(crc32(&start).to_le_bytes());
        seven.extend(start);
        assert_eq!(hidden_file(&seven), Some("7z"));
        // RAR 5: a header of 3 bytes, after its size byte.
        let header = [3u8, 1, 0, 0];
        let mut rar5 = b"Rar!\x1a\x07\x01\0".to_vec();
        rar5.extend(crc32(&header).to_le_bytes());
        rar5.extend(header);
        assert_eq!(hidden_file(&rar5), Some("RAR"));
        // RAR 4: a 13-byte main header.
        let mut rar4 = b"Rar!\x1a\x07\0".to_vec();
        let main = [0x73u8, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0];
        rar4.extend((crc32(&main) as u16).to_le_bytes());
        rar4.extend(main);
        assert_eq!(hidden_file(&rar4), Some("RAR"));
        for bare in [&b"7z\xbc\xaf\x27\x1c\0\x04 and more of a type table"[..], b"Rar!\x1a\x07\0Rar!\x1a\x07\x01\0MSCF\0\0\0\0"] {
            for at in 0..bare.len() {
                assert_eq!(hidden_file(&bare[at..]), None, "at {at}");
            }
        }
    }

    #[test]
    fn reads_the_rich_header() {
        let key = 0x1234_5678u32;
        let mut stub = Vec::new();
        for w in [u32::from_le_bytes(*b"DanS"), 0, 0, 0, (0x0105 << 16) | 33135, 7, 0x0001_0000, 42] {
            stub.extend((w ^ key).to_le_bytes());
        }
        stub.extend(b"Rich");
        stub.extend(key.to_le_bytes());
        let p = parts_of(TestPe { stub, ..TestPe::default() }.build());
        let got: Vec<(u16, u16, u32)> = p.rich.iter().map(|r| (r.product, r.build, r.count)).collect();
        assert_eq!(got, [(0x0105, 33135, 7), (1, 0, 42)]);
    }

    #[test]
    fn elf_and_macho_ends() {
        // A 64-bit ELF with one segment of 0x200 bytes and no sections.
        let mut elf = vec![0u8; 0x200];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        put16(&mut elf, 52, 64);
        put16(&mut elf, 54, 56);
        put16(&mut elf, 56, 1);
        elf[64 + 8..64 + 16].copy_from_slice(&0u64.to_le_bytes());
        elf[64 + 32..64 + 40].copy_from_slice(&0x180u64.to_le_bytes());
        assert_eq!(elf_end(&elf), Some(0x180));
        for len in 0..elf.len() {
            let _ = elf_end(&elf[..len]);
        }
        // A 64-bit Mach-O with one segment covering 0x300 bytes.
        let mut macho = vec![0u8; 0x100];
        put32(&mut macho, 0, 0xfeed_facf);
        put32(&mut macho, 16, 1);
        put32(&mut macho, 32, 0x19);
        put32(&mut macho, 36, 72);
        macho[32 + 48..32 + 56].copy_from_slice(&0x300u64.to_le_bytes());
        assert_eq!(macho_end(&macho), Some(0x300));
        for len in 0..macho.len() {
            let _ = macho_end(&macho[..len]);
        }
    }

    #[cfg(windows)]
    #[test]
    fn notepad_says_who_made_it() {
        let Ok(bytes) = std::fs::read("C:/Windows/System32/notepad.exe") else { return };
        let p = parts_of(bytes);
        assert!(p.version.iter().any(|kv| kv.key == "CompanyName" && kv.value.contains("Microsoft")), "{:?}", p.version);
        assert!(p.manifest.is_some());
        assert!(p.certificate.is_none() || p.overlay.is_none(), "a signature table is not an overlay");
    }
}
