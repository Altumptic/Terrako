//! `paranoia parts`: what is inside a file, as text, and writing those pieces out.

use std::io::Write;
use std::path::Path;

use anyhow::{bail, Context, Result};
use paranoia_core::FileParts;

/// Most bytes written by one `--extract`: resources may overlap, so their total can far exceed the file.
const MAX_EXTRACT: u64 = 512 << 20;

/// Prints the report. Text from the file is cleaned of control characters by the engine; names
/// that could still be long or odd are quoted.
pub fn print(p: &FileParts) {
    if !p.version.is_empty() || p.file_version.is_some() {
        println!("version (as the file claims)");
        if let Some(v) = &p.file_version {
            println!("  {:<20} {v}", "fixed file version");
        }
        for kv in &p.version {
            println!("  {:<20} {}", kv.key, kv.value);
        }
    }
    if let Some(m) = &p.manifest {
        let flag = |v: Option<bool>| v.map_or("not set", |b| if b { "true" } else { "false" });
        println!(
            "manifest (file+{:#x}): level {}, uiAccess {}, autoElevate {}",
            m.offset,
            m.level.as_deref().unwrap_or("not set"),
            flag(m.ui_access),
            flag(m.auto_elevate)
        );
    }
    if let Some(c) = &p.certificate {
        println!("signature table: {} bytes at file+{:#x} (validity not checked)", c.size, c.offset);
    }
    if !p.resources.is_empty() {
        println!("resources");
        for r in &p.resources {
            println!(
                "  file+{:#010x} {:>10}  {:<14} {:<16} lang {:<5} {:<4} entropy {}  {}",
                r.offset,
                r.size,
                r.type_name,
                r.name,
                r.lang.map_or("-".into(), |l| l.to_string()),
                r.magic.as_deref().unwrap_or("-"),
                r.entropy.map_or("-".into(), |e| format!("{e:.2}")),
                r.sha256.as_deref().unwrap_or("-")
            );
        }
    }
    if let Some(o) = &p.overlay {
        println!(
            "data after the image: {} bytes at file+{:#x}, {}, entropy {}, sha256 {}",
            o.size,
            o.offset,
            o.magic.as_deref().unwrap_or("unknown type"),
            o.entropy.map_or("-".into(), |e| format!("{e:.2}")),
            o.sha256.as_deref().unwrap_or("-")
        );
    }
    if !p.embedded.is_empty() {
        println!("files found inside");
        for e in &p.embedded {
            println!("  file+{:#010x} {:>10}  {:<4} in {} {}", e.offset, e.size, e.magic, e.within, e.place);
        }
    }
    if !p.rich.is_empty() {
        println!("Rich header (tool id, build, objects)");
        for r in &p.rich {
            println!("  {:#06x}  {:>6}  {:>6}", r.product, r.build, r.count);
        }
    }
    if !p.go_modules.is_empty() {
        println!("Go modules");
        for d in &p.go_modules {
            let replaced = d.replaced_by.as_ref().map(|(n, v)| format!(" => {} {v}", n.escape_debug())).unwrap_or_default();
            println!("  {} {}{replaced}", d.path.escape_debug(), d.version.escape_debug());
        }
    }
    for w in &p.warnings {
        println!("warning: {}", warning(w));
    }
}

fn warning(id: &str) -> &str {
    match id {
        "resources_unreadable" => "the resource directory could not be read",
        "resource_cycle" => "the resource tree points back to itself",
        "resources_truncated" => "the resource tree is damaged or too large; not all of it is listed",
        "resource_data_outside" => "some resources point outside the file",
        "hash_budget" => "large data was not hashed",
        other => other,
    }
}

/// Writes every resource, the data after the image and the files found inside into `dir`, under
/// names made here (never taken from the file). Existing files are not overwritten.
pub fn extract(data: &[u8], p: &FileParts, dir: &Path) -> Result<usize> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let resources = p.resources.iter().enumerate().map(|(i, r)| {
        let kind = r.type_id.map_or_else(|| "named".to_string(), |t| format!("t{t}"));
        (format!("resource-{:04}-{kind}.bin", i + 1), r.offset, r.size)
    });
    let overlay = p.overlay.iter().map(|o| ("overlay.bin".to_string(), o.offset, o.size));
    let embedded = p
        .embedded
        .iter()
        .enumerate()
        .map(|(i, e)| (format!("embedded-{:02}-{}.bin", i + 1, e.magic.to_ascii_lowercase()), e.offset, e.size));
    let (mut written, mut total) = (0, 0u64);
    for (name, offset, size) in resources.chain(overlay).chain(embedded) {
        let Some(bytes) = usize::try_from(offset).ok().zip(usize::try_from(size).ok()).and_then(|(o, n)| data.get(o..)?.get(..n)) else {
            continue;
        };
        total += size;
        if total > MAX_EXTRACT {
            bail!("stopped after {written} files: the pieces are larger than {} MB together", MAX_EXTRACT >> 20);
        }
        let path = dir.join(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("creating {} (it must not exist yet)", path.display()))?;
        file.write_all(bytes).with_context(|| format!("writing {}", path.display()))?;
        written += 1;
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use paranoia_core::parts::{Blob, Resource};

    #[test]
    fn extracted_names_are_ours_and_nothing_is_overwritten() {
        let resource = Resource {
            type_name: "..\\..\\evil".into(),
            type_id: None,
            name: "../../etc/passwd".into(),
            lang: None,
            offset: 2,
            address: 0,
            size: 3,
            entropy: None,
            sha256: None,
            magic: None,
        };
        let parts = FileParts {
            resources: vec![resource.clone(), Resource { type_id: Some(24), offset: u64::MAX, ..resource }],
            overlay: Some(Blob { offset: 5, size: 2, entropy: None, sha256: None, magic: None }),
            ..FileParts::default()
        };
        let dir = std::env::temp_dir().join(format!("paranoia-parts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(extract(b"0123456789", &parts, &dir).unwrap(), 2);
        let mut names: Vec<String> =
            std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, ["overlay.bin", "resource-0001-named.bin"]);
        assert_eq!(std::fs::read(dir.join("resource-0001-named.bin")).unwrap(), b"234");
        assert!(extract(b"0123456789", &parts, &dir).is_err(), "existing files stay");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
