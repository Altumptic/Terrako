//! Deterministic, git-friendly directory export and import for the function
//! knowledge base (`memory.redb`).
//!
//! Layout inside the export directory:
//!
//! - `manifest.json` — format identifier (`paranoia-kb-git/1`) and counts;
//! - `sources/<sha256>.json` — source file metadata (`SourceInfo`);
//! - `functions/<identity_hex>.json` — one pretty-printed [`KnownFunction`] per file.
//!
//! Analysts can commit this directory to a local or private git repository and merge
//! independent edits per function without touching binary code or raw strings.
//!
//! Export writes only into an empty place or a previous export (`manifest.json` with
//! this format), and removes only files that this knowledge base itself wrote there
//! earlier: a colleague's files that were pulled but not imported stay.
//!
//! The folder is shared, so its contents are untrusted: export refuses to write through a
//! link, and import reads only ordinary files of a limited size and number.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use paranoia_core::memory::KnownFunction;
use serde::{Deserialize, Serialize};

use crate::knowledge::{Knowledge, SourceInfo};
use crate::{Error, Result};

pub const GIT_SYNC_FORMAT: &str = "paranoia-kb-git/1";

/// Largest file read from a synced folder. One remembered function is a few kilobytes.
const MAX_FILE_BYTES: usize = 1 << 20;
/// Most `.json` files read from one folder of it.
const MAX_FILES: usize = 200_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncManifest {
    pub format: String,
    pub functions: usize,
    pub sources: usize,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct SyncExportStats {
    pub functions: usize,
    pub sources: usize,
    pub removed_stale: usize,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct SyncImportStats {
    pub added: usize,
    pub updated: usize,
    pub merged: usize,
    pub sources_seen: usize,
    /// Entries named `*.json` that are links or not ordinary files, and were not read.
    #[serde(default)]
    pub skipped: usize,
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Stable file stem for one remembered function (matches `knowledge.rs` identity).
fn function_key(k: &KnownFunction) -> u64 {
    let exact = k.print.exact ^ k.print.size as u64;
    fnv1a(k.name.as_bytes()) ^ exact.rotate_left(17)
}

fn sanitize_filename(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
    if cleaned.is_empty() {
        format!("{:016x}", fnv1a(raw.as_bytes()))
    } else {
        cleaned
    }
}

/// A path for a message. A file name from a shared folder may hold control or
/// direction-changing characters, which must not reach a terminal as they are.
fn shown(path: &Path) -> String {
    path.display()
        .to_string()
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn fail<T>(path: &Path, why: impl std::fmt::Display) -> Result<T> {
    Err(Error::Db(format!("{}: {why}", shown(path))))
}

/// What is at `path`, without following a link there; `None` when nothing is.
fn entry_type(path: &Path) -> Result<Option<std::fs::FileType>> {
    match std::fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m.file_type())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => fail(path, e),
    }
}

/// Refuses a link (on Windows also a junction) or the wrong kind of entry where a folder or a
/// file of the export belongs: writing there would change something outside the folder.
fn check_plain(path: &Path, folder: bool) -> Result<()> {
    match entry_type(path)? {
        None => Ok(()),
        Some(t) if t.is_symlink() => fail(path, "is a link; a synced folder must hold ordinary files and folders only"),
        Some(t) if folder && t.is_dir() => Ok(()),
        Some(t) if !folder && t.is_file() => Ok(()),
        Some(_) => fail(path, if folder { "is not a folder" } else { "is not an ordinary file" }),
    }
}

/// The text of an ordinary file of at most [`MAX_FILE_BYTES`].
fn read_small(path: &Path) -> Result<String> {
    match entry_type(path)? {
        Some(t) if t.is_file() => {}
        Some(_) => return fail(path, "is a link or not an ordinary file"),
        None => return fail(path, "no such file"),
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path).and_then(|f| f.take(MAX_FILE_BYTES as u64 + 1).read_to_end(&mut bytes)).or_else(|e| fail(path, e))?;
    if bytes.len() > MAX_FILE_BYTES {
        return fail(path, "is larger than 1 MiB");
    }
    String::from_utf8(bytes).or_else(|_| fail(path, "is not UTF-8 text"))
}

/// Writes `text` to a new file beside `dir/name` and renames it into place, so that a link
/// planted at the target is replaced rather than written through, and a stop halfway leaves
/// the old file.
fn replace_file(dir: &Path, name: &str, text: &str) -> Result<()> {
    let target = dir.join(name);
    let temp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&temp);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .and_then(|()| std::fs::rename(&temp, &target));
    written.or_else(|e| {
        let _ = std::fs::remove_file(&temp);
        fail(&target, e)
    })
}

/// The `.json` entries of an export's sub-folder: the ordinary files, and how many others there
/// are. A missing folder is empty; a linked one is refused.
fn json_files(folder: &Path) -> Result<(Vec<PathBuf>, usize)> {
    match entry_type(folder)? {
        Some(t) if t.is_dir() => {}
        Some(t) if t.is_symlink() => return fail(folder, "is a link; a synced folder must hold ordinary files and folders only"),
        _ => return Ok((Vec::new(), 0)),
    }
    let mut files = Vec::new();
    let mut others = 0;
    for entry in std::fs::read_dir(folder).or_else(|e| fail(folder, e))? {
        let entry = entry.or_else(|e| fail(folder, e))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if files.len() + others >= MAX_FILES {
            return fail(folder, format!("holds more than {MAX_FILES} .json files"));
        }
        // The entry's own type: a link is not followed.
        if entry.file_type().or_else(|e| fail(&path, e))?.is_file() {
            files.push(path);
        } else {
            others += 1;
        }
    }
    files.sort();
    Ok((files, others))
}

/// Refuses a directory that is not a previous export and already holds files that
/// export would mix with.
fn check_export_target(dir: &Path) -> Result<()> {
    let refuse =
        |why: String| Err(Error::Db(format!("not exporting to {}: {why}; use an empty directory or a previous export", dir.display())));
    let manifest = dir.join("manifest.json");
    match entry_type(&manifest)? {
        Some(_) => match serde_json::from_str::<SyncManifest>(&read_small(&manifest)?) {
            Ok(m) if m.format == GIT_SYNC_FORMAT => Ok(()),
            _ => refuse(format!("its manifest.json is not a `{GIT_SYNC_FORMAT}` manifest")),
        },
        None => {
            for sub in ["functions", "sources"] {
                let Ok(rd) = std::fs::read_dir(dir.join(sub)) else { continue };
                if rd.filter_map(|e| e.ok()).any(|e| e.path().extension().is_some_and(|x| x == "json")) {
                    return refuse(format!("`{sub}` has .json files and there is no manifest.json"));
                }
            }
            Ok(())
        }
    }
}

/// Removes the files in `previous` (paths this export wrote earlier) that are not in `keep`.
fn prune_stale(dir: &Path, previous: &BTreeSet<String>, keep: &BTreeSet<String>) -> Result<usize> {
    let mut removed = 0;
    for name in previous.difference(keep) {
        match std::fs::remove_file(dir.join(name)) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::Db(e.to_string())),
        }
    }
    Ok(removed)
}

/// Merges `incoming` into `existing`, keeping non-empty annotations from both sides.
/// Returns `(merged_function, changed)`.
fn merge_known(existing: &KnownFunction, incoming: &KnownFunction) -> (KnownFunction, bool) {
    let mut out = existing.clone();
    let mut changed = false;

    if out.comment.as_deref().unwrap_or("").trim().is_empty() && !incoming.comment.as_deref().unwrap_or("").trim().is_empty() {
        out.comment = incoming.comment.clone();
        changed = true;
    }
    if out.proto.as_deref().unwrap_or("").trim().is_empty() && !incoming.proto.as_deref().unwrap_or("").trim().is_empty() {
        out.proto = incoming.proto.clone();
        changed = true;
    }
    for (k, v) in &incoming.var_names {
        if !out.var_names.contains_key(k) {
            out.var_names.insert(k.clone(), v.clone());
            changed = true;
        }
    }
    for (k, v) in &incoming.var_types {
        if !out.var_types.contains_key(k) {
            out.var_types.insert(k.clone(), v.clone());
            changed = true;
        }
    }
    for (off, text) in &incoming.comments {
        if !out.comments.iter().any(|(o, _)| o == off) {
            out.comments.push((*off, text.clone()));
            changed = true;
        }
    }
    out.comments.sort_by_key(|(o, _)| *o);

    if out.types.trim().is_empty() && !incoming.types.trim().is_empty() {
        out.types = incoming.types.clone();
        changed = true;
    } else if !incoming.types.trim().is_empty() && !out.types.contains(incoming.types.trim()) {
        out.types = format!("{}\n\n{}", out.types.trim_end(), incoming.types.trim());
        changed = true;
    }

    (out, changed)
}

impl Knowledge {
    /// Exports every remembered function and source record into a deterministic,
    /// git-friendly directory layout (`manifest.json`, `sources/`, `functions/`).
    pub fn export_dir(&self, dir: impl AsRef<Path>) -> Result<SyncExportStats> {
        let dir = dir.as_ref();
        let sources_dir = dir.join("sources");
        let funcs_dir = dir.join("functions");
        check_plain(&dir.join("manifest.json"), false)?;
        check_plain(&sources_dir, true)?;
        check_plain(&funcs_dir, true)?;
        check_export_target(dir)?;
        std::fs::create_dir_all(&sources_dir).map_err(|e| Error::Db(e.to_string()))?;
        std::fs::create_dir_all(&funcs_dir).map_err(|e| Error::Db(e.to_string()))?;

        let all = self.all()?;
        let stats = self.stats()?;
        let mut sorted_sources: Vec<SourceInfo> = stats.sources;
        sorted_sources.sort_by(|a, b| a.sha256.cmp(&b.sha256));

        // Everything is prepared and every target checked before the first write.
        let mut functions: BTreeMap<String, String> = BTreeMap::new();
        for k in &all {
            let text = format!("{}\n", serde_json::to_string_pretty(k)?);
            if text.len() > MAX_FILE_BYTES {
                return Err(Error::Db(format!(
                    "function `{}` is too large to export: import reads files up to 1 MiB",
                    k.name.escape_debug()
                )));
            }
            functions.insert(format!("{:016x}.json", function_key(k)), text);
        }
        let mut sources: BTreeMap<String, String> = BTreeMap::new();
        for s in &sorted_sources {
            sources.insert(format!("{}.json", sanitize_filename(&s.sha256)), format!("{}\n", serde_json::to_string_pretty(s)?));
        }
        for (folder, files) in [(&funcs_dir, &functions), (&sources_dir, &sources)] {
            for name in files.keys() {
                check_plain(&folder.join(name), false)?;
            }
        }

        // Written first, so an export that stops halfway can be run again.
        let manifest = SyncManifest { format: GIT_SYNC_FORMAT.into(), functions: all.len(), sources: sorted_sources.len() };
        replace_file(dir, "manifest.json", &format!("{}\n", serde_json::to_string_pretty(&manifest)?))?;

        let target = std::fs::canonicalize(dir).map_err(|e| Error::Db(e.to_string()))?.to_string_lossy().into_owned();
        let previous = self.written_to(&target)?;

        let mut written = BTreeSet::new();
        for (folder, sub, files) in [(&funcs_dir, "functions", &functions), (&sources_dir, "sources", &sources)] {
            for (name, text) in files {
                replace_file(folder, name, text)?;
                written.insert(format!("{sub}/{name}"));
            }
        }

        let removed_stale = prune_stale(dir, &previous, &written)?;
        self.record_written(&target, &written)?;

        Ok(SyncExportStats { functions: all.len(), sources: sorted_sources.len(), removed_stale })
    }

    /// Imports and merges a git-friendly directory written by [`Knowledge::export_dir`].
    /// Refuses directories with an unsupported format version.
    pub fn import_dir(&self, dir: impl AsRef<Path>) -> Result<SyncImportStats> {
        let dir = dir.as_ref();
        let manifest_path = dir.join("manifest.json");
        let manifest: SyncManifest = serde_json::from_str(&read_small(&manifest_path)?).or_else(|e| fail(&manifest_path, e))?;
        if manifest.format != GIT_SYNC_FORMAT {
            return Err(Error::Db(format!(
                "unsupported knowledge base sync format `{}` (expected `{GIT_SYNC_FORMAT}`)",
                manifest.format.escape_debug()
            )));
        }

        let mut existing: BTreeMap<u64, KnownFunction> = self.all()?.into_iter().map(|k| (function_key(&k), k)).collect();
        let mut to_learn: Vec<KnownFunction> = Vec::new();
        let mut out = SyncImportStats::default();

        let (paths, skipped) = json_files(&dir.join("functions"))?;
        out.skipped = skipped;
        for p in paths {
            let incoming: KnownFunction = serde_json::from_str(&read_small(&p)?).or_else(|e| fail(&p, e))?;
            let key = function_key(&incoming);
            if let Some(prev) = existing.get(&key) {
                let (merged, changed) = merge_known(prev, &incoming);
                if changed {
                    existing.insert(key, merged.clone());
                    to_learn.push(merged);
                    out.merged += 1;
                }
            } else {
                existing.insert(key, incoming.clone());
                to_learn.push(incoming);
                out.added += 1;
            }
        }

        if !to_learn.is_empty() {
            let s = self.learn(&to_learn)?;
            out.updated = s.updated;
        }

        let (sources, skipped) = json_files(&dir.join("sources"))?;
        out.sources_seen = sources.len();
        out.skipped += skipped;

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use paranoia_core::memory::Fingerprint;

    fn sample_fn(name: &str, exact: u64, comment: Option<&str>, var: Option<(&str, &str)>, proto: Option<&str>) -> KnownFunction {
        let mut var_names = BTreeMap::new();
        if let Some((k, v)) = var {
            var_names.insert(k.to_string(), v.to_string());
        }
        KnownFunction {
            name: name.into(),
            comment: comment.map(str::to_string),
            var_names,
            var_types: BTreeMap::new(),
            proto: proto.map(str::to_string),
            types: String::new(),
            comments: Vec::new(),
            calls: Vec::new(),
            print: Fingerprint {
                size: 80,
                instructions: 24,
                blocks: 3,
                edges: 4,
                back_edges: 0,
                calls: 1,
                exact,
                shape: exact ^ 3,
                minhash: (0..64).collect(),
                anchors: vec![1, 2],
            },
            source: "sample.exe".into(),
            source_sha256: "abc123".into(),
        }
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("paranoia-sync-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn export_leaves_a_directory_that_is_not_an_export_alone() {
        let base = scratch("foreign");
        let kb = Knowledge::open(base.join("kb.redb")).unwrap();
        kb.learn(&[sample_fn("f", 1, None, None, None)]).unwrap();
        for (name, sub) in [("a", "functions"), ("b", "sources")] {
            let project = base.join(name);
            std::fs::create_dir_all(project.join(sub)).unwrap();
            std::fs::write(project.join(sub).join("mine.json"), "{}").unwrap();
            assert!(kb.export_dir(&project).is_err());
            assert!(project.join(sub).join("mine.json").exists());
            assert!(!project.join("manifest.json").exists());
        }
        // Someone else's manifest.json.
        let web = base.join("web");
        std::fs::create_dir_all(&web).unwrap();
        std::fs::write(web.join("manifest.json"), r#"{"name":"app"}"#).unwrap();
        assert!(kb.export_dir(&web).is_err());
        assert_eq!(std::fs::read_to_string(web.join("manifest.json")).unwrap(), r#"{"name":"app"}"#);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn export_prunes_only_what_it_wrote() {
        let base = scratch("prune");
        let kb = Knowledge::open(base.join("kb.redb")).unwrap();
        let mut gone = sample_fn("gone", 7, None, None, None);
        gone.source_sha256 = "dead".into();
        kb.learn(&[sample_fn("stays", 1, None, None, None), gone]).unwrap();
        let repo = base.join("repo");
        kb.export_dir(&repo).unwrap();
        // A colleague's files, pulled into the repository but not imported.
        let theirs = [repo.join("functions/00000000000000aa.json"), repo.join("sources/feed.json"), repo.join("functions/notes.json")];
        for f in &theirs {
            std::fs::write(f, "{}").unwrap();
        }
        assert_eq!(kb.forget_source("dead").unwrap(), 1);
        let again = kb.export_dir(&repo).unwrap();
        assert_eq!(again.removed_stale, 2, "the forgotten function and its source");
        assert!(theirs.iter().all(|f| f.exists()));
        assert_eq!(std::fs::read_dir(repo.join("functions")).unwrap().count(), 3);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn two_analysts_sync_and_merge_without_data_loss() {
        let base = std::env::temp_dir().join(format!("paranoia-sync-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let kb_a = Knowledge::open(base.join("a.redb")).unwrap();
        let kb_b = Knowledge::open(base.join("b.redb")).unwrap();
        let repo = base.join("git-kb");

        let f_a = sample_fn("parse_packet", 42, Some("parses header"), Some(("a1", "buf")), None);
        let f_only_a = sample_fn("check_crc", 99, Some("crc32"), None, None);
        kb_a.learn(&[f_a, f_only_a]).unwrap();

        let f_b = sample_fn("parse_packet", 42, None, Some(("a2", "len")), Some("int parse_packet(char *buf, int len)"));
        let f_only_b = sample_fn("send_reply", 101, Some("socket send"), None, None);
        kb_b.learn(&[f_b, f_only_b]).unwrap();

        // Analyst A exports to repo; Analyst B imports (merges parse_packet, adds check_crc).
        let exp = kb_a.export_dir(&repo).unwrap();
        assert_eq!(exp.functions, 2);
        let imp = kb_b.import_dir(&repo).unwrap();
        assert_eq!(imp.added, 1);
        assert_eq!(imp.merged, 1);

        // Verify merged parse_packet in B kept BOTH analysts' contributions.
        let all_b = kb_b.all().unwrap();
        let merged = all_b.iter().find(|k| k.name == "parse_packet").unwrap();
        assert_eq!(merged.comment.as_deref(), Some("parses header"));
        assert_eq!(merged.proto.as_deref(), Some("int parse_packet(char *buf, int len)"));
        assert_eq!(merged.var_names.get("a1").map(String::as_str), Some("buf"));
        assert_eq!(merged.var_names.get("a2").map(String::as_str), Some("len"));

        // Analyst B exports back; Analyst A imports and gets all 3 functions with merged fields.
        kb_b.export_dir(&repo).unwrap();
        let imp_a = kb_a.import_dir(&repo).unwrap();
        assert_eq!(imp_a.added, 1);
        assert_eq!(imp_a.merged, 1);
        assert_eq!(kb_a.stats().unwrap().functions, 3);

        // Future format is refused cleanly.
        std::fs::write(repo.join("manifest.json"), r#"{"format":"paranoia-kb-git/999","functions":0,"sources":0}"#).unwrap();
        assert!(kb_a.import_dir(&repo).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    /// A folder link: a symlink, or on Windows a junction, which needs no special right.
    fn link_folder(target: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).is_ok()
        }
        #[cfg(windows)]
        {
            std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(link).arg(target).output().is_ok_and(|o| o.status.success())
        }
    }

    /// A file link; `false` where the system does not let this user make one.
    fn link_file(target: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(target, link).is_ok()
        }
    }

    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    #[test]
    fn export_never_writes_through_a_link() {
        let base = scratch("export-links");
        let kb = Knowledge::open(base.join("kb.redb")).unwrap();
        kb.learn(&[sample_fn("f", 1, None, None, None)]).unwrap();
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        // The folders of an export replaced by links to somewhere else.
        for sub in ["functions", "sources"] {
            let repo = base.join(format!("repo-{sub}"));
            kb.export_dir(&repo).unwrap();
            std::fs::remove_dir_all(repo.join(sub)).unwrap();
            assert!(link_folder(&outside, &repo.join(sub)), "cannot make a folder link to test with");
            let err = kb.export_dir(&repo).unwrap_err().to_string();
            assert!(err.contains(sub) && err.contains("is a link"), "{err}");
            assert!(names_in(&outside).is_empty(), "nothing was written outside the folder");
        }
        // One file of it replaced by a link to a file of the user's.
        let repo = base.join("repo-file");
        kb.export_dir(&repo).unwrap();
        let victim = base.join("victim.txt");
        std::fs::write(&victim, "mine").unwrap();
        for name in ["manifest.json".to_string(), format!("functions/{}", names_in(&repo.join("functions"))[0])] {
            let at = repo.join(&name);
            let real = std::fs::read(&at).unwrap();
            std::fs::remove_file(&at).unwrap();
            if link_file(&victim, &at) {
                let err = kb.export_dir(&repo).unwrap_err().to_string();
                assert!(err.contains("is a link"), "{err}");
                assert_eq!(std::fs::read_to_string(&victim).unwrap(), "mine");
                std::fs::remove_file(&at).unwrap();
            }
            std::fs::write(&at, real).unwrap();
        }
        // An ordinary export still replaces its files and leaves no temporary ones.
        kb.export_dir(&repo).unwrap();
        assert_eq!(names_in(&repo), ["functions", "manifest.json", "sources"]);
        assert!(names_in(&repo.join("functions")).iter().all(|n| n.ends_with(".json")));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn import_skips_links_and_names_a_bad_file() {
        let base = scratch("import-hostile");
        let kb = Knowledge::open(base.join("kb.redb")).unwrap();
        kb.learn(&[sample_fn("f", 1, None, None, None)]).unwrap();
        let repo = base.join("repo");
        kb.export_dir(&repo).unwrap();
        let other = Knowledge::open(base.join("other.redb")).unwrap();
        let funcs = repo.join("functions");

        // A link that looks like a function file is not followed.
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        assert!(link_folder(&outside, &funcs.join("linked.json")), "cannot make a folder link to test with");
        let mut links = 1;
        let secret = base.join("secret.json");
        std::fs::write(&secret, "{}").unwrap();
        links += usize::from(link_file(&secret, &funcs.join("secret.json")));
        let stats = other.import_dir(&repo).unwrap();
        assert_eq!((stats.added, stats.skipped), (1, links));

        // Too large, and not JSON (a Git conflict left in the file): the message names the file.
        let big = funcs.join("zz-big.json");
        std::fs::write(&big, vec![b' '; MAX_FILE_BYTES + 1]).unwrap();
        let err = other.import_dir(&repo).unwrap_err().to_string();
        assert!(err.contains("zz-big.json") && err.contains("larger than 1 MiB"), "{err}");
        std::fs::remove_file(&big).unwrap();
        std::fs::write(funcs.join("zz-conflict.json"), "<<<<<<< HEAD\n{}\n").unwrap();
        let err = other.import_dir(&repo).unwrap_err().to_string();
        assert!(err.contains("zz-conflict.json"), "{err}");

        // A linked `functions` folder, or a manifest that is too large, is refused.
        std::fs::rename(&funcs, repo.join("real")).unwrap();
        assert!(link_folder(&repo.join("real"), &funcs));
        let err = other.import_dir(&repo).unwrap_err().to_string();
        assert!(err.contains("functions") && err.contains("is a link"), "{err}");
        std::fs::write(repo.join("manifest.json"), vec![b' '; MAX_FILE_BYTES + 1]).unwrap();
        let err = other.import_dir(&repo).unwrap_err().to_string();
        assert!(err.contains("manifest.json") && err.contains("larger than 1 MiB"), "{err}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_path_in_a_message_has_no_control_characters() {
        let shown = shown(Path::new("a\u{1b}[2J\u{202e}b.json"));
        assert!(shown.chars().all(|c| !c.is_control() && c != '\u{202e}'), "{shown}");
        assert!(shown.ends_with("b.json"));
    }
}
