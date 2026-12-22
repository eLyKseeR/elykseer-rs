//! Directory listings of the backed up files (elykseer-ml
//! `elykseer-utils/reldirs.ml`, rules in `theories/Listing.v` and
//! `theories/Paths.v`), one entry of the meta data per directory. The
//! relfiles hold the blocks of a file, a listing holds what a directory
//! contains and the attributes of each entry.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::metacrypt::{DIRS, MetaDb};
use super::metadata::{Text, VersionJson, parse_num};
use super::utilities::sha3_256;

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/// The path of a restored file relative to the output directory: a leading
/// `/` is dropped (an absolute name is restored below the output directory,
/// like tar), names with `..` are refused.
pub fn restore_relpath(fname: &str) -> Result<String, String> {
    let parts: Vec<&str> = fname
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.contains(&"..") {
        Err(format!("file name '{}' contains '..'", fname))
    } else if parts.is_empty() {
        Err(format!("file name '{}' is empty", fname))
    } else {
        Ok(parts.join("/"))
    }
}

/// A path as it appears in the listings: "" is the top directory, "." and "/"
/// too. `None` for a path with "..".
pub fn norm_dir(path: &str) -> Option<String> {
    let parts: Vec<&str> = path
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    (!parts.contains(&"..")).then(|| parts.join("/"))
}

/// Parent and name: "a/b/c" is ("a/b", "c"), "c" is ("", "c").
fn split_dir(p: &str) -> (&str, &str) {
    p.rsplit_once('/').unwrap_or(("", p))
}

fn child(path: &str, name: &[u8]) -> String {
    let name = String::from_utf8_lossy(name);
    if path.is_empty() {
        name.into_owned()
    } else {
        format!("{}/{}", path, name)
    }
}

// ---------------------------------------------------------------------------
// Entries
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    File,
    Dir,
    Symlink,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: Vec<u8>,
    pub kind: Kind,
    /// permission bits, 0o7777
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// microseconds since the epoch
    pub mtime_us: i64,
    pub size: u64,
    /// files: of the backed up content
    pub fchecksum: String,
    /// files: key of the relation in relfiles
    pub fhash: String,
    /// symlinks
    pub target: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct EntryJson {
    name: Text,
    kind: Kind,
    mode: String,
    uid: String,
    gid: String,
    mtime_us: String,
    size: String,
    fchecksum: String,
    fhash: String,
    target: Text,
}

#[derive(Serialize, Deserialize)]
struct ListingJson {
    version: VersionJson,
    path: Text,
    entries: Vec<EntryJson>,
}

fn entry_to_json(e: &Entry) -> EntryJson {
    EntryJson {
        name: Text::from_bytes(&e.name),
        kind: e.kind,
        mode: e.mode.to_string(),
        uid: e.uid.to_string(),
        gid: e.gid.to_string(),
        mtime_us: e.mtime_us.to_string(),
        size: e.size.to_string(),
        fchecksum: e.fchecksum.clone(),
        fhash: e.fhash.clone(),
        target: Text::from_bytes(&e.target),
    }
}

fn entry_from_json(e: EntryJson) -> Result<Entry, String> {
    Ok(Entry {
        name: e.name.into_bytes()?,
        kind: e.kind,
        mode: parse_num("mode", &e.mode)?,
        uid: parse_num("uid", &e.uid)?,
        gid: parse_num("gid", &e.gid)?,
        mtime_us: parse_num("mtime_us", &e.mtime_us)?,
        size: parse_num("size", &e.size)?,
        fchecksum: e.fchecksum,
        fhash: e.fhash,
        target: e.target.into_bytes()?,
    })
}

fn entry_of(kind: Kind, meta: &std::fs::Metadata) -> Entry {
    #[cfg(unix)]
    let (mode, uid, gid, mtime_us) = {
        use std::os::unix::fs::MetadataExt;
        (
            meta.mode() & 0o7777,
            meta.uid(),
            meta.gid(),
            meta.mtime() * 1_000_000 + (meta.mtime_nsec() + 500) / 1000,
        )
    };
    #[cfg(not(unix))]
    let (mode, uid, gid, mtime_us) = {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_micros() as i64);
        (0o644, 0, 0, mtime)
    };
    Entry {
        name: Vec::new(),
        kind,
        mode,
        uid,
        gid,
        mtime_us,
        size: 0,
        fchecksum: String::new(),
        fhash: String::new(),
        target: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// The listing of a directory given by its normalised path. `None`: there is
/// none. An error is a value that cannot be read, that is not "not found".
pub fn find(meta: &MetaDb, path: &str) -> Result<Option<Vec<Entry>>, String> {
    let read = || -> Result<Option<Vec<Entry>>, String> {
        let Some(json) = meta.read(DIRS, &sha3_256(path), false)? else {
            return Ok(None);
        };
        let listing: ListingJson = serde_json::from_str(&json).map_err(|e| e.to_string())?;
        if !matches!(listing.version.major.as_str(), "0" | "1") {
            return Err(format!("version {} is not known", listing.version.major));
        }
        listing
            .entries
            .into_iter()
            .map(entry_from_json)
            .collect::<Result<_, _>>()
            .map(Some)
    };
    read().map_err(|e| format!("listing of directory '{}' is unreadable: {}", path, e))
}

/// Looks up the entries of files given as they were backed up; every listing
/// is read once.
#[derive(Default)]
pub struct Lookup(HashMap<String, Vec<Entry>>);

impl Lookup {
    pub fn entry(&mut self, meta: &MetaDb, file: &str) -> Result<Option<Entry>, String> {
        let Some(path) = norm_dir(file).filter(|p| !p.is_empty()) else {
            return Ok(None);
        };
        let (parent, name) = split_dir(&path);
        if !self.0.contains_key(parent) {
            let entries = find(meta, parent)?.unwrap_or_default();
            self.0.insert(parent.to_string(), entries);
        }
        Ok(self.0[parent]
            .iter()
            .find(|e| e.name == name.as_bytes())
            .cloned())
    }
}

// ---------------------------------------------------------------------------
// What one backup run saw
// ---------------------------------------------------------------------------

/// What is known about one name: its new entry, or only that there is still
/// something of this kind (a file that could not be read, a directory that was
/// not walked).
enum Seen {
    Entry(Box<Entry>),
    Keep(Kind),
}

#[derive(Default)]
struct Dir {
    absolute: bool,
    /// the run read the whole directory: what it did not see is gone
    walked: bool,
    names: BTreeMap<Vec<u8>, Seen>,
}

#[derive(Default)]
pub struct Scan {
    dirs: BTreeMap<String, Dir>,
}

impl Scan {
    fn dir(&mut self, path: &str, absolute: bool) -> &mut Dir {
        self.dirs.entry(path.to_string()).or_insert_with(|| Dir {
            absolute,
            ..Dir::default()
        })
    }

    fn see(&mut self, path: &str, mut what: Seen) {
        let Some(p) = norm_dir(path).filter(|p| !p.is_empty()) else {
            return;
        };
        let (parent, name) = split_dir(&p);
        if let Seen::Entry(e) = &mut what {
            e.name = name.as_bytes().to_vec();
        }
        self.dir(parent, Path::new(path).is_absolute())
            .names
            .insert(name.as_bytes().to_vec(), what);
    }

    /// A backed up file with the content that is in the meta data.
    pub fn saw_file(&mut self, path: &str, size: u64, fchecksum: &str, fhash: &str) {
        let what = match std::fs::metadata(path) {
            Ok(meta) => Seen::Entry(Box::new(Entry {
                size,
                fchecksum: fchecksum.to_string(),
                fhash: fhash.to_string(),
                ..entry_of(Kind::File, &meta)
            })),
            Err(_) => Seen::Keep(Kind::File),
        };
        self.see(path, what);
    }

    /// A file that could not be backed up keeps its previous entry.
    pub fn saw_failure(&mut self, path: &str) {
        self.see(path, Seen::Keep(Kind::File));
    }

    /// Record the content of a directory: what is not seen here is removed
    /// from its listing. Without `recursive`, the entries of subdirectories
    /// stay as they were. Call it after the files were backed up.
    pub fn saw_dir(&mut self, path: &str, recursive: bool) -> Result<(), String> {
        let Some(p) = norm_dir(path) else {
            return Err(format!(
                "directory name '{}' contains '..': it is not listed",
                path
            ));
        };
        let failed = |e: std::io::Error| format!("{}: {}", path, e);
        let entries = std::fs::read_dir(path)
            .and_then(|d| d.collect::<std::io::Result<Vec<_>>>())
            .map_err(failed)?;
        let dir = self.dir(&p, Path::new(path).is_absolute());
        dir.walked = true;
        for entry in entries {
            let name = entry.file_name().as_encoded_bytes().to_vec();
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            let new = |kind| Entry {
                name: name.clone(),
                ..entry_of(kind, &meta)
            };
            let what = if meta.is_symlink() {
                let Ok(target) = std::fs::read_link(entry.path()) else {
                    continue;
                };
                Seen::Entry(Box::new(Entry {
                    target: target.into_os_string().into_encoded_bytes(),
                    ..new(Kind::Symlink)
                }))
            } else if meta.is_dir() {
                if recursive {
                    Seen::Entry(Box::new(new(Kind::Dir)))
                } else {
                    Seen::Keep(Kind::Dir)
                }
            } else if meta.is_file() && !dir.names.contains_key(&name) {
                // the backup of the file has recorded it, unless it appeared since
                Seen::Keep(Kind::File)
            } else {
                continue;
            };
            dir.names.insert(name, what);
        }
        Ok(())
    }

    /// The directories above those that were seen must list them.
    fn add_parents(&mut self) {
        let seen: Vec<(String, bool)> = self
            .dirs
            .iter()
            .map(|(p, d)| (p.clone(), d.absolute))
            .collect();
        for (mut path, absolute) in seen {
            while !path.is_empty() {
                let (parent, name) = split_dir(&path);
                let (parent, name) = (parent.to_string(), name.as_bytes().to_vec());
                let dir = self.dir(&parent, absolute);
                let listed =
                    matches!(dir.names.get(&name), Some(Seen::Entry(e)) if e.kind == Kind::Dir);
                let on_disk = if absolute {
                    format!("/{}", path)
                } else {
                    path.clone()
                };
                if !listed && let Ok(meta) = std::fs::metadata(on_disk) {
                    let entry = Entry {
                        name: name.clone(),
                        ..entry_of(Kind::Dir, &meta)
                    };
                    dir.names.insert(name, Seen::Entry(Box::new(entry)));
                }
                path = parent;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Changes
// ---------------------------------------------------------------------------

/// The entry of a name in the new listing (`Listing.v`, `decide`).
fn decide(walked: bool, prev: Option<&Entry>, seen: Option<&Seen>) -> Option<Entry> {
    let unseen = || if walked { None } else { prev.cloned() };
    match seen {
        Some(Seen::Entry(e)) => Some((**e).clone()),
        Some(Seen::Keep(kind)) => prev.filter(|p| p.kind == *kind).cloned().or_else(unseen),
        None => unseen(),
    }
}

/// The listings to write or, with `None`, to remove; removals first.
#[derive(Debug, Default)]
pub struct Changes {
    updates: Vec<(String, Option<Vec<Entry>>)>,
    /// the unreadable listings that are replaced
    pub repaired: Vec<String>,
}

/// Remove the listing of a directory and of those below it. The entries of a
/// damaged listing cannot be read: only that one goes.
fn removals(
    meta: &MetaDb,
    path: &str,
    repair: bool,
    gone: &mut Changes,
    refused: &mut Vec<String>,
) {
    match find(meta, path) {
        Ok(None) => {}
        Err(msg) if repair => {
            gone.repaired.push(msg);
            gone.updates.push((path.to_string(), None));
        }
        Err(msg) => refused.push(msg),
        Ok(Some(entries)) => {
            gone.updates.push((path.to_string(), None));
            for e in entries.iter().filter(|e| e.kind == Kind::Dir) {
                removals(meta, &child(path, &e.name), repair, gone, refused);
            }
        }
    }
}

/// The changes that bring the listings up to date. An unreadable listing is
/// never written over, the error names each of them; only with `repair` they
/// are replaced.
pub fn changes(mut scan: Scan, meta: &MetaDb, repair: bool) -> Result<Changes, String> {
    scan.add_parents();
    let mut gone = Changes::default();
    let mut writes = Vec::new();
    let mut refused = Vec::new();
    for (path, dir) in &scan.dirs {
        let (old, damaged) = match find(meta, path) {
            Ok(l) => (l, None),
            Err(msg) => (None, Some(msg)),
        };
        let previous: BTreeMap<&[u8], &Entry> = old
            .iter()
            .flatten()
            .map(|e| (e.name.as_slice(), e))
            .collect();
        let mut names: Vec<&[u8]> = previous.keys().copied().collect();
        names.extend(dir.names.keys().map(Vec::as_slice));
        names.sort_unstable();
        names.dedup();
        let entries: Vec<Entry> = names
            .iter()
            .filter_map(|n| decide(dir.walked, previous.get(n).copied(), dir.names.get(*n)))
            .collect();
        // a name that was a directory and is not one now takes its listing along
        for e in old.iter().flatten().filter(|e| e.kind == Kind::Dir) {
            let still = entries
                .iter()
                .any(|n| n.name == e.name && n.kind == Kind::Dir);
            if !still {
                removals(meta, &child(path, &e.name), repair, &mut gone, &mut refused);
            }
        }
        match damaged {
            Some(msg) if !repair => refused.push(msg),
            Some(msg) => {
                gone.repaired.push(msg);
                writes.push((path.clone(), Some(entries)));
            }
            None if old.as_ref() != Some(&entries) => writes.push((path.clone(), Some(entries))),
            None => {}
        }
    }
    if !refused.is_empty() {
        return Err(format!(
            "{}\nnothing is written; to replace the unreadable listings run with --repair",
            refused.join("\n")
        ));
    }
    // removals first: a listing that is written again wins
    gone.updates.append(&mut writes);
    Ok(gone)
}

/// Store the changes.
pub fn apply(meta: &MetaDb, changes: &Changes) -> Result<(), String> {
    for (path, entries) in &changes.updates {
        let id = sha3_256(path);
        match entries {
            None => meta.remove(DIRS, &id)?,
            Some(entries) => {
                let listing = ListingJson {
                    version: VersionJson::current(),
                    path: Text::from_bytes(path.as_bytes()),
                    entries: entries.iter().map(entry_to_json).collect(),
                };
                let json = serde_json::to_string(&listing).map_err(|e| e.to_string())?;
                meta.write(DIRS, &id, &json)?;
            }
        }
    }
    Ok(())
}
