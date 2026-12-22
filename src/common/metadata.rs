use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::assembly::{BlockInformation, KeyInformation};
use crate::common::filesupport::FileInformation;
use crate::common::keys::{Key128, Key256};
use crate::common::metacrypt::{MetaDb, RELFILES, RELKEYS};
use crate::common::utilities::is_hex_id;
use crate::processor::Processor;

// ---------------------------------------------------------------------------
// JSON documents (relkeys, relfiles); all values are JSON strings
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
pub(crate) struct VersionJson {
    pub(crate) major: String,
    minor: String,
    build: String,
}

impl VersionJson {
    pub(crate) fn current() -> Self {
        VersionJson {
            major: env!("CARGO_PKG_VERSION_MAJOR").to_string(),
            minor: env!("CARGO_PKG_VERSION_MINOR").to_string(),
            build: env!("CARGO_PKG_VERSION_PATCH").to_string(),
        }
    }
}

/// A string that may not be UTF-8, which a file name may be: such bytes are
/// kept in base64.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum Text {
    Utf8(String),
    Encoded { base64: String },
}

impl Text {
    pub(crate) fn from_bytes(b: &[u8]) -> Self {
        match std::str::from_utf8(b) {
            Ok(s) => Text::Utf8(s.to_string()),
            Err(_) => Text::Encoded {
                base64: BASE64.encode(b),
            },
        }
    }

    pub(crate) fn into_bytes(self) -> Result<Vec<u8>, String> {
        match self {
            Text::Utf8(s) => Ok(s.into_bytes()),
            Text::Encoded { base64 } => BASE64
                .decode(base64)
                .map_err(|e| format!("invalid base64: {}", e)),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct KeysJson {
    ivec: String,
    pkey: String,
    localnchunks: String,
}

impl Drop for KeysJson {
    fn drop(&mut self) {
        self.ivec.zeroize();
        self.pkey.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct RelKeyJson {
    version: VersionJson,
    keys: KeysJson,
}

#[derive(Serialize, Deserialize)]
struct FileInformationJson {
    fname: Text,
    fhash: String,
    fsize: String,
    fowner: String,
    fpermissions: String,
    fmodified: String,
    fchecksum: String,
}

#[derive(Serialize, Deserialize)]
struct BlockJson {
    blockid: String,
    bchecksum: String,
    blocksize: String,
    filepos: String,
    blockaid: String,
    blockapos: String,
}

#[derive(Serialize, Deserialize)]
struct RelFileJson {
    version: VersionJson,
    fileinformation: FileInformationJson,
    blocks: Vec<BlockJson>,
}

pub(crate) fn parse_num<T: std::str::FromStr>(field: &str, v: &str) -> Result<T, String> {
    v.parse::<T>()
        .map_err(|_| format!("invalid value for '{}': {:?}", field, v))
}

impl BlockJson {
    fn from_block(fb: &BlockInformation) -> Self {
        BlockJson {
            blockid: fb.blockid.to_string(),
            bchecksum: fb.bchecksum.clone(),
            blocksize: fb.blocksize.to_string(),
            filepos: fb.filepos.to_string(),
            blockaid: fb.blockaid.clone(),
            blockapos: fb.blockapos.to_string(),
        }
    }

    fn to_block(&self) -> Result<BlockInformation, String> {
        if !is_hex_id(&self.blockaid) {
            return Err(format!("invalid blockaid: {:?}", self.blockaid));
        }
        Ok(BlockInformation {
            blockid: parse_num("blockid", &self.blockid)?,
            bchecksum: self.bchecksum.clone(),
            blocksize: parse_num("blocksize", &self.blocksize)?,
            filepos: parse_num("filepos", &self.filepos)?,
            blockaid: self.blockaid.clone(),
            blockapos: parse_num("blockapos", &self.blockapos)?,
        })
    }
}

impl FileInformationJson {
    fn from_fileinformation(fi: &FileInformation) -> Self {
        FileInformationJson {
            fname: Text::Utf8(fi.fname.clone()),
            fhash: fi.fhash.clone(),
            fsize: fi.fsize.to_string(),
            fowner: fi.fowner.clone(),
            fpermissions: format!("{:o}", fi.fpermissions),
            fmodified: fi.fmodified.clone(),
            fchecksum: fi.fchecksum.clone(),
        }
    }

    fn into_fileinformation(self) -> Result<FileInformation, String> {
        Ok(FileInformation {
            // a name that is not UTF-8 is only known approximately
            fname: String::from_utf8_lossy(&self.fname.into_bytes()?).into_owned(),
            fhash: self.fhash.clone(),
            fowner: self.fowner.clone(),
            fsize: parse_num("fsize", &self.fsize)?,
            fpermissions: u64::from_str_radix(&self.fpermissions, 8).map_err(|_| {
                format!("invalid value for 'fpermissions': {:?}", self.fpermissions)
            })?,
            fmodified: self.fmodified.clone(),
            fchecksum: self.fchecksum.clone(),
        })
    }
}

// ---------------------------------------------------------------------------
// JSON reading helpers
// ---------------------------------------------------------------------------

/// Parse a relfiles JSON document into its file information and blocks.
/// Every `blockaid` must be a 64-char hex id.
pub fn parse_relfile_json(json: &str) -> Result<(FileInformation, Vec<BlockInformation>), String> {
    let doc: RelFileJson =
        serde_json::from_str(json).map_err(|e| format!("invalid relfiles JSON: {}", e))?;
    let fi = doc.fileinformation.into_fileinformation()?;
    let blocks = doc
        .blocks
        .iter()
        .map(BlockJson::to_block)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((fi, blocks))
}

/// Parse block objects from the "blocks" array in the relfiles JSON.
pub fn parse_blocks_json(json: &str) -> Result<Vec<BlockInformation>, String> {
    parse_relfile_json(json).map(|(_, blocks)| blocks)
}

/// File information and blocks of a file. `Ok(None)`: there is no entry.
/// An error is an entry that cannot be read.
pub fn read_relfile_json(
    meta: &MetaDb,
    fhash: &str,
) -> Result<Option<(FileInformation, Vec<BlockInformation>)>, String> {
    if !is_hex_id(fhash) {
        return Err(format!("invalid fhash: {:?}", fhash));
    }
    let Some(json) = meta.read(RELFILES, fhash, false)? else {
        return Ok(None);
    };
    let path = meta.entry(RELFILES, fhash).0;
    let (fi, blocks) =
        parse_relfile_json(&json).map_err(|e| format!("{}: {}", path.display(), e))?;
    if fi.fhash != fhash {
        return Err(format!(
            "{}: fhash {} does not match the file name",
            path.display(),
            fi.fhash
        ));
    }
    Ok(Some((fi, blocks)))
}

/// All file hashes that have a relfile, sorted. The names in the paths are
/// hidden: the hash is read from the entry.
pub fn list_relfile_hashes(meta: &MetaDb) -> Result<Vec<String>, String> {
    let mut hashes = meta
        .read_all(RELFILES)?
        .iter()
        .map(|json| parse_relfile_json(json).map(|(fi, _)| fi.fhash))
        .collect::<Result<Vec<_>, _>>()?;
    hashes.sort();
    Ok(hashes)
}

/// Key information of an assembly. The key file must not be accessible by
/// group or others. `Ok(None)`: there is no entry.
pub fn read_key_json(meta: &MetaDb, aid: &str) -> Result<Option<KeyInformation>, String> {
    if !is_hex_id(aid) {
        return Err(format!("invalid aid: {:?}", aid));
    }
    let Some(content) = meta.read(RELKEYS, aid, true)? else {
        return Ok(None);
    };
    let path = meta.entry(RELKEYS, aid).0;
    let doc: RelKeyJson = serde_json::from_str(&content)
        .map_err(|e| format!("{}: invalid relkeys JSON: {}", path.display(), e))?;
    let ivec = Key128::from_hex(&doc.keys.ivec).map_err(|e| format!("ivec: {}", e))?;
    let pkey = Key256::from_hex(&doc.keys.pkey).map_err(|e| format!("pkey: {}", e))?;
    let localnchunks = parse_num("localnchunks", &doc.keys.localnchunks)?;
    Ok(Some(KeyInformation {
        ivec,
        pkey,
        localnchunks,
    }))
}

// ---------------------------------------------------------------------------
// JSON writing helpers
// ---------------------------------------------------------------------------

/// Format a relkeys JSON document.
pub fn format_key_json(ki: &KeyInformation) -> String {
    let doc = RelKeyJson {
        version: VersionJson::current(),
        keys: KeysJson {
            ivec: ki.ivec.to_hex(),
            pkey: ki.pkey.to_hex(),
            localnchunks: ki.localnchunks.to_string(),
        },
    };
    serde_json::to_string_pretty(&doc).expect("serialising strings cannot fail")
}

/// Format a relfiles JSON document; blocks are written in the given order.
pub fn format_relfile_json(fi: &FileInformation, blocks: &[&BlockInformation]) -> String {
    let doc = RelFileJson {
        version: VersionJson::current(),
        fileinformation: FileInformationJson::from_fileinformation(fi),
        blocks: blocks.iter().map(|fb| BlockJson::from_block(fb)).collect(),
    };
    serde_json::to_string_pretty(&doc).expect("serialising strings cannot fail")
}

/// Store one entry per assembly key. Key files are created with mode 0600,
/// `<db_path>/<myid>` and the directories below it with mode 0700.
pub fn output_rel_keys_json(proc: &Processor, meta: &MetaDb) -> Result<(), String> {
    for (aid, ki) in &proc.cache.ackstore.entries {
        let mut json = format_key_json(ki);
        let res = meta.write(RELKEYS, aid, &json);
        json.zeroize();
        res?;
    }
    Ok(())
}

/// Group the blocks by file hash. Per file the blocks are sorted by file
/// position and numbered from 1 (elykseer-ml `Env.consolidate_files`);
/// files are sorted by hash.
pub fn consolidate_files(
    entries: &[(String, BlockInformation)],
) -> Vec<(String, Vec<BlockInformation>)> {
    let mut map: std::collections::BTreeMap<&str, Vec<BlockInformation>> =
        std::collections::BTreeMap::new();
    for (key, val) in entries {
        map.entry(key).or_default().push(val.clone());
    }
    map.into_iter()
        .map(|(fhash, mut bis)| {
            bis.sort_by_key(|b| b.filepos); // stable
            // a file backed up twice in one run: the block added last wins
            bis.reverse();
            bis.dedup_by_key(|b| b.filepos);
            bis.reverse();
            for (i, b) in bis.iter_mut().enumerate() {
                b.blockid = i as u32 + 1;
            }
            (fhash.to_string(), bis)
        })
        .collect()
}

/// Store one entry per backed-up file; with `dryrun` print them instead.
/// Files are created with mode 0600, directories with mode 0700.
/// Blocks without file information belong to a file whose backup failed:
/// no metadata is written for it and an error is returned after the other
/// files have been written.
pub fn output_rel_files_json(proc: &Processor, meta: &MetaDb, dryrun: bool) -> Result<(), String> {
    let fiset = &proc.cache.acfistore.entries;
    let fbis = consolidate_files(&proc.cache.acfbstore.entries);

    if dryrun {
        println!();
        for (fhash, bis) in &fbis {
            if let Some(fi) = fiset
                .iter()
                .find(|(_, fi)| fi.fhash == *fhash)
                .map(|(_, fi)| fi)
            {
                println!("fhash = {}", fhash);
                println!(
                    "  fname={} fsize={} fowner={} fpermissions={:o} fmodified={} fchecksum={}",
                    fi.fname, fi.fsize, fi.fowner, fi.fpermissions, fi.fmodified, fi.fchecksum
                );
            }
            for fb in bis.iter().rev() {
                println!(
                    "  block {}:{}@{} checksum={} aid={} apos={}",
                    fb.blockid, fb.blocksize, fb.filepos, fb.bchecksum, fb.blockaid, fb.blockapos
                );
            }
        }
        Ok(())
    } else {
        let mut missing = Vec::new();
        for (fhash, bis) in &fbis {
            // the file information added last is the current one
            let Some((_, fi)) = fiset.iter().rev().find(|(_, fi)| fi.fhash == *fhash) else {
                missing.push(fhash.as_str());
                continue;
            };
            let bis: Vec<&BlockInformation> = bis.iter().collect();
            meta.write(RELFILES, fhash, &format_relfile_json(fi, &bis))?;
        }
        if missing.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "no file information for blocks of file hash {}; meta data not written",
                missing.join(", ")
            ))
        }
    }
}
