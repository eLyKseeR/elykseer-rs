//! Encryption of the meta data (elykseer-ml `elykseer-utils/metacrypt.ml`).
//!
//! An entry is `{kid, nonce, data}`: AES-256-GCM with a random nonce and the
//! path of the entry as additional authenticated data, so that an entry moved
//! to another path is refused. The names in the paths are HMAC-SHA3-256 values.
//! The paths are those of elykseer-ml, stored as files with suffix `.json`.
//!
//! The encrypted text is not the plain document: elykseer-ml serialises it with
//! the generic encoding of its JSON type, every value tagged with its kind,
//! `{"O":[["name",{"String":"x"}]]}`. `seal` and `unseal` translate, the rest
//! of this crate sees plain JSON.
//!
//! An entry that cannot be read is an error, never "not found": a missing
//! record is made again, and would replace the damaged or tampered one.

use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha3::Sha3_256;
use zeroize::Zeroizing;

use super::fsutils::{PRIVATE_FILE_MODE, check_private_file, ensure_private_dir};
use super::keys::Key256;
use super::utilities::{fill_random, is_hex_id};

/// Plain JSON to the tagged form; the meta data holds only objects, arrays
/// and strings.
fn tag(v: Value) -> Result<Value, String> {
    Ok(match v {
        Value::Object(o) => {
            let fields = o
                .into_iter()
                .map(|(k, v)| Ok(json!([k, tag(v)?])))
                .collect::<Result<Vec<_>, String>>()?;
            json!({ "O": fields })
        }
        Value::Array(a) => {
            json!({ "A": a.into_iter().map(tag).collect::<Result<Vec<_>, _>>()? })
        }
        Value::String(s) => json!({ "String": s }),
        other => return Err(format!("unexpected value in meta data: {}", other)),
    })
}

/// The tagged form back to plain JSON.
fn untag(v: Value) -> Option<Value> {
    let Value::Object(o) = v else { return None };
    let mut o = o.into_iter();
    let (kind, content) = o.next()?;
    if o.next().is_some() {
        return None;
    }
    match (kind.as_str(), content) {
        ("String", s @ Value::String(_)) => Some(s),
        ("A", Value::Array(a)) => a.into_iter().map(untag).collect(),
        ("O", Value::Array(fields)) => fields
            .into_iter()
            .map(|f| match f {
                Value::Array(mut kv) if kv.len() == 2 => {
                    let v = untag(kv.pop()?)?;
                    match kv.pop()? {
                        Value::String(k) => Some((k, v)),
                        _ => None,
                    }
                }
                _ => None,
            })
            .collect::<Option<serde_json::Map<_, _>>>()
            .map(Value::Object),
        _ => None,
    }
}

/// The kinds of entries: the directory below `<my_id>` they are stored in.
pub const RELKEYS: &str = "relkeys";
pub const RELFILES: &str = "relfiles";
pub const DIRS: &str = "dirs";

/// The keys of one keyring (`keyring.rs`).
pub struct Keys {
    /// random key id: tells entries of different keys apart
    pub kid: String,
    /// encrypts the entries
    pub data_key: Key256,
    /// hides the names of the entries; the 64 hex characters are the HMAC key
    pub name_key: Zeroizing<String>,
}

#[derive(Serialize, Deserialize)]
struct Sealed {
    kid: String,
    nonce: String,
    data: String,
}

impl Keys {
    /// Keys that are never stored, for a dry run without database.
    pub fn ephemeral() -> Result<Self, String> {
        Ok(Keys {
            kid: "ephemeral".to_string(),
            data_key: Key256::random()?,
            name_key: Zeroizing::new(Key256::random()?.to_hex()),
        })
    }

    /// The name of `id` in a path: hidden, and different for every kind.
    pub fn name(&self, kind: &str, id: &str) -> String {
        let mut mac = <Hmac<Sha3_256> as Mac>::new_from_slice(self.name_key.as_bytes())
            .expect("HMAC takes keys of any length");
        mac.update(kind.as_bytes());
        mac.update(&[0]);
        mac.update(id.as_bytes());
        let tag = mac.finalize().into_bytes();
        tag.iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new(self.data_key.as_bytes().into())
    }

    /// The stored value of `json` at `path`.
    pub fn seal(&self, path: &str, json: &str) -> Result<String, String> {
        let plain = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let tagged = Zeroizing::new(tag(plain)?.to_string());
        let mut nonce = [0u8; 12];
        fill_random(&mut nonce)?;
        let data = self
            .cipher()
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: tagged.as_bytes(),
                    aad: path.as_bytes(),
                },
            )
            .map_err(|_| "cannot encrypt an entry".to_string())?;
        let sealed = Sealed {
            kid: self.kid.clone(),
            nonce: nonce.iter().map(|b| format!("{:02x}", b)).collect(),
            data: BASE64.encode(data),
        };
        serde_json::to_string(&sealed).map_err(|e| e.to_string())
    }

    /// The value that `seal` was given.
    pub fn unseal(&self, path: &str, stored: &str) -> Result<Zeroizing<String>, String> {
        let damaged = || "the entry is damaged".to_string();
        let sealed: Sealed =
            serde_json::from_str(stored).map_err(|_| "the entry is not encrypted".to_string())?;
        if sealed.kid != self.kid {
            return Err("the entry is encrypted with other keys".to_string());
        }
        let nonce = hex_bytes::<12>(&sealed.nonce).ok_or_else(damaged)?;
        let data = BASE64.decode(&sealed.data).map_err(|_| damaged())?;
        let plain = self
            .cipher()
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &data,
                    aad: path.as_bytes(),
                },
            )
            .map_err(|_| "the entry does not authenticate: tampered with, or moved".to_string())?;
        let plain = Zeroizing::new(plain);
        serde_json::from_slice(&plain)
            .ok()
            .and_then(untag)
            .map(|v| Zeroizing::new(v.to_string()))
            .ok_or_else(damaged)
    }
}

fn hex_bytes<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Write a private file so that a crash leaves the old or the new content.
pub fn write_replacing(path: &Path, data: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    super::fsutils::write_file_mode(&tmp, data, PRIVATE_FILE_MODE)
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("cannot write {}: {}", path.display(), e)
        })
}

/// The meta data of one identity: the database directory and the keys.
pub struct MetaDb {
    base: PathBuf,
    my_id: String,
    keys: Keys,
}

impl MetaDb {
    pub fn new(db: &Path, my_id: &str, keys: Keys) -> Self {
        MetaDb {
            base: db.join(my_id),
            my_id: my_id.to_string(),
            keys,
        }
    }

    /// The file of the entry `id` of `kind`, and its authenticated path.
    pub fn entry(&self, kind: &str, id: &str) -> (PathBuf, String) {
        self.named(kind, &self.keys.name(kind, id))
    }

    fn named(&self, kind: &str, name: &str) -> (PathBuf, String) {
        let sub = &name[4..6];
        let file = self
            .base
            .join(kind)
            .join(sub)
            .join(format!("{}.json", name));
        (file, format!("{}/{}/{}/{}", self.my_id, kind, sub, name))
    }

    /// Store `json` as the entry `id`; files are 0600, directories 0700.
    pub fn write(&self, kind: &str, id: &str, json: &str) -> Result<(), String> {
        let (file, path) = self.entry(kind, id);
        let dir = file.parent().expect("an entry is in a directory");
        for d in [self.base.as_path(), dir] {
            ensure_private_dir(d)?;
        }
        write_replacing(&file, self.keys.seal(&path, json)?.as_bytes())
    }

    fn read_file(&self, file: &Path, path: &str) -> Result<Zeroizing<String>, String> {
        let stored = std::fs::read_to_string(file)
            .map_err(|e| format!("cannot read {}: {}", file.display(), e))?;
        self.keys
            .unseal(path, &stored)
            .map_err(|e| format!("{}: {}", file.display(), e))
    }

    /// `None`: there is no such entry. `private` refuses a file that is
    /// accessible by group or others.
    pub fn read(
        &self,
        kind: &str,
        id: &str,
        private: bool,
    ) -> Result<Option<Zeroizing<String>>, String> {
        let (file, path) = self.entry(kind, id);
        match file.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("cannot stat {}: {}", file.display(), e)),
            Ok(_) => {}
        }
        if private {
            check_private_file(&file)?;
        }
        self.read_file(&file, &path).map(Some)
    }

    pub fn remove(&self, kind: &str, id: &str) -> Result<(), String> {
        let (file, _) = self.entry(kind, id);
        match std::fs::remove_file(&file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(format!("cannot remove {}: {}", file.display(), e))
            }
            _ => Ok(()),
        }
    }

    /// The content of all entries of `kind`, in no particular order.
    pub fn read_all(&self, kind: &str) -> Result<Vec<Zeroizing<String>>, String> {
        let list = |dir: &Path| -> Result<Vec<PathBuf>, String> {
            let failed = |e: std::io::Error| format!("cannot list {}: {}", dir.display(), e);
            match std::fs::read_dir(dir) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
                Err(e) => Err(failed(e)),
                Ok(entries) => entries
                    .map(|f| f.map(|f| f.path()).map_err(failed))
                    .collect(),
            }
        };
        let mut all = Vec::new();
        for dir in list(&self.base.join(kind))? {
            for file in list(&dir)? {
                let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let Some(name) = name.strip_suffix(".json").filter(|n| is_hex_id(n)) else {
                    continue;
                };
                let (expected, path) = self.named(kind, name);
                all.push(self.read_file(&expected, &path)?);
            }
        }
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Keys {
        Keys {
            kid: "k1".to_string(),
            data_key: Key256::from_hex(&"2".repeat(64)).unwrap(),
            name_key: Zeroizing::new("0123456789abcdef".repeat(4)),
        }
    }

    /// The key is the hex text, not the decoded bytes (as elykseer-ml).
    #[test]
    fn name_is_hmac_sha3_256_of_kind_and_id() {
        assert_eq!(
            keys().name("relkeys", "abc"),
            "8aae8784c1292132efec8469d8bbcfab48a3d1e30da6e4b183bed91d0f50301f"
        );
    }

    /// As elykseer-ml writes it (`Irmin.Contents.Json_value`).
    #[test]
    fn values_are_tagged_with_their_kind() {
        let plain = json!({"a": ["b", {"c": "d"}]});
        let tagged = tag(plain.clone()).unwrap();
        assert_eq!(
            tagged.to_string(),
            r#"{"O":[["a",{"A":[{"String":"b"},{"O":[["c",{"String":"d"}]]}]}]]}"#
        );
        assert_eq!(untag(tagged), Some(plain));
        assert_eq!(untag(json!({"a": "b"})), None);
    }

    #[test]
    fn seal_binds_the_path_and_the_keys() {
        let k = keys();
        let sealed = k.seal("me/relkeys/ab/x", "{\"a\":\"b\"}").unwrap();
        assert_eq!(
            k.unseal("me/relkeys/ab/x", &sealed).unwrap().as_str(),
            "{\"a\":\"b\"}"
        );
        assert!(k.unseal("me/relkeys/ab/y", &sealed).is_err());
        assert!(k.unseal("me/relkeys/ab/x", "{}").is_err());

        let mut altered: Sealed = serde_json::from_str(&sealed).unwrap();
        let mut data = BASE64.decode(&altered.data).unwrap();
        data[0] ^= 1;
        altered.data = BASE64.encode(data);
        let altered = serde_json::to_string(&altered).unwrap();
        assert!(k.unseal("me/relkeys/ab/x", &altered).is_err());

        let mut other = keys();
        other.kid = "k2".to_string();
        assert!(other.unseal("me/relkeys/ab/x", &sealed).is_err());
    }
}
