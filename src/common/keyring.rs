//! The keys that encrypt the meta data of one identity (elykseer-ml
//! `elykseer-utils/keyring.ml`, rules in `theories/KeyringRules.v`), kept in
//! `<db>/<my_id>/keyring/keys.json` as an OpenPGP message: encrypted to the
//! recipients and signed. A reader names the fingerprint of the signer it
//! trusts and accepts nothing else: without that, anyone who can write to the
//! database could plant keys of their own.
//!
//! GnuPG is run as the program `gpg` and uses `GNUPGHOME`. Plaintext is only
//! passed through pipes.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::fsutils::{PRIVATE_FILE_MODE, ensure_private_dir, write_new_file_mode};
use super::keys::{Key128, Key256};
use super::metacrypt::{Keys, write_replacing};

const VERSION: &str = "1";

#[derive(Serialize, Deserialize)]
struct Stored {
    version: String,
    kid: String,
    message: String,
}

#[derive(Serialize, Deserialize)]
struct Payload {
    version: String,
    my_id: String,
    kid: String,
    data_key: String,
    name_key: String,
    recipients: Vec<String>,
}

impl Drop for Payload {
    fn drop(&mut self) {
        self.data_key.zeroize();
        self.name_key.zeroize();
    }
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/// The full fingerprint of a primary key in upper case: 40 or 64 hexadecimal
/// digits, spaces are ignored.
pub fn fingerprint(s: &str) -> Result<String, String> {
    let clean = s.trim().replace(' ', "");
    if (clean.len() == 40 || clean.len() == 64) && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(clean.to_ascii_uppercase())
    } else {
        Err(format!(
            "'{}' is not a full fingerprint (40 or 64 hexadecimal digits)",
            clean
        ))
    }
}

/// At least two different recipients, because the second is for recovery and
/// kept offline; sorted, each once.
pub fn recipient_list(recipients: &[String]) -> Result<Vec<String>, String> {
    let mut fprs = recipients
        .iter()
        .map(|r| fingerprint(r))
        .collect::<Result<Vec<_>, _>>()?;
    fprs.sort();
    fprs.dedup();
    if fprs.len() < 2 {
        return Err(
            "at least two different recipients are needed: the second one is for recovery, kept offline"
                .to_string(),
        );
    }
    Ok(fprs)
}

/// Accept the plain text of a keyring only for this identity and key id.
fn check_payload(my_id: &str, kid: &str, p: &Payload) -> Result<Keys, String> {
    if p.version != VERSION {
        return Err("unknown version of the keyring".to_string());
    }
    if p.my_id != my_id {
        return Err("the keyring belongs to another identity".to_string());
    }
    if p.kid != kid {
        return Err("the keyring does not match its key id".to_string());
    }
    let data_key =
        Key256::from_hex(&p.data_key).map_err(|_| "the data key is damaged".to_string())?;
    Key256::from_hex(&p.name_key).map_err(|_| "the name key is damaged".to_string())?;
    Ok(Keys {
        kid: p.kid.clone(),
        data_key,
        name_key: Zeroizing::new(p.name_key.clone()),
    })
}

// ---------------------------------------------------------------------------
// GnuPG
// ---------------------------------------------------------------------------

fn gpg(args: &[&str], input: &[u8]) -> Result<Output, String> {
    let failed = |e: std::io::Error| format!("cannot run gpg: {}", e);
    let mut child = Command::new("gpg")
        .arg("--batch")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(failed)?;
    // the input is small and gpg reads it all before it writes;
    // a write error shows in the exit status
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input);
    }
    child.wait_with_output().map_err(failed)
}

/// Fail unless `fpr` is the fingerprint of a primary key in the key ring.
fn require_primary_key(fpr: &str, secret: bool) -> Result<(), String> {
    let (list, record, what) = if secret {
        ("--list-secret-keys", "sec:", "secret")
    } else {
        ("--list-keys", "pub:", "public")
    };
    let out = gpg(&["--with-colons", list, "--", fpr], b"")?;
    let text = String::from_utf8_lossy(&out.stdout);
    let primary = text
        .lines()
        .skip_while(|l| !l.starts_with(record))
        .find(|l| l.starts_with("fpr:"))
        .and_then(|l| l.split(':').nth(9));
    if primary.is_some_and(|p| p.eq_ignore_ascii_case(fpr)) {
        Ok(())
    } else {
        Err(format!("no {} key with fingerprint {}", what, fpr))
    }
}

fn sign_encrypt(recipients: &[String], signer: &str, plain: &str) -> Result<String, String> {
    for r in recipients {
        require_primary_key(r, false)?;
    }
    require_primary_key(signer, true)?;
    let mut args = vec![
        "--armor",
        "--trust-model",
        "always",
        // only the given recipients, not those of the user's configuration
        "--no-encrypt-to",
        "--local-user",
        signer,
        "--sign",
        "--encrypt",
    ];
    for r in recipients {
        args.extend(["--recipient", r.as_str()]);
    }
    let out = gpg(&args, plain.as_bytes())?;
    if !out.status.success() {
        return Err(format!(
            "cannot sign and encrypt: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8(out.stdout).map_err(|_| "gpg wrote no armored message".to_string())
}

/// True if the status lines of `gpg --decrypt` show one decrypted plaintext
/// with a good signature of the primary key `signer`. An expired key is
/// accepted; a bad, revoked or expired signature is not.
fn signed_by(status: &str, signer: &str) -> bool {
    let (mut good, mut found, mut decrypted, mut plaintexts) = (false, false, false, 0);
    for line in status.lines() {
        let Some(rest) = line.strip_prefix("[GNUPG:] ") else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        match fields.next() {
            Some("NEWSIG") => good = false,
            Some("GOODSIG" | "EXPKEYSIG") => good = true,
            // the last field is the fingerprint of the primary key
            Some("VALIDSIG") => found |= good && fields.next_back() == Some(signer),
            Some("DECRYPTION_OKAY") => decrypted = true,
            Some("PLAINTEXT") => plaintexts += 1,
            _ => {}
        }
    }
    found && decrypted && plaintexts == 1
}

fn decrypt_verify(message: &str, signer: &str) -> Result<Zeroizing<String>, String> {
    // with the log discarded, stderr holds only the status lines of gpg
    let out = gpg(
        &[
            "--no-auto-key-retrieve",
            "--status-fd",
            "2",
            "--logger-file",
            "/dev/null",
            "--decrypt",
        ],
        message.as_bytes(),
    )?;
    let plain = Zeroizing::new(String::from_utf8_lossy(&out.stdout).into_owned());
    let status = String::from_utf8_lossy(&out.stderr);
    if signed_by(&status, signer) {
        Ok(plain)
    } else if status.contains("DECRYPTION_OKAY") {
        Err(format!("no good signature of {}", signer))
    } else {
        Err("cannot decrypt: no secret key of a recipient in GnuPG?".to_string())
    }
}

// ---------------------------------------------------------------------------
// The keyring file
// ---------------------------------------------------------------------------

fn keyring_path(db: &Path, my_id: &str) -> PathBuf {
    db.join(my_id).join("keyring").join("keys.json")
}

fn seal_keyring(
    my_id: &str,
    keys: &Keys,
    recipients: &[String],
    signer: &str,
) -> Result<String, String> {
    let payload = Payload {
        version: VERSION.to_string(),
        my_id: my_id.to_string(),
        kid: keys.kid.clone(),
        data_key: keys.data_key.to_hex(),
        name_key: keys.name_key.to_string(),
        recipients: recipients.to_vec(),
    };
    let plain = Zeroizing::new(serde_json::to_string(&payload).map_err(|e| e.to_string())?);
    let stored = Stored {
        version: VERSION.to_string(),
        kid: keys.kid.clone(),
        message: sign_encrypt(recipients, signer, &plain)?,
    };
    serde_json::to_string(&stored).map_err(|e| e.to_string())
}

/// Make new keys for the identity. Does not replace an existing keyring.
pub fn init(db: &Path, my_id: &str, signer: &str, recipients: &[String]) -> Result<Keys, String> {
    let signer = fingerprint(signer)?;
    let recipients = recipient_list(recipients)?;
    let path = keyring_path(db, my_id);
    if path.symlink_metadata().is_ok() {
        return Err(format!("identity '{}' has a keyring already", my_id));
    }
    let keys = Keys {
        kid: Key128::random()?.to_hex(),
        data_key: Key256::random()?,
        name_key: Zeroizing::new(Key256::random()?.to_hex()),
    };
    let stored = seal_keyring(my_id, &keys, &recipients, &signer)?;
    for dir in [db.join(my_id), db.join(my_id).join("keyring")] {
        ensure_private_dir(&dir)?;
    }
    write_new_file_mode(&path, stored.as_bytes(), PRIVATE_FILE_MODE)
        .map_err(|e| format!("cannot store the keyring {}: {}", path.display(), e))?;
    Ok(keys)
}

/// The keys and the recipients.
pub fn load(db: &Path, my_id: &str, signer: &str) -> Result<(Keys, Vec<String>), String> {
    let signer = fingerprint(signer)?;
    let path = keyring_path(db, my_id);
    let text = match std::fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!(
                "no keyring for identity '{}': make one with lxr_keyring init",
                my_id
            ));
        }
        r => r.map_err(|e| format!("cannot read {}: {}", path.display(), e))?,
    };
    let damaged = |_| "the keyring is damaged".to_string();
    let stored: Stored = serde_json::from_str(&text).map_err(damaged)?;
    let plain = decrypt_verify(&stored.message, &signer)
        .map_err(|e| format!("cannot read the keyring: {}", e))?;
    let payload: Payload = serde_json::from_str(&plain).map_err(damaged)?;
    let keys = check_payload(my_id, &stored.kid, &payload)?;
    Ok((keys, payload.recipients.clone()))
}

/// Encrypt the same keys to another list of recipients. A recipient that is
/// removed can still read what it has seen.
pub fn set_recipients(
    db: &Path,
    my_id: &str,
    signer: &str,
    recipients: &[String],
) -> Result<(), String> {
    let signer = fingerprint(signer)?;
    let recipients = recipient_list(recipients)?;
    let (keys, _) = load(db, my_id, &signer)?;
    let stored = seal_keyring(my_id, &keys, &recipients, &signer)?;
    write_replacing(&keyring_path(db, my_id), stored.as_bytes())
}

/// The signer given on the command line, else in `LXR_SIGNER`; "" if neither.
pub fn signer_or_env(signer: &str) -> String {
    if signer.is_empty() {
        std::env::var("LXR_SIGNER").unwrap_or_default()
    } else {
        signer.to_string()
    }
}

/// The keys of the keyring of `my_id`, for the backup and restore tools.
pub fn unlock(signer: &str, db: &Path, my_id: &str) -> Result<Keys, String> {
    let signer = signer_or_env(signer);
    if signer.is_empty() {
        return Err(
            "the signer of the keyring is not given: use --signer or set LXR_SIGNER".into(),
        );
    }
    load(db, my_id, &signer).map(|(keys, _)| keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
    const B: &str = "89ABCDEF0123456789ABCDEF0123456789ABCDEF";

    #[test]
    fn recipients_are_two_different_full_fingerprints() {
        let spaced = A.to_lowercase().replacen("cdef", "cdef ", 1);
        assert_eq!(fingerprint(&spaced).unwrap(), A);
        assert!(fingerprint("alice@example.org").is_err());
        assert!(fingerprint(&A[..16]).is_err());
        let l = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(recipient_list(&l(&[B, A, B])).unwrap(), l(&[A, B]));
        assert!(recipient_list(&l(&[A, A])).is_err());
    }

    #[test]
    fn only_a_good_signature_of_the_pinned_signer_counts() {
        let status = |sig: &str, fpr: &str| {
            format!(
                "[GNUPG:] NEWSIG\n[GNUPG:] {sig} X name\n[GNUPG:] VALIDSIG SUB 2026-01-01 1 0 4 0 1 10 00 {fpr}\n\
                 [GNUPG:] DECRYPTION_OKAY\n[GNUPG:] PLAINTEXT 62 0\n"
            )
        };
        assert!(signed_by(&status("GOODSIG", A), A));
        assert!(signed_by(&status("EXPKEYSIG", A), A));
        assert!(!signed_by(&status("GOODSIG", B), A));
        assert!(!signed_by(&status("REVKEYSIG", A), A));
        assert!(!signed_by(&status("EXPSIG", A), A));
        let twice = status("GOODSIG", A) + "[GNUPG:] PLAINTEXT 62 0\n";
        assert!(!signed_by(&twice, A));
    }

    #[test]
    fn a_keyring_is_bound_to_identity_and_key_id() {
        let p = Payload {
            version: "1".into(),
            my_id: "me".into(),
            kid: "k".into(),
            data_key: "1".repeat(64),
            name_key: "2".repeat(64),
            recipients: vec![],
        };
        assert!(check_payload("me", "k", &p).is_ok());
        assert!(check_payload("other", "k", &p).is_err());
        assert!(check_payload("me", "other", &p).is_err());
    }
}
