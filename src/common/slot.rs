//! A decrypted assembly as the restore cache holds it (elykseer-ml
//! `doc/05a_Sealed_Slots.md`): linear (logical byte `i` at offset `i`, not
//! striped) and XORed with an AES-256-CTR keystream, under a random key per
//! process and a random nonce per slot. A read unseals only the requested
//! bytes. This keeps plaintext out of swap and memory dumps; it does not
//! protect against someone who can read the key of the running process.

use std::sync::{Arc, OnceLock};

use aes::Aes256;
use ctr::Ctr32BE;
use ctr::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use zeroize::Zeroizing;

use super::cstdio::BufferPlain;
use super::keys::Key256;
use super::utilities::fill_random;
use crate::assembly::CHUNKSIZE;

/// Cloning shares the content, which is wiped when the last clone is dropped.
#[derive(Clone)]
pub struct Slot {
    sealed: Arc<Zeroizing<Vec<u8>>>,
    nonce: [u8; 12],
}

fn process_key() -> Option<&'static Key256> {
    static KEY: OnceLock<Option<Key256>> = OnceLock::new();
    KEY.get_or_init(|| Key256::random().ok()).as_ref()
}

fn keystream(nonce: &[u8; 12], pos: u64, data: &mut [u8]) -> Option<()> {
    let mut iv = [0u8; 16];
    iv[..12].copy_from_slice(nonce);
    let mut cipher = Ctr32BE::<Aes256>::new(process_key()?.as_bytes().into(), &iv.into());
    cipher.try_seek(pos).ok()?;
    cipher.try_apply_keystream(data).ok()
}

impl Slot {
    /// Take over a decrypted, striped assembly; it is wiped. `None` if it is
    /// not a whole number of chunks or no random numbers are available.
    pub fn adopt(mut striped: BufferPlain) -> Option<Self> {
        let len = striped.buffer_len();
        if len == 0 || !len.is_multiple_of(CHUNKSIZE) {
            return None;
        }
        let nchunks = (len / CHUNKSIZE) as usize;
        let mut linear = Zeroizing::new(vec![0u8; len as usize]);
        let (chunks, _) = striped.data().as_chunks::<{ CHUNKSIZE as usize }>();
        for (cnum, chunk) in chunks.iter().enumerate() {
            for (row, byte) in chunk.iter().enumerate() {
                linear[row * nchunks + cnum] = *byte;
            }
        }
        zeroize::Zeroize::zeroize(striped.data_mut());
        let mut nonce = [0u8; 12];
        fill_random(&mut nonce).ok()?;
        keystream(&nonce, 0, &mut linear)?;
        Some(Slot {
            sealed: Arc::new(linear),
            nonce,
        })
    }

    pub fn buffer_len(&self) -> u64 {
        self.sealed.len() as u64
    }

    /// Read `sz` bytes at logical position `pos` into `tgt`. Returns `sz`, or
    /// 0 if the range is outside the assembly or `tgt` is too small.
    pub fn get_content(&self, sz: u64, pos: u64, tgt: &mut BufferPlain) -> u64 {
        if sz == 0
            || tgt.buffer_len() < sz
            || pos.checked_add(sz).is_none_or(|e| e > self.buffer_len())
        {
            return 0;
        }
        let out = &mut tgt.data_mut()[..sz as usize];
        out.copy_from_slice(&self.sealed[pos as usize..(pos + sz) as usize]);
        match keystream(&self.nonce, pos, out) {
            Some(()) => sz,
            None => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assembly::assembly_get_content;

    #[test]
    fn a_slot_returns_the_bytes_of_the_striped_assembly() {
        for nchunks in [16u64, 29, 256] {
            let len = nchunks * CHUNKSIZE;
            let mut striped = BufferPlain::buffer_create(len);
            for (i, b) in striped.data_mut().iter_mut().enumerate() {
                *b = (i % 251) as u8;
            }
            let slot = Slot::adopt(striped.clone()).unwrap();
            assert_eq!(slot.buffer_len(), len);
            for (sz, pos) in [(1, 0), (32768, 0), (777, 12_345), (100, len - 100)] {
                let mut want = BufferPlain::buffer_create(sz);
                let mut got = BufferPlain::buffer_create(sz);
                assert_eq!(assembly_get_content(&striped, sz, pos, &mut want), sz);
                assert_eq!(slot.get_content(sz, pos, &mut got), sz);
                assert_eq!(got.data(), want.data(), "n={} pos={}", nchunks, pos);
                // what is held is not the plaintext
                if sz > 32 {
                    let held = &slot.sealed[pos as usize..(pos + sz) as usize];
                    assert_ne!(held, want.data());
                }
            }
            let mut buf = BufferPlain::buffer_create(16);
            assert_eq!(slot.get_content(16, len - 8, &mut buf), 0);
            assert_eq!(slot.get_content(32, 0, &mut buf), 0);
        }
    }

    #[test]
    fn a_partial_chunk_is_refused() {
        assert!(Slot::adopt(BufferPlain::buffer_create(CHUNKSIZE + 1)).is_none());
    }
}
