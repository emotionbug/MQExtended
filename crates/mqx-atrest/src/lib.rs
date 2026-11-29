//! Authenticated disk frames. Each seal derives a new AES key from the data key
//! and a random 256-bit salt; a fixed GCM nonce is used exactly once per derived key.
//! Callers supply stable AAD binding the frame to its type and logical position.
use std::ops::Range;
use std::{fmt, io, sync::Arc};

use ring::{
    aead, hkdf,
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"MQXAEAD1";
const SALT_LEN: usize = 32;
const PREFIX: usize = MAGIC.len() + SALT_LEN;
const TAG_LEN: usize = 16;
pub const OVERHEAD: usize = PREFIX + TAG_LEN;
const INFO: [&[u8]; 1] = [b"MQExtended disk frame v1 AES-256-GCM"];

#[derive(Clone)]
pub struct DataKey(Arc<Zeroizing<[u8; 32]>>);

impl fmt::Debug for DataKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DataKey([redacted])")
    }
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "encrypted storage frame authentication failed",
    )
}

impl DataKey {
    pub fn new(raw: &[u8; 32]) -> Self {
        Self(Arc::new(Zeroizing::new(*raw)))
    }

    fn cipher(&self, salt: &[u8]) -> io::Result<aead::LessSafeKey> {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(self.0.as_slice());
        let material = prk
            .expand(&INFO, &aead::AES_256_GCM)
            .map_err(|_| denied())?;
        Ok(aead::LessSafeKey::new(material.into()))
    }

    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        self.seal_into(aad, plaintext, &mut out)?;
        Ok(out)
    }

    /// Replace `out` with a sealed frame, reusing its allocation.
    pub fn seal_into(&self, aad: &[u8], plaintext: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        out.clear();
        out.try_reserve_exact(plaintext.len().checked_add(OVERHEAD).ok_or_else(denied)?)
            .map_err(io::Error::other)?;
        out.extend_from_slice(MAGIC);
        out.resize(PREFIX, 0);
        SystemRandom::new()
            .fill(&mut out[MAGIC.len()..PREFIX])
            .map_err(|_| io::Error::other("storage encryption random source unavailable"))?;
        let key = self.cipher(&out[MAGIC.len()..PREFIX])?;
        out.extend_from_slice(plaintext);
        let tag = key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key([0; 12]),
                aead::Aad::from(aad),
                &mut out[PREFIX..],
            )
            .map_err(|_| denied())?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    pub fn open(&self, aad: &[u8], ciphertext: &[u8]) -> io::Result<Vec<u8>> {
        let key = self.frame_cipher(ciphertext)?;
        let mut body = Vec::new();
        body.try_reserve_exact(ciphertext.len() - PREFIX)
            .map_err(io::Error::other)?;
        body.extend_from_slice(&ciphertext[PREFIX..]);
        let n = Self::open_body(&key, aad, &mut body)?;
        body.truncate(n);
        Ok(body)
    }

    /// Authenticate a complete frame in place and return the plaintext range.
    pub fn open_in_place(&self, aad: &[u8], ciphertext: &mut [u8]) -> io::Result<Range<usize>> {
        let key = self.frame_cipher(ciphertext)?;
        let n = Self::open_body(&key, aad, &mut ciphertext[PREFIX..])?;
        Ok(PREFIX..PREFIX + n)
    }

    fn frame_cipher(&self, ciphertext: &[u8]) -> io::Result<aead::LessSafeKey> {
        if ciphertext.len() < OVERHEAD || !ciphertext.starts_with(MAGIC) {
            return Err(denied());
        }
        self.cipher(&ciphertext[MAGIC.len()..PREFIX])
    }

    fn open_body(key: &aead::LessSafeKey, aad: &[u8], body: &mut [u8]) -> io::Result<usize> {
        Ok(key
            .open_in_place(
                aead::Nonce::assume_unique_for_key([0; 12]),
                aead::Aad::from(aad),
                body,
            )
            .map_err(|_| denied())?
            .len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn randomized_records_require_the_same_context_key_and_complete_tag() {
        let key = DataKey::new(&[11; 32]);
        let record = key.seal(b"wal:4", b"private telemetry").unwrap();
        assert_ne!(record, key.seal(b"wal:4", b"private telemetry").unwrap());
        assert_eq!(record.len(), OVERHEAD + 17);
        assert_eq!(key.open(b"wal:4", &record).unwrap(), b"private telemetry");
        assert!(key.open(b"wal:5", &record).is_err());
        assert!(DataKey::new(&[22; 32]).open(b"wal:4", &record).is_err());
        for i in [0, 8, PREFIX, record.len() - 1] {
            let mut corrupted = record.clone();
            corrupted[i] ^= 1;
            assert_eq!(
                key.open(b"wal:4", &corrupted).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        assert!(key.open(b"wal:4", &record[..record.len() - 1]).is_err());
    }

    #[test]
    fn reusable_disk_frame_buffers_interoperate_with_owned_frames() {
        let key = DataKey::new(&[17; 32]);
        let aad = b"multi-chunk snapshot";
        let mut frame = Vec::with_capacity(OVERHEAD + 27);
        let allocation = frame.as_ptr();
        for plaintext in [b"initial snapshot state".as_slice(), b"final chunk", b""] {
            key.seal_into(aad, plaintext, &mut frame).unwrap();
            assert_eq!(frame.as_ptr(), allocation);
            assert_eq!(frame.len(), plaintext.len() + OVERHEAD);
            assert_eq!(key.open(aad, &frame).unwrap(), plaintext);
            let range = key.open_in_place(aad, &mut frame).unwrap();
            assert_eq!(&frame[range], plaintext);
        }
        let mut wrong_context = key.seal(aad, b"chunk").unwrap();
        assert_eq!(
            key.open_in_place(b"wrong snapshot", &mut wrong_context)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
