//! The SSH key derivation of RFC 4253 section 7.2, as OpenSSL's SSHKDF
//! computes it.
//!
//! `K1 = HASH(K || H || X || session_id)` and `K(n + 1) = HASH(K || H || K1
//! || ... || Kn)`, where `K` is the shared secret as SSH encodes it (an
//! mpint, which the caller passes encoded, as OpenSSL takes it), `H` the
//! exchange hash, and `X` the letter of the key wanted. The output is `K1
//! || K2 || ...` cut to the length asked for.
//!
//! One hash state absorbs `K || H` and each block in turn; each block is a
//! copy of it finished, so the secret is hashed once. Every derivation runs
//! under a stack wipe, and the states and each block of output live in
//! zeroizing storage.

use zeroize::Zeroizing;

use crate::hkdf::with_digest;
use crate::stack::{KDF_STACK_WORDS, wiping_stack};
use crate::{Algorithm, Digest, Error};

/// The key RFC 4253 section 7.2 derives, by its letter, OpenSSL's `type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyType {
    /// "A": the initial IV, client to server.
    InitialIvClientToServer,
    /// "B": the initial IV, server to client.
    InitialIvServerToClient,
    /// "C": the encryption key, client to server.
    EncryptionKeyClientToServer,
    /// "D": the encryption key, server to client.
    EncryptionKeyServerToClient,
    /// "E": the integrity key, client to server.
    IntegrityKeyClientToServer,
    /// "F": the integrity key, server to client.
    IntegrityKeyServerToClient,
}

impl KeyType {
    /// The key type OpenSSL's `type` parameter names: one letter, "A" to
    /// "F", in upper case.
    pub fn from_letter(letter: &str) -> Option<Self> {
        Some(match letter {
            "A" => Self::InitialIvClientToServer,
            "B" => Self::InitialIvServerToClient,
            "C" => Self::EncryptionKeyClientToServer,
            "D" => Self::EncryptionKeyServerToClient,
            "E" => Self::IntegrityKeyClientToServer,
            "F" => Self::IntegrityKeyServerToClient,
            _ => return None,
        })
    }

    /// The letter X of RFC 4253 section 7.2.
    pub fn letter(self) -> u8 {
        match self {
            Self::InitialIvClientToServer => b'A',
            Self::InitialIvServerToClient => b'B',
            Self::EncryptionKeyClientToServer => b'C',
            Self::EncryptionKeyServerToClient => b'D',
            Self::IntegrityKeyClientToServer => b'E',
            Self::IntegrityKeyServerToClient => b'F',
        }
    }
}

/// Fills `out` with the key `key_type` from the encoded shared secret
/// `key`, the exchange hash `exchange_hash` (OpenSSL's `xcghash`), and
/// `session_id`, with the hash `D`. Empty inputs are taken, as OpenSSL
/// takes them.
pub fn derive<D: Digest>(
    key: &[u8],
    exchange_hash: &[u8],
    session_id: &[u8],
    key_type: KeyType,
    out: &mut [u8],
) {
    wiping_stack::<KDF_STACK_WORDS, _>(|| {
        let mut running = D::default();
        running.update(key);
        running.update(exchange_hash);
        let mut first = D::default();
        first.clone_from(&running);
        first.update(&[key_type.letter()]);
        first.update(session_id);
        let mut block = Zeroizing::new(D::ZEROED_OUTPUT);
        first.finalize_into(&mut block);
        let mut blocks = out.chunks_mut(D::OUTPUT_LEN);
        let mut next = D::default();
        while let Some(chunk) = blocks.next() {
            chunk.copy_from_slice(&(*block).as_ref()[..chunk.len()]);
            if blocks.len() == 0 {
                break;
            }
            running.update((*block).as_ref());
            next.clone_from(&running);
            next.finalize_into(&mut block);
        }
    });
}

/// [`derive()`] with the hash chosen at run time.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256; `out` is then
/// unchanged.
pub fn derive_dyn(
    algorithm: Algorithm,
    key: &[u8],
    exchange_hash: &[u8],
    session_id: &[u8],
    key_type: KeyType,
    out: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => {
        derive::<D>(key, exchange_hash, session_id, key_type, out);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{KeyType, derive, derive_dyn};
    use crate::{Algorithm, Digest, Error, Sha1};

    /// RFC 4253 section 7.2 written out, one fresh hash per block.
    fn spec(k: &[u8], h: &[u8], letter: u8, session_id: &[u8], len: usize) -> Vec<u8> {
        let mut out = Sha1::digest(&[k, h, &[letter], session_id].concat()).to_vec();
        while out.len() < len {
            let next = Sha1::digest(&[k, h, &out].concat());
            out.extend_from_slice(&next);
        }
        out.truncate(len);
        out
    }

    #[test]
    fn matches_rfc_4253() {
        for (letter, key_type) in [
            (b'A', KeyType::InitialIvClientToServer),
            (b'F', KeyType::IntegrityKeyServerToClient),
        ] {
            for len in [0, 1, 19, 20, 21, 40, 41, 100] {
                let mut out = alloc::vec![0u8; len];
                derive::<Sha1>(b"K", b"H", b"session", key_type, &mut out);
                assert_eq!(out, spec(b"K", b"H", letter, b"session", len), "{len}");
            }
        }
    }

    #[test]
    fn letters_name_the_six_keys() {
        for letter in ["A", "B", "C", "D", "E", "F"] {
            let key_type = KeyType::from_letter(letter).expect("a key type");
            assert_eq!(&[key_type.letter()], letter.as_bytes());
        }
        for letter in ["a", "G", "", "AB"] {
            assert_eq!(KeyType::from_letter(letter), None, "{letter}");
        }
    }

    #[test]
    fn shake_is_refused() {
        let mut out = [5u8; 8];
        assert_eq!(
            derive_dyn(
                Algorithm::Shake256,
                b"K",
                b"H",
                b"S",
                KeyType::InitialIvClientToServer,
                &mut out
            ),
            Err(Error::NotFixedLength)
        );
        assert_eq!(out, [5; 8]);
    }
}
