//! Symmetric ciphers and AEAD modes.
//!
//! Part of the oxi-ssl workspace. Core crates are `no_std` + `alloc`;
//! the default `std` feature enables std-only conveniences.
//!
//! # AES
//!
//! [`Aes128`], [`Aes192`], and [`Aes256`] implement the block cipher of
//! FIPS 197 for one key size each; [`Aes`] picks the size from the key's
//! length. The implementation is bitsliced and runs in constant time: no
//! table lookup, branch, or loop bound depends on the key or the data, in the
//! key expansion as well as in the cipher. The S-box is the Boyar–Peralta
//! circuit; the docs of the private `aes::bitslice` module name the papers.
//!
//! ```
//! use oxi_ssl_symm::Aes;
//!
//! // FIPS 197 Appendix C.1.
//! let key: Vec<u8> = (0u8..16).collect();
//! let mut block = *b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff";
//! let cipher = Aes::new(&key)?;
//! cipher.encrypt_block(&mut block);
//! assert_eq!(block[..4], [0x69, 0xc4, 0xe0, 0xd8]);
//! cipher.decrypt_block(&mut block);
//! assert_eq!(block[0], 0x00);
//! # Ok::<(), oxi_ssl_symm::Error>(())
//! ```
//!
//! # Camellia, ARIA, and Triple DES
//!
//! [`Camellia128`], [`Camellia192`], and [`Camellia256`] (RFC 3713) and
//! [`Aria128`], [`Aria192`], and [`Aria256`] (RFC 5794) are 128-bit block
//! ciphers with AES's interface; [`Camellia`] and [`Aria`] pick the key size
//! from the key's length. [`DesEde3`] and [`DesEde`] are Triple DES (FIPS
//! 46-3, SP 800-67 Rev. 2) with three keys and with two, on 8-byte blocks;
//! as OpenSSL does, they ignore the key's parity bits and accept weak keys.
//! All three are bitsliced and run in constant time: Camellia's and ARIA's
//! S-boxes are the AES module's Boyar–Peralta circuits between affine maps,
//! and Triple DES runs 64 blocks at a time through S-box circuits derived
//! from FIPS 46-3's tables, or, below six blocks (CBC encryption's one at a
//! time among them), one block through a multiplexer tree over those
//! tables. `scripts/symm-sbox-circuits.py` derives the maps
//! and circuits, and the private modules' docs name the papers. The modes
//! below run over each of them as `openssl enc` does.
//!
//! ```
//! use oxi_ssl_symm::{Camellia, DesEde3};
//!
//! // RFC 3713, Appendix A.
//! let key = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210_u128.to_be_bytes();
//! let mut block = key;
//! Camellia::new(&key)?.encrypt_block(&mut block);
//! assert_eq!(block[..4], [0x67, 0x67, 0x31, 0x38]);
//!
//! let des = DesEde3::new(&[0x01; 24]);
//! let mut block = 0x8000_0000_0000_0000_u64.to_be_bytes();
//! des.encrypt_block(&mut block);
//! // NIST CAVP TECBvartext, the first record.
//! assert_eq!(block, 0x95f8_a5e5_dd31_d900_u64.to_be_bytes());
//! # Ok::<(), oxi_ssl_symm::Error>(())
//! ```
//!
//! # AEADs
//!
//! [`Aes128Gcm`], [`Aes192Gcm`], [`Aes256Gcm`] (NIST SP 800-38D), and
//! [`ChaCha20Poly1305`] (RFC 8439) implement the [`Aead`] trait, which has
//! the shape of the RFC 5116 interface. They are the record ciphers of the
//! TLS 1.3 suites `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, and
//! `TLS_CHACHA20_POLY1305_SHA256`. AES-CCM ([`AesCcm`], SP 800-38C), AES-OCB
//! ([`AesOcb`], RFC 7253), and AES-GCM-SIV ([`AesGcmSiv`], RFC 8452)
//! implement it too, with a 12-byte nonce and a 16-byte tag; CCM and OCB
//! also take every other nonce and tag length OpenSSL does. AES-SIV
//! ([`AesSiv`], RFC 5297) takes its associated data as a vector of strings,
//! the nonce last, and so has its own methods. The same GCM and CCM types run
//! over ARIA as [`Aria128Gcm`] and [`Aria128Ccm`] and their kin.
//!
//! [`AesGcm::sealer`] and [`ChaCha20Poly1305::sealer`] encrypt a plaintext
//! that comes in pieces, each in place as it comes, to the ciphertext and
//! tag one call over the whole would give. CCM has no such form: its first
//! block holds the plaintext's length. Nor does opening, under any AEAD
//! here: it checks the tag before it releases any plaintext, so it takes the
//! whole ciphertext.
//!
//! ```
//! use oxi_ssl_symm::{Aead, ChaCha20Poly1305};
//!
//! let aead = ChaCha20Poly1305::new(&[7; 32]);
//! let nonce = [1; 12];
//! let sealed = aead.seal(&nonce, b"header", b"attack at dawn")?;
//! assert_eq!(sealed.len(), 14 + ChaCha20Poly1305::TAG_LEN);
//! assert_eq!(aead.open(&nonce, b"header", &sealed)?, b"attack at dawn");
//! assert!(aead.open(&nonce, b"footer", &sealed).is_err());
//! # Ok::<(), oxi_ssl_symm::Error>(())
//! ```
//!
//! # Block cipher modes
//!
//! [`CbcEncryptor`] and [`CbcDecryptor`] implement CBC (NIST SP 800-38A) with
//! PKCS#7 padding or none, and [`Ctr`] implements CTR with the full 128-bit
//! big-endian counter, over any [`BlockCipher`]. [`Cfb1`], [`Cfb8`],
//! [`Cfb128`], and [`Ofb`] implement CFB and OFB, and stream too; CBC, CFB1,
//! CFB8, and OFB also run over Triple DES's 8-byte blocks, with [`Cfb64`] its
//! full-block CFB;
//! [`cbc_cts_encrypt`] and [`cbc_cts_decrypt`] run CBC with ciphertext
//! stealing (CS1, CS2, CS3) on one message in place; [`AesKw`] and
//! [`AesKwp`] wrap keys (SP 800-38F, RFC 3394, RFC 5649), and
//! [`DesEde3Wrap`] wraps them under Triple DES (RFC 3217); [`AesXts`] encrypts
//! a disk sector's data unit (SP 800-38E); [`Cmac`] is the MAC of SP 800-38B,
//! and [`Cmac64`] the same over Triple DES's 64-bit blocks.
//! Every mode `openssl enc` runs matches it byte for byte.
//!
//! ```
//! use oxi_ssl_symm::{Aes, Padding, cbc_decrypt, cbc_encrypt};
//!
//! let aes = Aes::new(&[9; 32])?;
//! let ciphertext = cbc_encrypt(&aes, &[0; 16], b"attack at dawn", Padding::Pkcs7)?;
//! assert_eq!(ciphertext.len(), 16);
//! assert_eq!(cbc_decrypt(&aes, &[0; 16], &ciphertext, Padding::Pkcs7)?, b"attack at dawn");
//! # Ok::<(), oxi_ssl_symm::Error>(())
//! ```
//!
//! # Constant time
//!
//! Every cipher and MAC here runs in constant time: no branch, loop bound, or
//! memory index depends on a key, a keystream, a MAC key, or plaintext.
//! Tags, key wrap integrity checks, and equal XTS key halves are compared
//! with `subtle`, and the doublings of CMAC, SIV, OCB, and XTS select their
//! reduction through it.
//! GHASH builds its multiplication from integer multiplications on
//! spaced-out bits instead of tables indexed by the hash key (see [`Ghash`]).
//! Tags are compared with `subtle`. Keys, keystream blocks, and MAC keys are
//! zeroized when dropped.
//!
//! # Secrets in memory
//!
//! Every key, hash key, MAC key, and subkey (CMAC's K1 and K2, OCB's L
//! table) and every buffered keystream or shift register lives in a zeroed
//! heap allocation of the value that owns it, built in place, so moving a
//! cipher copies a pointer and leaves no key behind. Every operation that computes with one
//! runs under a stack wipe, which clears what no named value can reach once
//! it returns: register spills, moved-from slots, and temporaries.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod aead;
mod aes;
mod aria;
mod block_cipher;
mod camellia;
mod cbc;
mod ccm;
mod cfb;
mod chacha20;
mod chacha20poly1305;
mod cmac;
mod ctr;
mod cts;
mod des;
mod des_wrap;
mod doubling;
mod gcm;
mod gcm_siv;
mod ghash;
mod kw;
mod ocb;
mod ofb;
mod poly1305;
mod siv;
mod stack;
mod xts;

pub use aead::{Aead, TAG_SIZE, Tag};
pub use aes::{Aes, Aes128, Aes192, Aes256, BLOCK_SIZE};
pub use aria::{Aria, Aria128, Aria192, Aria256};
pub use block_cipher::BlockCipher;
pub use camellia::{Camellia, Camellia128, Camellia192, Camellia256};
pub use cbc::{
    CbcDecryptor, CbcEncryptor, Padding, cbc_decrypt, cbc_decrypt_in_place, cbc_encrypt,
    cbc_encrypt_in_place, pkcs7_unpadded_len,
};
pub use ccm::{Aes128Ccm, Aes192Ccm, Aes256Ccm, AesCcm, Aria128Ccm, Aria192Ccm, Aria256Ccm};
pub use cfb::{Cfb, Cfb1, Cfb8, Cfb64, Cfb128};
pub use chacha20::{ChaCha20, chacha20_block, chacha20_xor};
pub use chacha20poly1305::{ChaCha20Poly1305, ChaCha20Poly1305Sealer};
pub use cmac::{Cmac, Cmac64};
pub use ctr::Ctr;
pub use cts::{CtsMode, cbc_cts_decrypt, cbc_cts_encrypt};
pub use des::{DesEde, DesEde3};
pub use des_wrap::{DES3_WRAP_IV, DesEde3Wrap, KeyChecksum};
pub use gcm::{
    Aes128Gcm, Aes192Gcm, Aes256Gcm, AesGcm, Aria128Gcm, Aria192Gcm, Aria256Gcm, GcmSealer,
};
pub use gcm_siv::{Aes128GcmSiv, Aes192GcmSiv, Aes256GcmSiv, AesGcmSiv};
pub use ghash::Ghash;
pub use kw::{AesKw, AesKwp, KW_DEFAULT_IV, KWP_DEFAULT_IV};
pub use ocb::{Aes128Ocb, Aes192Ocb, Aes256Ocb, AesOcb};
pub use ofb::Ofb;
pub use poly1305::Poly1305;
pub use siv::{Aes128Siv, Aes192Siv, Aes256Siv, AesSiv, SIV_MAX_ASSOCIATED_DATA};
pub use xts::{Aes128Xts, Aes256Xts, AesXts, XTS_MAX_DATA_UNIT};

/// An error from a symmetric cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The key is not a length the cipher accepts: AES, Camellia, and ARIA
    /// take 16, 24, or 32 bytes.
    InvalidKeyLength {
        /// The length of the key that was given, in bytes.
        len: usize,
    },
    /// The nonce or IV is not a length the cipher accepts.
    InvalidNonceLength {
        /// The length of the nonce that was given, in bytes.
        len: usize,
    },
    /// The authentication tag is not a length the cipher accepts.
    InvalidTagLength {
        /// The length of the tag that was given, in bytes.
        len: usize,
    },
    /// The message or the associated data is longer than one key and nonce
    /// may protect: the block counter would wrap.
    MessageTooLong,
    /// The tag does not match the key, nonce, associated data, and
    /// ciphertext, or an unwrapped key's integrity check failed. The buffer
    /// that held the ciphertext has been zeroed.
    AuthenticationFailed,
    /// Without padding, the input must be a whole number of blocks; with
    /// padding, a ciphertext must be.
    PartialBlock {
        /// The length of the input, in bytes.
        len: usize,
    },
    /// The decrypted data does not end in valid PKCS#7 padding.
    InvalidPadding,
    /// The input is not a length the mode takes: too short for ciphertext
    /// stealing or XTS, not whole semiblocks for key wrap, or fewer bits
    /// than asked for.
    InvalidInputLength {
        /// The length of the input, in bytes.
        len: usize,
    },
    /// The two halves of an XTS key are equal.
    EqualKeyHalves,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidKeyLength { len } => {
                write!(f, "invalid key length {len}; expected 16, 24, or 32 bytes")
            }
            Self::InvalidNonceLength { len } => write!(f, "invalid nonce length {len}"),
            Self::InvalidTagLength { len } => write!(f, "invalid tag length {len}"),
            Self::MessageTooLong => f.write_str("message too long for one key and nonce"),
            Self::AuthenticationFailed => f.write_str("authentication failed"),
            Self::PartialBlock { len } => {
                write!(f, "input length {len} is not a whole number of blocks")
            }
            Self::InvalidPadding => f.write_str("bad decrypt: invalid padding"),
            Self::InvalidInputLength { len } => write!(f, "invalid input length {len}"),
            Self::EqualKeyHalves => f.write_str("the two halves of the XTS key are equal"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
pub(crate) mod testing {
    use alloc::vec::Vec;

    /// splitmix64: a small deterministic generator for test inputs.
    pub(crate) struct TestRng(pub(crate) u64);

    impl TestRng {
        pub(crate) fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        pub(crate) fn fill(&mut self, bytes: &mut [u8]) {
            for chunk in bytes.chunks_mut(8) {
                let word = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
        }

        pub(crate) fn bytes(&mut self, len: usize) -> Vec<u8> {
            let mut out = alloc::vec![0u8; len];
            self.fill(&mut out);
            out
        }

        /// The lengths of `len` bytes cut at random points: empty pieces,
        /// pieces inside one block, and pieces of many blocks.
        pub(crate) fn pieces(&mut self, len: usize) -> Vec<usize> {
            let mut pieces = Vec::new();
            let mut left = len;
            while left > 0 {
                let most = [1, 17, 65, 600, 5000][(self.next_u64() % 5) as usize];
                let piece = (self.next_u64() as usize % (most + 1)).min(left);
                pieces.push(piece);
                left -= piece;
            }
            pieces
        }
    }
}
