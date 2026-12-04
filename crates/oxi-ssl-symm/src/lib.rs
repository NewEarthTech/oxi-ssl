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

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod aes;

pub use aes::{Aes, Aes128, Aes192, Aes256, BLOCK_SIZE};

/// An error from a symmetric cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The key is not a length the cipher accepts.
    InvalidKeyLength {
        /// The length of the key that was given, in bytes.
        len: usize,
    },
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidKeyLength { len } => {
                write!(
                    f,
                    "invalid AES key length {len}; expected 16, 24, or 32 bytes"
                )
            }
        }
    }
}

impl core::error::Error for Error {}
