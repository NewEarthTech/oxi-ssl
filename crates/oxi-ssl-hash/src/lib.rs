//! Message digests: SHA-1, SHA-2 (FIPS 180-4), SHA-3 and SHAKE (FIPS 202),
//! and HMAC (FIPS 198-1).
//!
//! Each hash function is a type that implements [`Digest`], or [`Xof`] for
//! SHAKE, so callers that know their algorithm at compile time get a
//! fixed-size output array. [`Hasher`] picks the algorithm at run time from
//! an [`Algorithm`], which [`Algorithm::from_name`] parses from the names
//! OpenSSL accepts. Every state zeroizes on drop.
//!
//! Part of the oxi-ssl workspace. Core crates are `no_std` + `alloc`;
//! the default `std` feature enables std-only conveniences.
//!
//! # Examples
//!
//! ```
//! use oxi_ssl_hash::{Digest, Sha3_256, Shake128, Xof, XofReader};
//!
//! let digest = Sha3_256::digest(b"abc");
//! assert_eq!(digest[..4], [0x3a, 0x98, 0x5d, 0xa7]);
//!
//! let mut shake = Shake128::default();
//! shake.update(b"abc");
//! let mut reader = shake.finalize_xof();
//! let mut out = [0u8; 4];
//! reader.read(&mut out);
//! assert_eq!(out, [0x58, 0x81, 0x09, 0x2d]);
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod algorithm;
mod block;
pub mod hkdf;
mod hmac;
mod keccak;
pub mod pbkdf2;
mod sha1;
mod sha2;
mod sha3;

pub use algorithm::{Algorithm, Error, Hasher};
pub use hmac::Hmac;
pub use keccak::keccak_f1600;
pub use sha1::Sha1;
pub use sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
pub use sha3::{
    Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake128Reader, Shake256, Shake256Reader,
};

/// A fixed-output hash function.
///
/// [`Default`] gives a fresh state. Feed it with [`update`](Digest::update)
/// any number of times, then [`finalize`](Digest::finalize) it.
pub trait Digest: Clone + Default {
    /// Output length in bytes.
    const OUTPUT_LEN: usize;
    /// Input block length in bytes (HMAC uses it).
    const BLOCK_LEN: usize;
    /// The digest, a `[u8; OUTPUT_LEN]`. It is mutable as bytes so that
    /// HMAC can wipe a hashed key.
    type Output: AsRef<[u8]> + AsMut<[u8]> + Copy + Eq + core::fmt::Debug;

    /// Feeds message bytes.
    fn update(&mut self, data: &[u8]);

    /// Pads the message and returns the digest.
    fn finalize(self) -> Self::Output;

    /// The digest of `data` in one call.
    fn digest(data: &[u8]) -> Self::Output {
        let mut state = Self::default();
        state.update(data);
        state.finalize()
    }
}

/// An extendable-output function.
pub trait Xof: Clone + Default {
    /// Squeezes the output.
    type Reader: XofReader;

    /// Feeds message bytes.
    fn update(&mut self, data: &[u8]);

    /// Pads the message and starts the output stream.
    fn finalize_xof(self) -> Self::Reader;
}

/// Squeezes XOF output. Successive reads continue one output stream, so
/// read(a) then read(b) equals one read of a.len() + b.len() bytes.
pub trait XofReader {
    /// Fills `out` with the next `out.len()` bytes of output.
    fn read(&mut self, out: &mut [u8]);
}
