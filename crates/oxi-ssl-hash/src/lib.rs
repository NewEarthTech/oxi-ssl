//! Message digests: SHA-1, SHA-2 (FIPS 180-4), SHA-3 and SHAKE (FIPS 202),
//! and HMAC (FIPS 198-1).
//!
//! Each hash function is a type that implements [`Digest`], or [`Xof`] for
//! SHAKE, so callers that know their algorithm at compile time get a
//! fixed-size output array. [`Hasher`] picks the algorithm at run time from
//! an [`Algorithm`], which [`Algorithm::from_name`] parses from the names
//! OpenSSL accepts.
//!
//! Every state finishes in place: [`Digest::finalize_into`] writes the
//! digest where the caller keeps it, [`Xof::reader`] squeezes from the state
//! it borrows, and [`Hmac::set_key`] keys an HMAC where it lives. None of
//! them moves a state, so no copy of the input, the key, or a chaining value
//! is left on the stack, and every state wipes itself when it finishes and
//! when it is dropped.
//!
//! Part of the oxi-ssl workspace. Core crates are `no_std` + `alloc`;
//! the default `std` feature enables std-only conveniences.
//!
//! # Examples
//!
//! ```
//! use oxi_ssl_hash::{Digest, Sha3_256, Shake128, Xof, XofReader};
//!
//! let mut sha3 = Sha3_256::default();
//! sha3.update(b"abc");
//! let mut digest = [0u8; 32];
//! sha3.finalize_into(&mut digest);
//! assert_eq!(digest[..4], [0x3a, 0x98, 0x5d, 0xa7]);
//!
//! let mut shake = Shake128::default();
//! shake.update(b"abc");
//! let mut out = [0u8; 4];
//! shake.reader().read(&mut out);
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

use zeroize::Zeroize;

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
/// any number of times, then [`finalize_into`](Digest::finalize_into) it,
/// which leaves a fresh state behind.
pub trait Digest: Clone + Default {
    /// Output length in bytes.
    const OUTPUT_LEN: usize;
    /// Input block length in bytes (HMAC uses it).
    const BLOCK_LEN: usize;
    /// The digest, a `[u8; OUTPUT_LEN]`.
    type Output: AsRef<[u8]> + AsMut<[u8]> + Copy + Eq + core::fmt::Debug + Zeroize;
    /// An output of zero bytes, `[0; OUTPUT_LEN]`, to write a digest into.
    const ZEROED_OUTPUT: Self::Output;

    /// Feeds message bytes.
    ///
    /// SHA-1, SHA-224, and SHA-256 count the message length in bits modulo
    /// 2^64, and the SHA-512 family modulo 2^128: FIPS 180-4 allows no
    /// longer message, and longer input wraps the count without an error.
    /// SHA-3 has no length limit.
    fn update(&mut self, data: &[u8]);

    /// Pads the message, writes the digest into `out`, and resets this
    /// state to [`Default`], wiping everything it absorbed.
    fn finalize_into(&mut self, out: &mut Self::Output);

    /// Pads the message and returns the digest.
    ///
    /// This moves the state into the call, which leaves a copy of it, and of
    /// any input it buffered, on the caller's stack. It is kept only for the
    /// callers not yet moved to [`finalize_into`](Digest::finalize_into).
    fn finalize(self) -> Self::Output {
        let mut state = self;
        let mut out = Self::ZEROED_OUTPUT;
        state.finalize_into(&mut out);
        out
    }

    /// The digest of `data` in one call.
    ///
    /// The state is wiped in place, but the digest is returned by value, so
    /// copies of it may stay on the stack: write a secret digest with
    /// [`finalize_into`](Digest::finalize_into) where it is kept.
    fn digest(data: &[u8]) -> Self::Output {
        let mut state = Self::default();
        state.update(data);
        let mut out = Self::ZEROED_OUTPUT;
        state.finalize_into(&mut out);
        out
    }
}

/// An extendable-output function.
///
/// [`Default`] gives a fresh state. Feed it with [`update`](Xof::update),
/// then read the output through [`reader`](Xof::reader).
pub trait Xof: Clone + Default {
    /// The output stream [`finalize_xof`](Xof::finalize_xof) returns, which
    /// owns the state.
    type Reader: XofReader;

    /// Feeds message bytes.
    fn update(&mut self, data: &[u8]);

    /// Pads the message in place and returns a reader over the output
    /// stream. The reader borrows this state and squeezes from it; dropping
    /// the reader wipes the state and resets it to [`Default`], ready for a
    /// new message.
    fn reader(&mut self) -> impl XofReader;

    /// Pads the message and returns a reader that owns the state.
    ///
    /// This moves the state into the call, which leaves a copy of it, and so
    /// of the input it absorbed, on the caller's stack. It is kept only for
    /// the callers not yet moved to [`reader`](Xof::reader).
    fn finalize_xof(self) -> Self::Reader;
}

/// Squeezes XOF output. Successive reads continue one output stream, so
/// read(a) then read(b) equals one read of a.len() + b.len() bytes.
pub trait XofReader {
    /// Fills `out` with the next `out.len()` bytes of output.
    fn read(&mut self, out: &mut [u8]);
}
