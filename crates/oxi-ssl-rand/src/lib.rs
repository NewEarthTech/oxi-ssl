//! Random number generation: the entropy seam and the DRBG (OpenSSL RAND parity).
//!
//! [`EntropySource`] supplies raw entropy. A DRBG seeded from it implements
//! [`Rng`], which key generation and randomized signing take (ADR 0004, ADR 0006).
//! no_std users supply their own [`EntropySource`].
//!
//! The DRBG is [`CtrDrbg`]: CTR_DRBG from NIST SP 800-90A Rev. 1 with AES-256
//! and the derivation function, OpenSSL's default. With the `std` feature,
//! [`SystemRng`] reads the operating system's generator through `getrandom` on
//! every request (ADR 0007); it can also seed a [`CtrDrbg`].

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod ctr_drbg;
#[cfg(feature = "std")]
mod os;

pub use ctr_drbg::CtrDrbg;
#[cfg(feature = "std")]
pub use os::SystemRng;

/// An error from an entropy source or a random generator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The entropy source could not supply bytes.
    EntropyUnavailable,
    /// An entropy input, nonce, personalization string, or additional input
    /// is shorter or longer than the DRBG accepts.
    InvalidInputLength,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::EntropyUnavailable => f.write_str("entropy source unavailable"),
            Self::InvalidInputLength => f.write_str("DRBG input length out of range"),
        }
    }
}

impl core::error::Error for Error {}

/// A cryptographically secure random generator.
pub trait Rng {
    /// Fill `dest` with random bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when the generator cannot produce output, for example
    /// when a reseed needs entropy the source cannot supply.
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error>;
}

impl<R: Rng + ?Sized> Rng for &mut R {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        (**self).fill_bytes(dest)
    }
}

/// A source of raw entropy that seeds and reseeds a DRBG.
pub trait EntropySource {
    /// Fill `dest` with entropy.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EntropyUnavailable`] when the source cannot supply bytes.
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), Error>;
}

impl<E: EntropySource + ?Sized> EntropySource for &mut E {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        (**self).fill_entropy(dest)
    }
}
