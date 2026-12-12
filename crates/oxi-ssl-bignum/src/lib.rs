//! Constant-time arbitrary-precision unsigned integers (OpenSSL BN parity).
//!
//! [`Uint`] holds an integer in a number of 64-bit limbs fixed at run time.
//! The limb count is public; values are not. Every operation takes time that
//! depends on the limb counts of its operands only, except methods and
//! functions whose names end in `_vartime`, which take public values.
//!
//! [`Modulus`] is a Montgomery context for an odd modulus: multiplication,
//! squaring, conversion in and out of [`Residue`] form, reduction of wider
//! values, and fixed-window exponentiation. [`Uint::inv_mod`],
//! [`Uint::gcd`], and [`Uint::lcm`] are constant-time. The `prime` module
//! tests and generates primes with Miller-Rabin (FIPS 186-5, Appendix B.3)
//! and trial division by multiplication, never by hardware division.
//!
//! Part of the oxi-ssl workspace. Core crates are `no_std` + `alloc`;
//! the default `std` feature enables std-only conveniences.
//!
//! # Examples
//!
//! ```
//! use oxi_ssl_bignum::{Modulus, Uint};
//!
//! let n = Uint::from_be_bytes(&[0x00, 0xf1]); // 241, a prime
//! let modulus = Modulus::new(&n)?;
//! let base = modulus.to_residue(&Uint::from_u64(7, 1));
//! let power = modulus.pow(&base, &Uint::from_u64(240, 1));
//! assert_eq!(modulus.to_uint(&power), Uint::one(1));
//! # Ok::<(), oxi_ssl_bignum::Error>(())
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
// The unit tests' kernel tally keeps its counts per thread.
#[cfg(all(test, not(feature = "std")))]
extern crate std;

mod digits;
mod gcd;
mod jacobi;
mod kernel;
mod limb;
mod monty;
pub mod prime;
mod radix;
mod uint;

pub use monty::{Modulus, Residue};
pub use uint::Uint;

/// An error from big-integer arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A value does not fit in the requested number of bytes or limbs.
    TooLarge,
    /// A Montgomery modulus is even or less than 3.
    InvalidModulus,
    /// A string is empty or holds a character that is not a digit of its
    /// radix.
    InvalidDigit,
    /// A radix other than 10 or 16 was requested.
    UnsupportedRadix,
    /// A prime of this many bits cannot be generated.
    InvalidPrimeSize,
    /// Prime generation reached its iteration limit (FIPS 186-5, Appendix
    /// A.1.3, steps 4.7 and 5.8).
    PrimeNotFound,
    /// The random generator failed.
    Rng(oxi_ssl_rand::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooLarge => f.write_str("value too large for the requested size"),
            Self::InvalidModulus => f.write_str("modulus must be odd and at least 3"),
            Self::InvalidDigit => f.write_str("invalid digit in number"),
            Self::UnsupportedRadix => f.write_str("radix must be 10 or 16"),
            Self::InvalidPrimeSize => f.write_str("unsupported prime size"),
            Self::PrimeNotFound => f.write_str("no prime found within the iteration limit"),
            Self::Rng(err) => write!(f, "random generator: {err}"),
        }
    }
}

impl core::error::Error for Error {}

impl From<oxi_ssl_rand::Error> for Error {
    fn from(err: oxi_ssl_rand::Error) -> Self {
        Self::Rng(err)
    }
}
