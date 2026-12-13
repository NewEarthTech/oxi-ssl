//! Finite-field Diffie-Hellman (NIST SP 800-56A Rev. 3, PKCS #3, ANSI
//! X9.42): the named groups of RFC 7919, RFC 3526, and RFC 5114, safe-prime
//! parameter generation ([`Params::generate_safe_prime`]), X9.42 parameter
//! generation by FIPS 186 ([`Params::generate_fips186`]), key generation,
//! and key agreement with full public-key validation.
//!
//! ```
//! use oxi_ssl_pkey::dh::{Group, PrivateKey};
//! # use oxi_ssl_rand::{Error, Rng};
//! # struct TestRng(u64);
//! # impl Rng for TestRng {
//! #     fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
//! #         for byte in dest {
//! #             self.0 ^= self.0 << 13;
//! #             self.0 ^= self.0 >> 7;
//! #             self.0 ^= self.0 << 17;
//! #             *byte = (self.0 >> 32) as u8;
//! #         }
//! #         Ok(())
//! #     }
//! # }
//!
//! // Real callers pass `oxi_ssl_rand::SystemRng` or a seeded `CtrDrbg`.
//! # let mut rng = TestRng(0x0123_4567_89ab_cdef);
//! let params = Group::Ffdhe2048.params();
//! let alice = PrivateKey::generate(&params, &mut rng)?;
//! let bob = PrivateKey::generate(&params, &mut rng)?;
//! let ours = alice.diffie_hellman(bob.public_key())?;
//! let theirs = bob.diffie_hellman(alice.public_key())?;
//! assert_eq!(ours.as_bytes(), theirs.as_bytes());
//! assert_eq!(ours.as_bytes().len(), 256);
//! # Ok::<(), oxi_ssl_pkey::dh::Error>(())
//! ```
//!
//! # Methods
//!
//! Every exponentiation with a private value is `oxi_ssl_bignum`'s
//! fixed-window method over Montgomery residues, which reads each table
//! entry under a mask, so its time depends on the widths of `p` and of the
//! private value only. A private value's width is fixed by how the key was
//! made: the length drawn (225 to 400 bits for the named safe-prime groups
//! by default, as OpenSSL draws) or the length of the bytes it was read
//! from. Public-key validation handles public values only and runs in
//! variable time; in a named safe-prime group its subgroup test is a Jacobi
//! symbol rather than an exponentiation by `q`.
//!
//! # Differences from OpenSSL
//!
//! OpenSSL checks only the range of a peer's key in a named safe-prime
//! group (SP 800-56A's partial validation) and accepts one outside the
//! subgroup of order `q`; this module refuses it. It also refuses at load
//! the parameters and private values OpenSSL loads and refuses later or
//! only under `-check`. `docs/research/dh-oracle.md` lists each case with
//! the command that shows OpenSSL's behavior.
//!
//! # Side channels
//!
//! Key generation, loading and writing a private value, and agreement run
//! in constant time in the private value and the shared secret:
//! `scripts/ct-scans/dh.scan` checks the optimized code for riscv64gc and
//! x86_64 from each non-generic function that holds them. The branches that
//! remain decide what the caller sees: whether a drawn candidate is out of
//! range (a new draw), whether a value read is out of range, and whether
//! the shared secret is 0, 1, or `p - 1` (all errors). The unpadded
//! secret's length shows its leading zero bytes, as its use in TLS 1.2
//! requires.
//!
//! Every operation with a private value wipes the stack it used,
//! [`STACK_WORDS`] 64-bit words below the method's frame.

mod constants;
mod fips186;
mod generate;
mod group;
mod key;
mod params;

pub use fips186::{Fips186Method, Fips186Params, Fips186Request};
pub use generate::generated_private_bits;
pub use group::Group;
pub use key::{PrivateKey, PublicKey, SecretBytes, SharedSecret};
pub use params::Params;

/// The shortest `p`, in bits, that parameters may have: OpenSSL refuses a
/// shorter one at key generation and agreement ("modulus too small").
pub const MIN_MODULUS_BITS: usize = 512;

/// The longest `p`, in bits, that parameters may have: OpenSSL refuses a
/// longer one at key generation and agreement ("modulus too large").
pub const MAX_MODULUS_BITS: usize = 10_000;

/// The stack an operation with a private value wipes, in 64-bit words: one and
/// a half times the deepest an x86-64 build can reach below the caller of each
/// operation, by a static bound over the compiled call graph (each function's
/// frame from its pushes and stack adjustments, summed along its deepest chain
/// of direct calls; panics and calls through a `dyn` are left out). With
/// optimization that is 6032 bytes, for agreement in ffdhe6144, whose Karatsuba
/// step, its product of halves, and their 51-digit product take 1624-, 1640-
/// and 1104-byte frames (5952 for key generation); with debug assertions, whose
/// builds are unoptimized by default and keep every temporary in its own slot,
/// 12048 bytes, for agreement through the 64-bit column loops (11856 for key
/// generation). The depth test measures agreement in ffdhe6144 as the deepest
/// too, writing 5,600 bytes below the wipe in a release build and 5,240 in this
/// repository's test profile, which has debug assertions and optimization on
/// and so wipes more than it needs (`docs/research/residue.md`, "Stack depth"). Every number lives on the heap,
/// so the depth barely grows with `p`.
pub const STACK_WORDS: usize = if cfg!(debug_assertions) { 2264 } else { 1136 };

/// Runs `f`, which computes with a private value, then zeroes the stack it
/// used (`crate::stack::wiping_stack`).
fn wiping_stack<T>(f: impl FnOnce() -> T) -> T {
    crate::stack::wiping_stack::<STACK_WORDS, T>(f)
}

/// Why a public key was refused (SP 800-56A Rev. 3, section 5.6.2.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublicKeyProblem {
    /// `y` is 0 or 1 (OpenSSL's "check pubkey too small").
    TooSmall,
    /// `y` is `p - 1` or larger (OpenSSL's "check pubkey too large").
    TooLarge,
    /// `y^q` is not 1 modulo `p` (OpenSSL's "check pubkey invalid").
    NotInSubgroup,
}

impl core::fmt::Display for PublicKeyProblem {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::TooSmall => "below 2",
            Self::TooLarge => "above p - 2",
            Self::NotInSubgroup => "not in the subgroup of order q",
        })
    }
}

/// An error from a Diffie-Hellman operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// `p` is even.
    InvalidModulus,
    /// `p` has fewer than [`MIN_MODULUS_BITS`] bits.
    ModulusTooSmall,
    /// `p` has more than [`MAX_MODULUS_BITS`] bits.
    ModulusTooLarge,
    /// `g` is not in `[2, p - 2]`, or `g^q` is not 1 modulo `p`.
    InvalidGenerator,
    /// `q` is even, not in `(1, p)`, or does not divide `p - 1`; or, for
    /// [`Params::check`], not prime.
    InvalidSubgroupOrder,
    /// A private-key length the parameters do not allow.
    InvalidPrivateLength,
    /// A private value is not in `[1, q - 1]`, or `[1, p - 2]` without `q`.
    InvalidPrivateKey,
    /// A public key failed validation.
    InvalidPublicKey(PublicKeyProblem),
    /// The two keys of an agreement have different parameters (OpenSSL's
    /// "mismatching domain parameters").
    ParameterMismatch,
    /// The shared secret is 0, 1, or `p - 1` (SP 800-56A Rev. 3, section
    /// 5.7.1.1; OpenSSL's "invalid secret").
    InvalidSharedSecret,
    /// The random generator gave no candidate in range after many draws,
    /// which a working generator does with negligible probability.
    RandomnessRejected,
    /// Parameter generation was asked for sizes, a hash, or a generator
    /// its method does not take, or for a seed that yields no parameters.
    UnsupportedGeneration,
    /// The random generator failed.
    Rng(oxi_ssl_rand::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidModulus => f.write_str("DH modulus is not an odd prime"),
            Self::ModulusTooSmall => write!(f, "DH modulus below {MIN_MODULUS_BITS} bits"),
            Self::ModulusTooLarge => write!(f, "DH modulus over {MAX_MODULUS_BITS} bits"),
            Self::InvalidGenerator => f.write_str("unsuitable DH generator"),
            Self::InvalidSubgroupOrder => f.write_str("invalid DH subgroup order q"),
            Self::InvalidPrivateLength => f.write_str("DH private key length out of range"),
            Self::InvalidPrivateKey => f.write_str("invalid DH private key"),
            Self::InvalidPublicKey(problem) => write!(f, "invalid DH public key: {problem}"),
            Self::ParameterMismatch => f.write_str("mismatching DH domain parameters"),
            Self::InvalidSharedSecret => f.write_str("invalid DH shared secret"),
            Self::RandomnessRejected => {
                f.write_str("random generator gave no DH private key in range")
            }
            Self::UnsupportedGeneration => f.write_str("unsupported DH parameter generation"),
            Self::Rng(err) => write!(f, "random generator failed: {err}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Rng(err) => Some(err),
            _ => None,
        }
    }
}

impl From<oxi_ssl_rand::Error> for Error {
    fn from(err: oxi_ssl_rand::Error) -> Self {
        Self::Rng(err)
    }
}
