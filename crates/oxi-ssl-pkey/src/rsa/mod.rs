//! RSA key generation, signatures, encryption, and key encapsulation (RFC
//! 8017, FIPS 186-5, NIST SP 800-56B Rev. 2), with keys of two primes or
//! more (RFC 8017, section 3.2).
//!
//! [`RsaPrivateKey::generate`] makes primes by FIPS 186-5 Appendix A.1.3 and
//! sizes the key and derives `d` the way OpenSSL does: when the key has at
//! least 2048 bits and `e >= 65537`, OpenSSL takes its FIPS 186-5 path,
//! which rounds an odd size down and reduces `d` modulo
//! `lcm(p - 1, q - 1)`; otherwise `d` is reduced modulo `(p - 1)(q - 1)`.
//! OpenSSL's FIPS path makes its primes by Appendix A.1.6 instead, so the
//! keys match its in shape but not in how their primes were found.
//! [`RsaPrivateKey::generate_multi_prime`] makes keys of up to
//! [`max_primes`] primes as OpenSSL's multi-prime generator shapes them:
//! exactly the asked size, the primes of a third, a quarter, or a fifth of
//! it each, and `d` reduced modulo the product of every `r_i - 1`.
//!
//! The private operation runs in time that depends on the key's size and
//! number of primes only: it blinds its input with a fresh random `r^e`,
//! exponentiates modulo each prime with a fixed window and constant-time
//! table lookups, recombines by Garner's formula as RSADP does (RFC 8017,
//! section 5.1.2, step 2.b), and checks `s^e = m` before it releases `s`,
//! so a fault in a CRT half cannot leak a factor (Boneh, DeMillo, and
//! Lipton 1997).
//!
//! Signatures are over a digest the caller computes: PKCS#1 v1.5
//! ([`RsaPrivateKey::sign_pkcs1v15`]), PSS ([`RsaPrivateKey::sign_pss`])
//! with MGF1 and every salt-length setting OpenSSL accepts, and ANSI X9.31
//! ([`RsaPrivateKey::sign_x931`]), each over the hashes OpenSSL takes for
//! it.
//!
//! Encryption is RSAES-OAEP ([`RsaPublicKey::encrypt_oaep`]), with the label
//! hash and the MGF1 hash set apart as OpenSSL allows, and RSAES-PKCS1-v1_5
//! ([`RsaPublicKey::encrypt_pkcs1v15`]); key encapsulation is RSASVE
//! ([`RsaPublicKey::encapsulate`]). Decryption runs the same blinded and
//! checked private operation as signing, and decodes the padding in time
//! that depends on the lengths only. PKCS#1 v1.5 decryption uses implicit
//! rejection by default, as OpenSSL does since 3.2
//! ([`RsaPrivateKey::decrypt_pkcs1v15`]): a padding that does not check
//! decrypts to a synthetic message, byte for byte OpenSSL's, rather than to
//! an error a padding oracle could read.
//!
//! ```
//! use oxi_ssl_hash::{Algorithm, Digest, Sha256};
//! use oxi_ssl_pkey::rsa::{F4, OaepParams, PssParams, RsaPrivateKey};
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
//! let key = RsaPrivateKey::generate(1024, &F4, &mut rng)?;
//! let digest = Sha256::digest(b"message");
//!
//! let signature = key.sign_pkcs1v15(Algorithm::Sha256, &digest, &mut rng)?;
//! key.public_key().verify_pkcs1v15(Algorithm::Sha256, &digest, &signature)?;
//!
//! let params = PssParams::new(Algorithm::Sha256);
//! let signature = key.sign_pss(&params, &digest, &mut rng)?;
//! key.public_key().verify_pss(&params, &digest, &signature)?;
//!
//! let params = OaepParams::new(Algorithm::Sha256).with_label(b"context");
//! let ciphertext = key.public_key().encrypt_oaep(&params, b"secret", &mut rng)?;
//! let message = key.decrypt_oaep(&params, &ciphertext, &mut rng)?;
//! assert_eq!(message.as_slice(), b"secret");
//!
//! let (ciphertext, secret) = key.public_key().encapsulate(&mut rng)?;
//! assert_eq!(key.decapsulate(&ciphertext, &mut rng)?, secret);
//! # Ok::<(), oxi_ssl_pkey::rsa::Error>(())
//! ```

mod ct;
mod key;
mod mgf1;
mod oaep;
mod pkcs1v15;
mod primitive;
mod pss;
mod rsaes_pkcs1v15;
mod sve;
mod x931;

pub use key::{RsaPrivateKey, RsaPublicKey};
pub use oaep::OaepParams;
pub use pkcs1v15::digest_info_prefix;
pub use pss::{PssParams, SaltLength};
pub use x931::x931_hash_id;

use oxi_ssl_hash::Algorithm;

/// The largest modulus, in bits, that keys may have (OpenSSL's limit).
pub const MAX_MODULUS_BITS: usize = 16384;

/// The smallest modulus, in bits, that [`RsaPrivateKey::generate`] makes
/// (OpenSSL's limit).
pub const MIN_GENERATE_BITS: usize = 512;

/// The most primes any key may have to be valid, and to be made (OpenSSL's
/// limit; RFC 8017 sets none).
pub const MAX_PRIMES: usize = 5;

/// The most primes a valid key of `bits` bits may have, which
/// [`RsaPrivateKey::generate_multi_prime`] makes and [`RsaPrivateKey::check`]
/// accepts: 2 below 1024 bits, 3 below 4096, 4 below 8192, and
/// [`MAX_PRIMES`] from there, as OpenSSL 4.1 allows.
pub fn max_primes(bits: usize) -> usize {
    match bits {
        0..1024 => 2,
        1024..4096 => 3,
        4096..8192 => 4,
        _ => MAX_PRIMES,
    }
}

/// Above this many modulus bits, a public operation refuses an `e` longer
/// than [`MAX_LARGE_KEY_EXPONENT_BITS`] (OpenSSL's limit).
pub const SMALL_MODULUS_BITS: usize = 3072;

/// The longest `e`, in bits, that a public operation accepts for a modulus
/// over [`SMALL_MODULUS_BITS`].
pub const MAX_LARGE_KEY_EXPONENT_BITS: usize = 64;

/// `e = 65537`, big-endian.
pub const F4: [u8; 3] = [0x01, 0x00, 0x01];

/// The stack an operation on a private key may use, in 64-bit words: one and a
/// half times the deepest an x86-64 build can reach below the caller of every
/// operation on a private key, by a static bound over the compiled call graph
/// (each function's frame from its pushes and stack adjustments, summed along
/// its deepest chain of direct calls; panics and calls through a `dyn` are left
/// out). With optimization that is 8544 bytes, for loading a 6144-bit key,
/// whose CRT constants go through the Karatsuba step of the 96-word Montgomery
/// products (7616 for key generation; 4560 for loading a key before the step);
/// with debug assertions, whose builds are unoptimized by default and keep
/// every temporary in its own slot, 30360 bytes, for OAEP decryption. Both are
/// the same at 2048 and 4096 bits, since every number lives on the heap. The
/// depth test measures every operation on 2048- and 4096-bit keys writing at
/// most 3,304 bytes below the wipe in a release build, for key generation, and
/// 5,408 in the x86-64-v3 build of this repository's test profile, which has
/// debug assertions and optimization on and so wipes more than it needs
/// (`docs/research/residue.md`, "Stack depth").
const STACK_WORDS: usize = if cfg!(debug_assertions) { 7168 } else { 1608 };

/// Runs `f`, which computes with a private key, then zeroes the stack it
/// used (`crate::stack::wiping_stack`).
fn wiping_stack<T>(f: impl FnOnce() -> T) -> T {
    crate::stack::wiping_stack::<STACK_WORDS, T>(f)
}

/// A private key whose parts do not fit together. The messages are those of
/// `openssl rsa -check`, except for [`KeyProblem::DNotBelowN`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyProblem {
    /// `e` is even or 1.
    BadE,
    /// The key has more primes than [`max_primes`] allows for its size.
    InvalidMultiPrime,
    /// `n` is not `p q`, for a key of two primes.
    NNotPq,
    /// `n` is not the product of the primes, for a key of more than two.
    NNotProduct,
    /// `p` is not prime.
    PNotPrime,
    /// `q` is not prime.
    QNotPrime,
    /// A prime after the second is not prime.
    RNotPrime,
    /// `d e` is not 1 modulo every `r_i - 1`, which together are `λ(n)`.
    DeNotOne,
    /// `d` is not below `n`. OpenSSL accepts such a `d` when it has no more
    /// bits than `n` and fits the other parts, and does not load a key whose
    /// `d` is longer; this module refuses both, so that
    /// [`RsaPrivateKey::d`] has the modulus length.
    DNotBelowN,
    /// `dP` is not `d mod (p - 1)`.
    DpNotD,
    /// `dQ` is not `d mod (q - 1)`.
    DqNotD,
    /// `qInv q` is not 1 modulo `p`, or `q` has no inverse modulo `p`.
    QinvNotInverse,
    /// A prime's CRT exponent `d_i`, after the second, is not
    /// `d mod (r_i - 1)`.
    ExponentNotD,
    /// A CRT coefficient `t_i`, after `qInv`, does not invert the product of
    /// the primes before `r_i` modulo `r_i`, or that product has no inverse
    /// (a repeated prime).
    CoefficientNotInverse,
}

impl core::fmt::Display for KeyProblem {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::BadE => "bad e value",
            Self::InvalidMultiPrime => "invalid multi prime key",
            Self::NNotPq => "n does not equal p q",
            Self::NNotProduct => "n does not equal product of primes",
            Self::PNotPrime => "p not prime",
            Self::QNotPrime => "q not prime",
            Self::RNotPrime => "mp r not prime",
            Self::DeNotOne => "d e not congruent to 1",
            Self::DNotBelowN => "d not below n",
            Self::DpNotD => "dmp1 not congruent to d",
            Self::DqNotD => "dmq1 not congruent to d",
            Self::QinvNotInverse => "iqmp not inverse of q",
            Self::ExponentNotD => "mp exponent not congruent to d",
            Self::CoefficientNotInverse => "mp coefficient not inverse of r",
        })
    }
}

/// An error from an RSA operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The modulus is even or less than 3.
    InvalidModulus,
    /// The modulus has more than [`MAX_MODULUS_BITS`] bits.
    ModulusTooLarge,
    /// Key generation was asked for fewer than [`MIN_GENERATE_BITS`] bits.
    KeySizeTooSmall,
    /// Key generation was asked for fewer than two primes, or more than
    /// [`max_primes`] allows for the size (OpenSSL's "key prime num
    /// invalid").
    InvalidPrimeCount,
    /// Key generation was asked for an even `e` or one below 3.
    ExponentOutOfRange,
    /// A public operation's `e` is at least `n`, or is longer than
    /// [`MAX_LARGE_KEY_EXPONENT_BITS`] with a modulus over
    /// [`SMALL_MODULUS_BITS`] (OpenSSL's "bad e value"); RSASVE's `e` is 0
    /// or 1 (OpenSSL's "invalid key"); or a key's `e` is longer than
    /// [`MAX_MODULUS_BITS`].
    BadExponent,
    /// The parts of a private key do not fit together.
    InvalidPrivateKey(KeyProblem),
    /// A private key came with fewer than two primes.
    MissingPrimes,
    /// `e` has no inverse modulo `lcm(p - 1, q - 1)` (or `(p - 1)(q - 1)`).
    ExponentNotInvertible,
    /// The hash cannot be used in this RSA padding, as OpenSSL allows it in
    /// none: SHAKE128 and SHAKE256 anywhere; SHA2-256/192, BLAKE2, and
    /// KECCAK in a PKCS#1 v1.5 or PSS signature, PSS's MGF1 included, though
    /// OAEP takes them; and any hash but SHA-1, SHA-256, SHA-384, and
    /// SHA-512 in an ANSI X9.31 signature.
    UnsupportedDigest(Algorithm),
    /// The digest's length is not the hash's output length.
    InvalidDigestLength,
    /// The encoded message does not fit the key: for PKCS#1 v1.5 the
    /// DigestInfo needs 11 more bytes than it has, for PSS the hash and
    /// salt need 2 more bytes than it has, and for ANSI X9.31 the digest
    /// needs 3 more.
    DigestTooBigForKey,
    /// A raw private operation's input is not below the modulus.
    MessageOutOfRange,
    /// The message is longer than the encryption padding leaves room for:
    /// `k - 2 hLen - 2` bytes for OAEP, where `hLen` is the label hash's
    /// length, and `k - 11` for PKCS#1 v1.5, for a `k`-byte modulus
    /// (OpenSSL's "data too large for key size").
    MessageTooLong,
    /// The value given to a deterministic encryption function does not fit
    /// it: an OAEP seed that is not the label hash's length, a PKCS#1 v1.5
    /// padding string that is not `k - mLen - 3` nonzero bytes, or an
    /// RSASVE secret that is not `k` bytes from 2 to `n - 2`.
    InvalidRandomInput,
    /// The ciphertext is empty (OpenSSL's "data too small"), or an RSASVE
    /// ciphertext is 0 or 1.
    CiphertextTooSmall,
    /// The ciphertext is longer than the modulus, leading zero bytes
    /// included (OpenSSL's "data greater than mod len").
    CiphertextTooLong,
    /// An RSASVE ciphertext is not exactly the modulus length (OpenSSL's
    /// "bad length").
    CiphertextLength,
    /// The ciphertext, read as an integer, is not below the modulus, or an
    /// RSASVE ciphertext is above `n - 2` (OpenSSL's "data too large for
    /// modulus").
    CiphertextOutOfRange,
    /// OAEP decryption failed: one error for every way the encoded message
    /// can be wrong, and for a key too short for the label hash (OpenSSL's
    /// "oaep decoding error").
    OaepDecoding,
    /// PKCS#1 v1.5 decryption without implicit rejection failed: one error
    /// for every way the encoded message can be wrong, and for a key shorter
    /// than 11 bytes, with or without implicit rejection (OpenSSL's "pkcs
    /// decoding error").
    PkcsDecoding,
    /// A signature's length is not the modulus length, or for ANSI X9.31,
    /// which reads a shorter one as the number it spells, is longer.
    SignatureLength,
    /// A signature, read as an integer, is not below the modulus.
    SignatureOutOfRange,
    /// The signature does not verify.
    InvalidSignature,
    /// The private operation's result failed its check against the public
    /// key, so it was withheld.
    FaultDetected,
    /// The random generator gave no usable blinding value after several
    /// tries, which a working generator does with negligible probability.
    RandomnessRejected,
    /// Key generation found no primes within FIPS 186-5's iteration limits,
    /// which a working generator does with negligible probability.
    KeyGenerationFailed,
    /// The random generator failed.
    Rng(oxi_ssl_rand::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidModulus => f.write_str("RSA modulus is even or less than 3"),
            Self::ModulusTooLarge => write!(f, "RSA modulus over {MAX_MODULUS_BITS} bits"),
            Self::KeySizeTooSmall => write!(f, "RSA key size below {MIN_GENERATE_BITS} bits"),
            Self::InvalidPrimeCount => f.write_str("invalid number of primes for the RSA key size"),
            Self::ExponentOutOfRange => f.write_str("RSA public exponent is even or below 3"),
            Self::BadExponent => f.write_str("bad RSA public exponent for this modulus"),
            Self::InvalidPrivateKey(problem) => write!(f, "invalid RSA private key: {problem}"),
            Self::MissingPrimes => f.write_str("RSA private key with fewer than two primes"),
            Self::ExponentNotInvertible => {
                f.write_str("RSA public exponent has no inverse modulo the key's totient")
            }
            Self::UnsupportedDigest(algorithm) => {
                write!(f, "{} is not allowed in RSA padding", algorithm.name())
            }
            Self::InvalidDigestLength => f.write_str("digest length does not match its hash"),
            Self::DigestTooBigForKey => f.write_str("digest too big for RSA key"),
            Self::MessageOutOfRange => f.write_str("RSA input is not below the modulus"),
            Self::MessageTooLong => f.write_str("message too long for RSA key size"),
            Self::InvalidRandomInput => {
                f.write_str("seed, padding, or secret does not fit the RSA encryption")
            }
            Self::CiphertextTooSmall => f.write_str("RSA ciphertext too small"),
            Self::CiphertextTooLong => f.write_str("RSA ciphertext longer than the modulus"),
            Self::CiphertextLength => f.write_str("wrong RSA ciphertext length"),
            Self::CiphertextOutOfRange => f.write_str("RSA ciphertext is out of range"),
            Self::OaepDecoding => f.write_str("RSA OAEP decoding error"),
            Self::PkcsDecoding => f.write_str("RSA PKCS#1 v1.5 decoding error"),
            Self::SignatureLength => f.write_str("wrong RSA signature length"),
            Self::SignatureOutOfRange => f.write_str("RSA signature is not below the modulus"),
            Self::InvalidSignature => f.write_str("invalid RSA signature"),
            Self::FaultDetected => f.write_str("RSA private operation failed its check"),
            Self::RandomnessRejected => {
                f.write_str("random generator gave no usable RSA blinding value")
            }
            Self::KeyGenerationFailed => f.write_str("RSA key generation found no primes"),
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
