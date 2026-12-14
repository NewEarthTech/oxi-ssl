//! ML-DSA, the module-lattice-based digital signature algorithm (FIPS 204).
//!
//! Three parameter sets, ML-DSA-44, ML-DSA-65, and ML-DSA-87, chosen at run
//! time through [`ParameterSet`]. A [`SigningKey`] comes from a 32-byte seed
//! ξ, from a random generator, or from the expanded private key of FIPS 204
//! section 7.2. It signs in every mode FIPS 204 defines:
//!
//! - pure ML-DSA with a context string (Algorithm 2), hedged or
//!   deterministic;
//! - HashML-DSA, which signs a digest of the message (Algorithm 4);
//! - Sign_internal over a message string the caller formatted (Algorithm 7);
//! - external μ, where the caller computed μ = H(tr ‖ M′) itself
//!   (Algorithm 7, line 6).
//!
//! A [`VerifyingKey`] checks each of them.
//!
//! # Examples
//!
//! ```
//! use oxi_ssl_pkey::ml_dsa::{ParameterSet, SigningKey};
//!
//! let key = SigningKey::from_seed(ParameterSet::MlDsa65, &[7; 32]);
//! let signature = key.sign_deterministic(b"message", b"context")?;
//! assert_eq!(signature.len(), ParameterSet::MlDsa65.signature_len());
//! key.verifying_key().verify(b"message", b"context", &signature)?;
//! # Ok::<(), oxi_ssl_pkey::ml_dsa::Error>(())
//! ```
//!
//! # Side channels
//!
//! Key generation and signing run in time independent of the private key,
//! with the exceptions below.
//!
//! Signing is a rejection loop. FIPS 204 section 6.2 calls each rejected
//! candidate "an invalid signature whose release would leak information
//! about the private key", and section 3.6.3 requires such intermediate
//! data to be destroyed as soon as it is no longer needed: a rejected
//! candidate is wiped before the next attempt. The time a signature takes
//! still shows three things: the number of attempts, which condition of
//! Algorithm 7 rejected each candidate, and the challenge c of each
//! candidate, because SampleInBall branches on c̃. Section 5.5 of the
//! CRYSTALS-Dilithium specification (version 3.1, the round-3 submission
//! FIPS 204 standardizes) argues the first two are safe to reveal:
//!
//! > When performing rejection sampling, our code reveals which of the
//! > conditions was the reason for the rejection, and in case of the norm
//! > checks, which coefficient violated the bound. This is safe since the
//! > rejection probabilities for each coefficient are independent of secret
//! > data. The challenges reveal information about H(µ ‖ w1) also in the
//! > case of rejected y, but this does not reveal any information about the
//! > secret key when H is modelled as a random oracle and w1 has high
//! > min-entropy.
//!
//! The rate at which each condition rejects does not depend on the key.
//! For z = y + cs1, whatever the coefficient of cs1, 2β + 1 of the 2γ1
//! values of a coefficient of y put z outside the bound; measured on
//! ML-DSA-65 keys with every coefficient of s set to 0, +4, and −4, a
//! candidate whose r0 passes fails z at rates of 0.381, 0.383, and 0.378.
//! Each norm check scans its whole vector and branches once on the result,
//! so it reveals which condition rejected, but not which coefficient.
//!
//! The challenges of rejected candidates are not harmless in every setting.
//! Zhou, Wang, Sun, and Yu, "Rejected Signatures' Challenges Pose New
//! Challenges" (TCHES 2025(4), IACR ePrint 2025/214), recover the key from
//! rejected candidates' c together with their rejected z, which they read
//! from the power drawn by the NTT and the norm check. Timing gives an
//! observer c but not z, and FIPS 204 sets no order on the two conditions
//! of line 23, so signing checks r0 before z and computes z only for a
//! candidate whose r0 passes: a rejected z then exists in about 12% of
//! attempts rather than 38% (ML-DSA-65, measured), and the accepted
//! candidate is the same in either order. Nothing here defends against
//! power or electromagnetic analysis.
//!
//! ExpandS (Algorithm 33) samples s1 and s2 by rejection from SHAKE256
//! output and branches on whether each half-byte is accepted. Which
//! half-bytes are rejected is independent of the values accepted, so the
//! branch reveals nothing about s1 or s2, by the reasoning section 5.5
//! applies to the rejection conditions.
//!
//! Everything else that touches a secret takes no branch, select, or
//! division on it, and no secret bit or sign becomes a mask. Every
//! reduction takes a quotient by multiplication and shift and multiplies it
//! back, exactly over its input range, so none needs a correction step:
//! Montgomery reduction (Algorithm 49) on unsigned representatives,
//! x − q·⌊x/2^23⌋ once inside the inverse NTT, x − q·⌊x/q⌋ for mod q and
//! mod± q, and Decompose's quotient by 2γ2 and its wrap at q − 1. The
//! transforms follow Seiler, "Faster AVX2 optimized NTT multiplication for
//! Ring-LWE lattice cryptography" (IACR ePrint 2018/039), written so that
//! the compiler vectorizes them with SSE2 (`poly.rs`). MakeHint compares
//! two high parts through `subtle`. A norm check ORs bound − 1 − x and
//! bound − 1 + x over the whole vector, so no coefficient's sign is taken,
//! only the answer's. `scripts/ct-check.sh` scans the optimized code of key
//! generation, key loading, and signing for any branch, select, memory
//! index, or division on a secret outside the exceptions above. Rejected
//! candidates are wiped before the next attempt and the working memory
//! when signing returns. Key generation, key loading, and signing run under
//! a stack wipe (`crate::stack::wiping_stack`), which clears the copies the
//! compiler spills into frames that are dead when they return, such as the
//! Keccak state lanes that hold ExpandMask's output. Verification handles
//! public data only and branches freely.
//!
//! # Stack
//!
//! Key generation, key loading, and signing wipe 5632 bytes of stack below
//! the method's own frame when they return (`crate::stack::wiping_stack`),
//! one size for every parameter set. Verification uses only public values
//! and wipes nothing.
//!
//! Keys, candidate signatures, and working memory all live on the heap, in
//! zeroed allocations the compiler writes in place, so the stack an
//! operation needs does not grow with the parameter set. The depth test
//! measures building a key writing at most 2464 bytes below the wipe
//! (`generate` with ML-DSA-87) and signing at most 2160 in a release build
//! on x86-64, and at most 2728 in the x86-64-v3 build (`docs/research/residue.md`, "Stack depth"); one and a
//! half times 2728 is 4092 bytes, within the wipe's 5632. The static bound
//! on thumbv7em from `scripts/stack-bound.py` is 2704 bytes to build a key
//! and 2512 to sign.
//!
//! The wipe writes all of its region, so it sets the least free stack a
//! caller needs, which [`SigningKey`] lists for each method: at most 6200
//! bytes on x86-64, as the depth test measures it, and 6008 on thumbv7em,
//! the wipe's frame of 5648 bytes under the frames of the method and of the
//! functions it calls on the way to the wipe. Every operation runs on a
//! thread with an 8 KiB stack. `generate`, `sign`, and `sign_prehash` call
//! the random generator inside the wiped region, so its stack adds to
//! theirs.
//!
//! An unoptimized build first builds each value it boxes on the stack, so
//! under `cfg(debug_assertions)` each set and operation wipes a size of its
//! own, up to 208,896 bytes. No safe measurement has sized an unoptimized
//! build; in the build with debug assertions `cargo test` makes, which is
//! optimized, the depth test measures every set and operation writing at
//! most 2496 bytes below the wipe (2728 for x86-64-v3), so there it wipes
//! far more than it needs.
//!
//! # Attempt limit
//!
//! Signing gives up with [`Error::AttemptLimit`] after 814 rejected
//! candidates in a row, the least bound FIPS 204 Appendix C allows. A
//! correct implementation reaches it with probability at most 2^−256, so
//! the error means a fault, not bad luck; without the bound a fault would
//! loop forever.

mod encoding;
mod internal;
mod params;
mod poly;
mod rounding;
mod sampling;

use alloc::vec::Vec;

use oxi_ssl_hash::{Algorithm, Hasher};
use oxi_ssl_rand::Rng;
use zeroize::Zeroizing;

use internal::{Private, Public};
pub use params::ParameterSet;

use crate::reveal::draw_secret;

/// The longest context string FIPS 204 allows (Algorithm 2, line 1).
const MAX_CONTEXT_LEN: usize = 255;

/// An error from ML-DSA.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A context string longer than 255 bytes (FIPS 204 Algorithm 2,
    /// line 1).
    ContextTooLong,
    /// A public key of the wrong length for its parameter set.
    InvalidPublicKey,
    /// An expanded private key of the wrong length, with an s1 or s2
    /// coefficient outside [−η, η] (even where tr and t0 match it), or
    /// whose tr or t0 is not what its ρ, s1, and s2 give.
    InvalidPrivateKey,
    /// A signature that does not verify, including one of the wrong length
    /// or with a malformed hint.
    InvalidSignature,
    /// A pre-hash function HashML-DSA does not allow, such as SHA-1.
    UnsupportedHash,
    /// Signing rejected 814 candidates in a row, the bound FIPS 204
    /// Appendix C allows; see [the module documentation](self#attempt-limit).
    AttemptLimit,
    /// The random generator failed.
    Random(oxi_ssl_rand::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ContextTooLong => f.write_str("ML-DSA context string longer than 255 bytes"),
            Self::InvalidPublicKey => f.write_str("invalid ML-DSA public key"),
            Self::InvalidPrivateKey => f.write_str("invalid ML-DSA private key"),
            Self::InvalidSignature => f.write_str("invalid ML-DSA signature"),
            Self::UnsupportedHash => f.write_str("hash function not allowed for HashML-DSA"),
            Self::AttemptLimit => f.write_str("ML-DSA signing rejected 814 candidates in a row"),
            Self::Random(_) => f.write_str("random generator failed"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Random(error) => Some(error),
            _ => None,
        }
    }
}

/// The first two bytes of M′: the domain separator (0 for pure ML-DSA, 1
/// for HashML-DSA) and the context length (Algorithm 2 line 10, Algorithm 4
/// line 23).
fn domain_prefix(domain: u8, context: &[u8]) -> Result<[u8; 2], Error> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(Error::ContextTooLong);
    }
    Ok([domain, context.len() as u8])
}

/// The DER encoding of the object identifier 2.16.840.1.101.3.4.2.`arc`,
/// NIST's arc for hash algorithms.
const fn hash_oid(arc: u8) -> [u8; 11] {
    [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, arc,
    ]
}

/// HashML-DSA's OID and PH(M) for `hash` (Algorithm 4, lines 10 to 22),
/// PH(M) in the first bytes of the array, as many as the length says.
/// FIPS 204 section 5.4 allows any approved hash function or XOF whose
/// strength matches the parameter set's; Algorithm 4 spells out SHA-256,
/// SHA-512, and SHAKE128 with a 256-bit output. SHAKE256 gives 512 bits.
/// SHA-1 is not approved for signatures, so it is refused.
fn prehash(hash: Algorithm, message: &[u8]) -> Result<([u8; 11], [u8; 64], usize), Error> {
    let (arc, len) = match hash {
        Algorithm::Sha256 => (1, 32),
        Algorithm::Sha384 => (2, 48),
        Algorithm::Sha512 => (3, 64),
        Algorithm::Sha224 => (4, 28),
        Algorithm::Sha512_224 => (5, 28),
        Algorithm::Sha512_256 => (6, 32),
        Algorithm::Sha3_224 => (7, 28),
        Algorithm::Sha3_256 => (8, 32),
        Algorithm::Sha3_384 => (9, 48),
        Algorithm::Sha3_512 => (10, 64),
        Algorithm::Shake128 => (11, 32),
        Algorithm::Shake256 => (12, 64),
        _ => return Err(Error::UnsupportedHash),
    };
    let mut hasher = Hasher::new(hash);
    hasher.update(message);
    let mut digest = [0u8; 64];
    let finished = if hash.is_xof() {
        hasher.finalize_xof_into(&mut digest[..len])
    } else {
        hasher.finalize_into(&mut digest[..len])
    };
    finished.map_err(|_| Error::UnsupportedHash)?;
    Ok((hash_oid(arc), digest, len))
}

/// What a stack wipe follows: building a private key (key generation or
/// key loading) or signing.
#[derive(Clone, Copy)]
enum Operation {
    Build,
    Sign,
}

/// Runs `f`, an operation on a private key of `set`, under
/// `crate::stack::wiping_stack`, which then zeroes this many 64-bit words of
/// the stack below the caller: at least one and a half times the deepest
/// the operation writes below the wipe on x86-64, as the depth test measures
/// it (see [the module documentation](self#stack)).
///
/// A release build takes 704 words, 5632 bytes, for every set and
/// operation. An unoptimized build builds each `Box::new` value on the stack
/// before it moves it to the heap, so under `cfg(debug_assertions)` each set
/// and operation takes its own size.
fn wiping_stack<T>(set: ParameterSet, operation: Operation, f: impl FnOnce() -> T) -> T {
    use crate::stack::wiping_stack as wipe;
    if !cfg!(debug_assertions) {
        return wipe::<704, T>(f);
    }
    match (set, operation) {
        (ParameterSet::MlDsa44, Operation::Build) => wipe::<12_032, T>(f),
        (ParameterSet::MlDsa65, Operation::Build) => wipe::<17_664, T>(f),
        (ParameterSet::MlDsa87, Operation::Build) => wipe::<26_112, T>(f),
        (ParameterSet::MlDsa44, Operation::Sign) => wipe::<5_888, T>(f),
        (ParameterSet::MlDsa65, Operation::Sign) => wipe::<7_040, T>(f),
        (ParameterSet::MlDsa87, Operation::Sign) => wipe::<8_576, T>(f),
    }
}

/// The private key of each parameter set. Each keeps its secrets on the
/// heap, so this enum holds only pointers, lengths, and public values.
enum PrivateKey {
    MlDsa44(Private<4, 4>),
    MlDsa65(Private<6, 5>),
    MlDsa87(Private<8, 7>),
}

/// The public key of each parameter set.
#[derive(Clone)]
enum PublicKey {
    MlDsa44(Public<4, 4>),
    MlDsa65(Public<6, 5>),
    MlDsa87(Public<8, 7>),
}

/// Wraps `$make` in the variant of `$key` for the parameter set `$set`, or
/// with `?` the value inside the `Option` that `$make` returns. The variant
/// fixes the matrix shape that `$make` is generic over.
macro_rules! per_set {
    ($set:expr, $key:ident, $make:expr) => {
        match $set {
            ParameterSet::MlDsa44 => $key::MlDsa44($make),
            ParameterSet::MlDsa65 => $key::MlDsa65($make),
            ParameterSet::MlDsa87 => $key::MlDsa87($make),
        }
    };
    ($set:expr, $key:ident, $make:expr, ?) => {
        match $set {
            ParameterSet::MlDsa44 => $make.map($key::MlDsa44),
            ParameterSet::MlDsa65 => $make.map($key::MlDsa65),
            ParameterSet::MlDsa87 => $make.map($key::MlDsa87),
        }
    };
}

/// Builds a private key of `$set` with `$body` under the stack wipe, with
/// `$wrap` bound to the variant of `PrivateKey` for the set, which fixes the
/// matrix shape `$body` builds.
///
/// The set is matched before the wiped closure runs, and the closure
/// captures by move. The constant-time scan counts a value read through a
/// captured reference as secret, so a match on the set inside the closure
/// would read as a branch on one.
macro_rules! building {
    ($set:expr, $wrap:ident => $body:expr) => {
        match $set {
            ParameterSet::MlDsa44 => {
                wiping_stack(ParameterSet::MlDsa44, Operation::Build, move || {
                    let $wrap = PrivateKey::MlDsa44;
                    $body
                })
            }
            ParameterSet::MlDsa65 => {
                wiping_stack(ParameterSet::MlDsa65, Operation::Build, move || {
                    let $wrap = PrivateKey::MlDsa65;
                    $body
                })
            }
            ParameterSet::MlDsa87 => {
                wiping_stack(ParameterSet::MlDsa87, Operation::Build, move || {
                    let $wrap = PrivateKey::MlDsa87;
                    $body
                })
            }
        }
    };
}

/// Evaluates `$body` with `$inner` bound to the key inside whichever
/// variant of `$key` `$value` holds.
macro_rules! with_key {
    ($value:expr, $key:ident, $inner:ident => $body:expr) => {
        match $value {
            $key::MlDsa44($inner) => $body,
            $key::MlDsa65($inner) => $body,
            $key::MlDsa87($inner) => $body,
        }
    };
}

/// An ML-DSA private key. Its secrets are wiped when it is dropped.
///
/// # Stack
///
/// Each method that computes with the private key wipes the stack below it
/// (see [the module documentation](self#stack)), so it needs this much free
/// stack below the caller's frame in a release build, for every parameter
/// set. The x86-64 figures are the depth test's, from the top of the frame
/// that calls the method, with a CTR_DRBG as the generator
/// (`docs/research/residue.md`, "Stack depth"); the thumbv7em figures are
/// static bounds from `scripts/stack-bound.py`, which cannot see a generic
/// method's random generator.
///
/// | Method | x86-64 | thumbv7em |
/// |---|---|---|
/// | [`from_seed`](Self::from_seed) | 5896 | 5712 |
/// | [`generate`](Self::generate) | 5976 | 5712 and the generator's |
/// | [`from_expanded`](Self::from_expanded) | 5976 | 5712 |
/// | [`sign`](Self::sign) | 5960 | 5824 and the generator's |
/// | [`sign_prehash`](Self::sign_prehash) | 6200 | 6008 and the generator's |
/// | [`sign_deterministic`](Self::sign_deterministic), [`sign_internal`](Self::sign_internal) | 5944 | 5816 |
/// | [`sign_prehash_deterministic`](Self::sign_prehash_deterministic) | 6184 | 6008 |
/// | [`sign_mu`](Self::sign_mu) | 5784 | 5688 |
pub struct SigningKey(PrivateKey);

impl SigningKey {
    /// The key pair ML-DSA.KeyGen_internal (FIPS 204 Algorithm 6) derives
    /// from the seed ξ.
    pub fn from_seed(set: ParameterSet, seed: &[u8; 32]) -> Self {
        Self(building!(set, wrap => wrap(Private::from_seed(seed))))
    }

    /// A new key pair from a seed drawn from `rng` (FIPS 204 Algorithm 1).
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when `rng` fails.
    pub fn generate(set: ParameterSet, rng: &mut impl Rng) -> Result<Self, Error> {
        Self::generate_dyn(set, rng)
    }

    /// [`Self::generate`] through a `dyn` generator: the library then holds
    /// one body whatever generator the caller uses, so the constant-time
    /// scan (`scripts/ct-scans/ml-dsa.scan`) starts at it with the
    /// generator's state secret and sees ξ from the draw on.
    #[inline(never)]
    fn generate_dyn(set: ParameterSet, rng: &mut dyn Rng) -> Result<Self, Error> {
        // ξ is drawn inside the stack wipe, so no frame outside it holds ξ.
        let key = building!(set, wrap => {
            let mut seed = Zeroizing::new([0u8; 32]);
            draw_secret(rng, &mut *seed).map_err(Error::Random)?;
            Ok(wrap(Private::from_seed(&seed)))
        });
        key.map(Self)
    }

    /// The key whose expanded encoding (skEncode, FIPS 204 Algorithm 24) is
    /// `bytes`. Such a key has no seed.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPrivateKey`] when `bytes` has the wrong length, an s1
    /// or s2 coefficient lies outside [−η, η], or tr or t0 differs from what
    /// ρ, s1, and s2 give. A key whose tr and t0 match an out-of-range s is
    /// refused too: signing's rejection bounds hold only while every
    /// coefficient of s is within η. The `openssl` 3.5 and 4.1 oracles
    /// refuse the same keys, that one included.
    pub fn from_expanded(set: ParameterSet, bytes: &[u8]) -> Result<Self, Error> {
        let key = building!(set, wrap => Private::from_expanded(bytes, wrap));
        key.map(Self).ok_or(Error::InvalidPrivateKey)
    }

    /// The parameter set.
    pub fn parameter_set(&self) -> ParameterSet {
        match self.0 {
            PrivateKey::MlDsa44(_) => ParameterSet::MlDsa44,
            PrivateKey::MlDsa65(_) => ParameterSet::MlDsa65,
            PrivateKey::MlDsa87(_) => ParameterSet::MlDsa87,
        }
    }

    /// The seed ξ the key was generated from, or `None` for a key read
    /// from its expanded encoding.
    pub fn seed(&self) -> Option<&[u8; 32]> {
        with_key!(&self.0, PrivateKey, key => key.seed())
    }

    /// The expanded encoding (skEncode, FIPS 204 Algorithm 24), wiped when
    /// dropped.
    pub fn to_expanded(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(with_key!(&self.0, PrivateKey, key => key.encoded().to_vec()))
    }

    /// The matching public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(match &self.0 {
            PrivateKey::MlDsa44(key) => PublicKey::MlDsa44(key.public.clone()),
            PrivateKey::MlDsa65(key) => PublicKey::MlDsa65(key.public.clone()),
            PrivateKey::MlDsa87(key) => PublicKey::MlDsa87(key.public.clone()),
        })
    }

    /// ML-DSA.Sign_internal (FIPS 204 Algorithm 7) of a message string M′
    /// the caller formatted, with the randomness `rnd` (all zero for the
    /// deterministic variant).
    ///
    /// # Errors
    ///
    /// [`Error::AttemptLimit`] when 814 candidates in a row are rejected.
    pub fn sign_internal(&self, message: &[u8], rnd: &[u8; 32]) -> Result<Vec<u8>, Error> {
        self.sign_pieces(&[message], None, rnd)
    }

    /// ML-DSA.Sign (FIPS 204 Algorithm 2): the hedged signature of
    /// `message` under the context string `context`.
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`] for a context over 255 bytes,
    /// [`Error::Random`] when `rng` fails, and [`Error::AttemptLimit`] when
    /// 814 candidates in a row are rejected.
    pub fn sign(
        &self,
        message: &[u8],
        context: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Vec<u8>, Error> {
        self.sign_dyn(message, context, rng)
    }

    /// [`Self::sign`] through a `dyn` generator, as [`Self::generate`] is.
    #[inline(never)]
    fn sign_dyn(
        &self,
        message: &[u8],
        context: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>, Error> {
        let prefix = domain_prefix(0, context)?;
        self.sign_pieces(&[&prefix, context, message], Some(rng), &[0; 32])
    }

    /// The deterministic variant of [`sign`](Self::sign): rnd is all zero,
    /// so the same key, message, and context always give the same
    /// signature.
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`] for a context over 255 bytes and
    /// [`Error::AttemptLimit`] when 814 candidates in a row are rejected.
    pub fn sign_deterministic(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
        let prefix = domain_prefix(0, context)?;
        self.sign_pieces(&[&prefix, context, message], None, &[0; 32])
    }

    /// HashML-DSA.Sign (FIPS 204 Algorithm 4): the hedged signature of the
    /// digest of `message` under `hash`.
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`] for a context over 255 bytes,
    /// [`Error::UnsupportedHash`] for SHA-1 or any other hash HashML-DSA
    /// does not allow, [`Error::Random`] when `rng` fails, and
    /// [`Error::AttemptLimit`] when 814 candidates in a row are rejected.
    pub fn sign_prehash(
        &self,
        message: &[u8],
        context: &[u8],
        hash: Algorithm,
        rng: &mut impl Rng,
    ) -> Result<Vec<u8>, Error> {
        self.sign_prehash_dyn(message, context, hash, rng)
    }

    /// [`Self::sign_prehash`] through a `dyn` generator, as
    /// [`Self::generate`] is.
    #[inline(never)]
    fn sign_prehash_dyn(
        &self,
        message: &[u8],
        context: &[u8],
        hash: Algorithm,
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>, Error> {
        let prefix = domain_prefix(1, context)?;
        let (oid, digest, len) = prehash(hash, message)?;
        self.sign_pieces(
            &[&prefix, context, &oid, &digest[..len]],
            Some(rng),
            &[0; 32],
        )
    }

    /// The deterministic variant of [`sign_prehash`](Self::sign_prehash).
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`] for a context over 255 bytes,
    /// [`Error::UnsupportedHash`] for SHA-1 or any other hash HashML-DSA
    /// does not allow, and [`Error::AttemptLimit`] when 814 candidates in a
    /// row are rejected.
    pub fn sign_prehash_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
        hash: Algorithm,
    ) -> Result<Vec<u8>, Error> {
        let prefix = domain_prefix(1, context)?;
        let (oid, digest, len) = prehash(hash, message)?;
        self.sign_pieces(&[&prefix, context, &oid, &digest[..len]], None, &[0; 32])
    }

    /// Sign_internal (FIPS 204 Algorithm 7) given μ, which the caller
    /// computed as H(tr ‖ M′, 64), for example with
    /// [`VerifyingKey::compute_mu`].
    ///
    /// # Errors
    ///
    /// [`Error::AttemptLimit`] when 814 candidates in a row are rejected.
    pub fn sign_mu(&self, mu: &[u8; 64], rnd: &[u8; 32]) -> Result<Vec<u8>, Error> {
        let set = self.parameter_set();
        let signature = with_key!(&self.0, PrivateKey, key => {
            wiping_stack(set, Operation::Sign, move || key.sign_mu(mu, rnd))
        });
        signature.ok_or(Error::AttemptLimit)
    }

    /// Sign_internal of the message string M′ given as consecutive pieces,
    /// with rnd drawn from `rng` inside the stack wipe, so no frame outside
    /// it holds rnd, or without one, `given` (all zero for the deterministic
    /// variant). μ, which is public, is computed before the wipe. Out of line and not generic, so that the constant-time scan
    /// (`scripts/ct-scans/ml-dsa.scan`) reaches it whatever the generator.
    #[inline(never)]
    fn sign_pieces(
        &self,
        message: &[&[u8]],
        rng: Option<&mut dyn Rng>,
        given: &[u8; 32],
    ) -> Result<Vec<u8>, Error> {
        let set = self.parameter_set();
        with_key!(&self.0, PrivateKey, key => {
            let mu = key.public.mu(message);
            wiping_stack(set, Operation::Sign, move || {
                let mut rnd = Zeroizing::new([0u8; 32]);
                match rng {
                    Some(rng) => draw_secret(rng, &mut *rnd).map_err(Error::Random)?,
                    None => *rnd = *given,
                }
                let signature = key.sign_mu(&mu, &rnd);
                signature.ok_or(Error::AttemptLimit)
            })
        })
    }
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("parameter_set", &self.parameter_set())
            .finish_non_exhaustive()
    }
}

/// An ML-DSA public key.
#[derive(Clone)]
pub struct VerifyingKey(PublicKey);

impl VerifyingKey {
    /// The key whose encoding (pkEncode, FIPS 204 Algorithm 22) is `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPublicKey`] when `bytes` has the wrong length. Every
    /// string of the right length encodes a key.
    pub fn from_bytes(set: ParameterSet, bytes: &[u8]) -> Result<Self, Error> {
        let key = per_set!(set, PublicKey, Public::decode(bytes), ?);
        key.map(Self).ok_or(Error::InvalidPublicKey)
    }

    /// The parameter set.
    pub fn parameter_set(&self) -> ParameterSet {
        match self.0 {
            PublicKey::MlDsa44(_) => ParameterSet::MlDsa44,
            PublicKey::MlDsa65(_) => ParameterSet::MlDsa65,
            PublicKey::MlDsa87(_) => ParameterSet::MlDsa87,
        }
    }

    /// The encoding (pkEncode, FIPS 204 Algorithm 22).
    pub fn as_bytes(&self) -> &[u8] {
        with_key!(&self.0, PublicKey, key => key.encoded())
    }

    /// μ = H(tr ‖ M′, 64) for pure ML-DSA, with M′ = 0 ‖ len(ctx) ‖ ctx ‖ M
    /// and tr = H(pk, 64) (FIPS 204 Algorithm 2 line 10, Algorithm 7 line
    /// 6): what [`SigningKey::sign_mu`] and [`verify_mu`](Self::verify_mu)
    /// take to sign and verify `message` under `context`.
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`] for a context over 255 bytes.
    pub fn compute_mu(&self, message: &[u8], context: &[u8]) -> Result<[u8; 64], Error> {
        let prefix = domain_prefix(0, context)?;
        Ok(self.mu(&[&prefix, context, message]))
    }

    /// ML-DSA.Verify_internal (FIPS 204 Algorithm 8) of a message string M′
    /// the caller formatted.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] when the signature does not verify.
    pub fn verify_internal(&self, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        self.verify_mu(&self.mu(&[message]), signature)
    }

    /// ML-DSA.Verify (FIPS 204 Algorithm 3) of a signature of `message`
    /// under `context`.
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`] for a context over 255 bytes and
    /// [`Error::InvalidSignature`] when the signature does not verify.
    pub fn verify(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<(), Error> {
        let mu = self.compute_mu(message, context)?;
        self.verify_mu(&mu, signature)
    }

    /// HashML-DSA.Verify (FIPS 204 Algorithm 5) of a signature of the
    /// digest of `message` under `hash`.
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`] for a context over 255 bytes,
    /// [`Error::UnsupportedHash`] for SHA-1, and [`Error::InvalidSignature`]
    /// when the signature does not verify.
    pub fn verify_prehash(
        &self,
        message: &[u8],
        context: &[u8],
        hash: Algorithm,
        signature: &[u8],
    ) -> Result<(), Error> {
        let prefix = domain_prefix(1, context)?;
        let (oid, digest, len) = prehash(hash, message)?;
        self.verify_mu(
            &self.mu(&[&prefix, context, &oid, &digest[..len]]),
            signature,
        )
    }

    /// Verify_internal (FIPS 204 Algorithm 8) given μ, from line 8 on.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] when the signature does not verify.
    pub fn verify_mu(&self, mu: &[u8; 64], signature: &[u8]) -> Result<(), Error> {
        let valid = with_key!(&self.0, PublicKey, key => key.verify_mu(mu, signature));
        valid.then_some(()).ok_or(Error::InvalidSignature)
    }

    /// μ of the message string M′ given as consecutive pieces.
    fn mu(&self, message: &[&[u8]]) -> [u8; 64] {
        with_key!(&self.0, PublicKey, key => key.mu(message))
    }
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.parameter_set() == other.parameter_set() && self.as_bytes() == other.as_bytes()
    }
}

impl Eq for VerifyingKey {}

impl core::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("parameter_set", &self.parameter_set())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use oxi_ssl_hash::Algorithm;
    use oxi_ssl_rand::Rng;

    use super::{Error, ParameterSet, SigningKey};

    /// Hands out one fixed value: the seed or the rnd a call draws.
    struct Fixed([u8; 32]);

    impl Rng for Fixed {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
            dest.copy_from_slice(&self.0);
            Ok(())
        }
    }

    /// The hash functions and XOFs HashML-DSA takes (FIPS 204 section 5.4),
    /// one for each OID arc 1 to 12.
    const ALLOWED: [Algorithm; 12] = [
        Algorithm::Sha256,
        Algorithm::Sha384,
        Algorithm::Sha512,
        Algorithm::Sha224,
        Algorithm::Sha512_224,
        Algorithm::Sha512_256,
        Algorithm::Sha3_224,
        Algorithm::Sha3_256,
        Algorithm::Sha3_384,
        Algorithm::Sha3_512,
        Algorithm::Shake128,
        Algorithm::Shake256,
    ];

    #[test]
    fn hash_ml_dsa_refuses_sha1_and_every_other_hash_it_does_not_take() {
        let key = SigningKey::from_seed(ParameterSet::MlDsa44, &[1; 32]);
        let public = key.verifying_key();
        let message = b"message";
        let signature = key.sign_deterministic(message, b"").expect("signs");
        let mut refused = 0;
        for &hash in Algorithm::ALL {
            if ALLOWED.contains(&hash) {
                let signature = key.sign_prehash_deterministic(message, b"", hash);
                let signature = signature.unwrap_or_else(|err| panic!("{hash:?}: {err}"));
                assert_eq!(
                    public.verify_prehash(message, b"", hash, &signature),
                    Ok(())
                );
                continue;
            }
            assert_eq!(
                [
                    key.sign_prehash(message, b"", hash, &mut Fixed([2; 32])),
                    key.sign_prehash_deterministic(message, b"", hash),
                ],
                [Err(Error::UnsupportedHash), Err(Error::UnsupportedHash)],
                "{hash:?}"
            );
            assert_eq!(
                public.verify_prehash(message, b"", hash, &signature),
                Err(Error::UnsupportedHash),
                "{hash:?}"
            );
            refused += 1;
        }
        assert!(!ALLOWED.contains(&Algorithm::Sha1));
        assert!(refused > 0);
    }

    #[test]
    fn seed_returns_the_seed_a_key_came_from() {
        for &set in ParameterSet::ALL {
            let from_seed = SigningKey::from_seed(set, &[3; 32]);
            assert_eq!(from_seed.seed(), Some(&[3; 32]), "{set:?}");
            let generated = SigningKey::generate(set, &mut Fixed([4; 32])).expect("generates");
            assert_eq!(generated.seed(), Some(&[4; 32]), "{set:?}");
            let expanded = SigningKey::from_expanded(set, &generated.to_expanded()).expect("loads");
            assert_eq!(expanded.seed(), None, "{set:?}");
        }
    }
}
