//! SLH-DSA, the stateless hash-based digital signature algorithm (FIPS 205).
//!
//! [`SigningKey`] and [`VerifyingKey`] cover the twelve parameter sets of
//! FIPS 205 Table 2 ([`ParameterSet`]). Signing comes in the pure version
//! (Algorithm 22) and the pre-hash version, HashSLH-DSA (Algorithm 23), each
//! hedged, with fresh randomness from an [`Rng`], or deterministic. The
//! internal functions of FIPS 205 section 9, which known-answer tests drive,
//! are [`SigningKey::from_seeds`], [`SigningKey::sign_internal`] and
//! [`VerifyingKey::verify_internal`].
//!
//! Keys are the raw byte strings of FIPS 205 Figures 15 and 16, which is
//! what the PKCS#8 and SubjectPublicKeyInfo encodings carry (RFC 9909).
//!
//! # Examples
//!
//! ```
//! use oxi_ssl_pkey::slh_dsa::{ParameterSet, SigningKey};
//!
//! let set = ParameterSet::Shake128f;
//! let key = SigningKey::from_seeds(set, &[1; 16], &[2; 16], &[3; 16])?;
//! let signature = key.sign_deterministic(b"message", b"context")?;
//! assert_eq!(signature.len(), set.signature_len());
//! key.verifying_key().verify(b"message", b"context", &signature)?;
//! # Ok::<(), oxi_ssl_pkey::slh_dsa::Error>(())
//! ```
//!
//! # Stack
//!
//! Key generation, key loading and signing compute with SK.seed and SK.prf,
//! and the compiler leaves copies of their values in the frames it uses:
//! spills of the hash lanes and the Keccak state. Each of these operations
//! therefore wipes 33,536 bytes of stack below the method's own frame when
//! it returns (`crate::stack::wiping_stack`), one size for all twelve
//! parameter sets. Verification uses only public values and wipes nothing.
//!
//! The size covers the larger of two needs. In a release build on x86-64,
//! measured by painting the stack, the deepest operation is signing with
//! SLH-DSA-SHA2-256s at 15,632 bytes; key generation takes at most 14,992,
//! and the SHAKE sets at most 12,920. One and a half times that is 23,448
//! bytes. The static bound on thumbv7em is 26,816 bytes for signing and
//! 23,688 for key generation, both with SHA2 category 5, and one and a
//! quarter times 26,816 is 33,520 bytes. The bound comes from
//! `scripts/stack-bound.py` run with `--recursion 9xmss_node=8 --recursion
//! 9fors_node=12 --recursion 9quicksort=17 --recursion 11median3_rec=2`:
//! the XMSS and FORS nodes recurse once for each tree level above the leaf
//! groups, and the sort of run lengths in the SHA2 lane engine recurses at
//! most 17 times on its at most 268 runs. That sort alone accounts for 7968
//! bytes of the signing bound.
//!
//! The wipe writes all of its region, so it sets the least free stack a
//! caller needs. On thumbv7em that is 33,680 bytes: the wipe's frame of
//! 33,552 bytes under the largest method frame, the 128 bytes of
//! `sign_prehash_deterministic`. `generate`, `sign` and `sign_prehash` are
//! generic over the random generator and add their own frame, and they call
//! the generator before the wiped region, not inside it.
//!
//! A debug build uses much more stack, so there the wipe is partial.
//! Measured on x86-64, SLH-DSA-SHA2-128f to SLH-DSA-SHA2-256f take 45,368
//! to 50,152 bytes, and SLH-DSA-SHAKE-128f and SLH-DSA-SHAKE-256f 11,624 to
//! 16,888. After key generation or signing with SLH-DSA-SHA2-192f or
//! SLH-DSA-SHA2-256f in a debug build, the words of one secret WOTS+ chain
//! value stay in SHA-256's message schedule slots, about 47 KB down.

mod address;
mod params;
mod scheme;
mod suite;

use alloc::boxed::Box;
use alloc::vec::Vec;

use oxi_ssl_hash::{Algorithm, Hasher, Sha256, Sha512};
use oxi_ssl_rand::Rng;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub use params::ParameterSet;

use params::{Category, Family, MAX_N, Params};
use scheme::{Public, Secret};
use suite::{Sha2, Shake, Suite};

use crate::reveal::{draw_secret, reveal};

/// An error from SLH-DSA.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A seed, key or additional randomness is not as long as the parameter
    /// set requires.
    InvalidLength,
    /// A private key's PK.root is not the root its SK.seed and PK.seed
    /// generate.
    RootMismatch,
    /// The context string is longer than 255 bytes.
    ContextTooLong,
    /// HashSLH-DSA has no object identifier for the pre-hash function.
    UnsupportedHash,
    /// The random generator failed.
    Random(oxi_ssl_rand::Error),
    /// The signature does not verify, or has the wrong length.
    InvalidSignature,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidLength => {
                f.write_str("SLH-DSA input has the wrong length for the parameter set")
            }
            Self::RootMismatch => f.write_str("SLH-DSA private key does not match its public root"),
            Self::ContextTooLong => f.write_str("SLH-DSA context string is longer than 255 bytes"),
            Self::UnsupportedHash => f.write_str("hash function is not supported for HashSLH-DSA"),
            Self::Random(err) => write!(f, "SLH-DSA randomness: {err}"),
            Self::InvalidSignature => f.write_str("SLH-DSA signature verification failed"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Random(err) => Some(err),
            _ => None,
        }
    }
}

/// Calls the generic function `$func` with the hash suite and n of `$set`.
macro_rules! dispatch {
    ($set:expr, $func:ident($($arg:expr),* $(,)?)) => {{
        let params = $set.params();
        match (params.family, params.category) {
            (Family::Sha2, Category::One) => $func::<Sha2<Sha256>, 16>(params, $($arg),*),
            (Family::Sha2, Category::Three) => $func::<Sha2<Sha512>, 24>(params, $($arg),*),
            (Family::Sha2, Category::Five) => $func::<Sha2<Sha512>, 32>(params, $($arg),*),
            (Family::Shake, Category::One) => $func::<Shake<16>, 16>(params, $($arg),*),
            (Family::Shake, Category::Three) => $func::<Shake<24>, 24>(params, $($arg),*),
            (Family::Shake, Category::Five) => $func::<Shake<32>, 32>(params, $($arg),*),
        }
    }};
}

/// The stack an operation with SK.seed or SK.prf may use, in 64-bit words:
/// 33,536 bytes, the larger of one and a half times the deepest a release
/// build on x86-64 reaches and one and a quarter times the static bound on
/// thumbv7em (the module documentation, "Stack").
const STACK_WORDS: usize = 4192;

/// Runs `f`, which computes with SK.seed or SK.prf, then zeroes the stack
/// it used (`crate::stack::wiping_stack`).
fn wiping_stack<T>(f: impl FnOnce() -> T) -> T {
    crate::stack::wiping_stack::<STACK_WORDS, T>(f)
}

/// The first `N` bytes of `bytes`, a public value whose length the caller
/// has checked.
fn node<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    for (byte, value) in out.iter_mut().zip(bytes) {
        *byte = *value;
    }
    out
}

/// SK.seed, SK.prf, PK.seed and PK.root (Figure 15), the n-byte parts of
/// the private key in `key`, borrowed where they are. `N` is the parameter
/// set's n, as `dispatch!` passes it, so the four parts always fit.
fn parts<const N: usize>(key: &[u8; 4 * MAX_N]) -> Result<&[[u8; N]; 4], Error> {
    key.as_chunks::<N>()
        .0
        .first_chunk::<4>()
        .ok_or(Error::InvalidLength)
}

/// Algorithm 18 lines 1 to 3: PK.root of the SK.seed and PK.seed in `key`,
/// into the first n bytes of `out`, computed under [`wiping_stack`]. The
/// parameter set is matched by the caller, and the wiped closure takes what
/// it uses by value, so the constant-time scan reads the parameters as
/// public; PK.root comes back apart from the outcome.
fn root_of<S: Suite<N>, const N: usize>(
    params: &'static Params,
    key: &[u8; 4 * MAX_N],
    out: &mut [u8; MAX_N],
) -> Result<(), Error> {
    let [sk_seed, _, pk_seed, _] = parts::<N>(key)?;
    let root = wiping_stack(move || Secret::<S, N>::new(params, sk_seed, pk_seed).root());
    out[..N].copy_from_slice(&root);
    Ok(())
}

fn sign_with<S: Suite<N>, const N: usize>(
    params: &Params,
    key: &[u8; 4 * MAX_N],
    message: &[&[u8]],
    opt_rand: &[u8],
) -> Result<Vec<u8>, Error> {
    let [sk_seed, sk_prf, pk_seed, pk_root] = parts::<N>(key)?;
    let opt_rand = opt_rand.first_chunk::<N>().ok_or(Error::InvalidLength)?;
    Ok(wiping_stack(move || {
        Secret::<S, N>::new(params, sk_seed, pk_seed).sign(sk_prf, pk_root, message, opt_rand)
    }))
}

fn verify_with<S: Suite<N>, const N: usize>(
    params: &Params,
    key: &VerifyingKey,
    message: &[&[u8]],
    signature: &[u8],
) -> bool {
    let n = key.set.n();
    let (pk_seed, pk_root) = key.bytes.split_at(n);
    Public::<S, N>::new(params, &node(pk_seed)).verify(&node(pk_root), message, signature)
}

/// The positions of PK.seed and PK.root among the four n-byte parts of a
/// private key, after SK.seed and SK.prf (Figure 15).
const PK_SEED: usize = 2;
const PK_ROOT: usize = 3;

/// An SLH-DSA private key: SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root (FIPS 205
/// Figure 15).
///
/// The key lives in one heap allocation, which is filled in place and wiped
/// when the key drops; moving the key copies a pointer, not the key.
pub struct SigningKey {
    set: ParameterSet,
    /// The key in the first 4n bytes.
    bytes: Box<Zeroizing<[u8; 4 * MAX_N]>>,
}

impl SigningKey {
    /// The key slh_keygen_internal(SK.seed, SK.prf, PK.seed) gives (FIPS 205
    /// Algorithm 18), which computes PK.root.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless each seed is n bytes long.
    pub fn from_seeds(
        set: ParameterSet,
        sk_seed: &[u8],
        sk_prf: &[u8],
        pk_seed: &[u8],
    ) -> Result<Self, Error> {
        let n = set.n();
        let seeds = [sk_seed, sk_prf, pk_seed];
        if seeds.iter().any(|seed| seed.len() != n) {
            return Err(Error::InvalidLength);
        }
        let mut key = Self::empty(set);
        for (part, seed) in key.bytes.chunks_exact_mut(n).zip(seeds) {
            part.copy_from_slice(seed);
        }
        key.set_root()?;
        Ok(key)
    }

    /// A fresh key from `rng`, which supplies SK.seed, SK.prf and PK.seed in
    /// that order (FIPS 205 Algorithm 21).
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when `rng` fails.
    pub fn generate(set: ParameterSet, rng: &mut impl Rng) -> Result<Self, Error> {
        Self::generate_dyn(set, rng)
    }

    /// [`Self::generate`] through a `dyn` generator: the library then holds
    /// one body whatever generator the caller uses, so the constant-time
    /// scan (`scripts/ct-scans/slh-dsa-keys.scan`) starts at it with the
    /// generator's state secret and sees the seeds from the draw on.
    #[inline(never)]
    fn generate_dyn(set: ParameterSet, rng: &mut dyn Rng) -> Result<Self, Error> {
        let n = set.n();
        let mut key = Self::empty(set);
        for seed in key.bytes[..3 * n].chunks_exact_mut(n) {
            draw_secret(rng, seed).map_err(Error::Random)?;
        }
        key.set_root()?;
        Ok(key)
    }

    /// Parses the 4n-byte private key SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root.
    ///
    /// The seeds regenerate PK.root, which costs one XMSS tree, and a key
    /// whose PK.root differs is rejected, the check FIPS 205 section 3.1
    /// asks for when possession is asserted by regeneration. OpenSSL 3.5 and
    /// 4.1 load such a key and sign with it; only `openssl pkey -check`
    /// reports it ("Key is invalid").
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `bytes` is 4n bytes long, and
    /// [`Error::RootMismatch`] when PK.root is wrong.
    pub fn from_bytes(set: ParameterSet, bytes: &[u8]) -> Result<Self, Error> {
        let n = set.n();
        if bytes.len() != 4 * n {
            return Err(Error::InvalidLength);
        }
        let (seeds, root) = bytes.split_at(PK_ROOT * n);
        let mut key = Self::empty(set);
        key.bytes[..PK_ROOT * n].copy_from_slice(seeds);
        key.set_root()?;
        if !reveal(key.part(PK_ROOT).ct_eq(root)) {
            return Err(Error::RootMismatch);
        }
        Ok(key)
    }

    /// A key of `set` in a zeroed allocation, to be filled in place.
    fn empty(set: ParameterSet) -> Self {
        Self {
            set,
            bytes: Box::new(Zeroizing::new([0; 4 * MAX_N])),
        }
    }

    /// Computes PK.root from the SK.seed and PK.seed already in place and
    /// writes it after them (Algorithm 18), then wipes the stack.
    fn set_root(&mut self) -> Result<(), Error> {
        let n = self.set.n();
        let mut root = [0u8; MAX_N];
        dispatch!(self.set, root_of(&self.bytes, &mut root))?;
        self.bytes[PK_ROOT * n..(PK_ROOT + 1) * n].copy_from_slice(&root[..n]);
        Ok(())
    }

    /// Part `index` of the key, n bytes.
    fn part(&self, index: usize) -> &[u8] {
        let n = self.set.n();
        &self.bytes[index * n..(index + 1) * n]
    }

    /// The parameter set.
    pub fn parameter_set(&self) -> ParameterSet {
        self.set
    }

    /// The 4n-byte private key SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root, wiped
    /// when dropped.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.bytes[..self.set.private_key_len()].to_vec())
    }

    /// The public key PK.seed ‖ PK.root.
    pub fn verifying_key(&self) -> VerifyingKey {
        let n = self.set.n();
        VerifyingKey {
            set: self.set,
            bytes: node(&self.bytes[PK_SEED * n..]),
        }
    }

    /// slh_sign_internal(M, SK, addrnd) (FIPS 205 Algorithm 19): signs
    /// `message` as given, with no domain separation. `None` is the
    /// deterministic variant, which uses PK.seed in place of addrnd.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `addrnd` is n bytes long.
    pub fn sign_internal(&self, message: &[u8], addrnd: Option<&[u8]>) -> Result<Vec<u8>, Error> {
        let opt_rand = match addrnd {
            None => self.part(PK_SEED),
            Some(addrnd) if addrnd.len() == self.set.n() => addrnd,
            Some(_) => return Err(Error::InvalidLength),
        };
        self.sign_pieces(&[message], opt_rand)
    }

    /// slh_sign(M, ctx, SK) (FIPS 205 Algorithm 22), hedged: signs `0 ‖
    /// len(ctx) ‖ ctx ‖ M` with n bytes of addrnd from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`] when `context` is longer than 255 bytes and
    /// [`Error::Random`] when `rng` fails.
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
        let header = header(0, context)?;
        let mut addrnd = Zeroizing::new([0u8; MAX_N]);
        let addrnd = self.draw(rng, &mut addrnd)?;
        self.sign_pieces(&[&header, context, message], addrnd)
    }

    /// slh_sign(M, ctx, SK) (FIPS 205 Algorithm 22), deterministic: the same
    /// message and context always give the same signature.
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`] when `context` is longer than 255 bytes.
    pub fn sign_deterministic(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
        let header = header(0, context)?;
        self.sign_pieces(&[&header, context, message], self.part(PK_SEED))
    }

    /// hash_slh_sign(M, ctx, PH, SK) (FIPS 205 Algorithm 23), hedged: signs
    /// `1 ‖ len(ctx) ‖ ctx ‖ OID ‖ PH(M)` with n bytes of addrnd from `rng`.
    /// `hash` is any SHA-2, SHA-3 or SHAKE function; SHAKE128 gives 32 bytes
    /// and SHAKE256 64.
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`] when `context` is longer than 255 bytes,
    /// [`Error::UnsupportedHash`] for SHA-1, and [`Error::Random`] when `rng`
    /// fails.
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
        let prehashed = Prehashed::new(message, context, hash)?;
        let mut addrnd = Zeroizing::new([0u8; MAX_N]);
        let addrnd = self.draw(rng, &mut addrnd)?;
        self.sign_pieces(&prehashed.pieces(context), addrnd)
    }

    /// hash_slh_sign(M, ctx, PH, SK) (FIPS 205 Algorithm 23), deterministic.
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`] when `context` is longer than 255 bytes and
    /// [`Error::UnsupportedHash`] for SHA-1.
    pub fn sign_prehash_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
        hash: Algorithm,
    ) -> Result<Vec<u8>, Error> {
        let prehashed = Prehashed::new(message, context, hash)?;
        self.sign_pieces(&prehashed.pieces(context), self.part(PK_SEED))
    }

    /// n bytes of addrnd from `rng`, drawn into the start of `buffer`.
    fn draw<'b>(&self, rng: &mut dyn Rng, buffer: &'b mut [u8; MAX_N]) -> Result<&'b [u8], Error> {
        let addrnd = &mut buffer[..self.set.n()];
        draw_secret(rng, addrnd).map_err(Error::Random)?;
        Ok(addrnd)
    }

    /// Signs, then wipes the stack.
    fn sign_pieces(&self, message: &[&[u8]], opt_rand: &[u8]) -> Result<Vec<u8>, Error> {
        dispatch!(self.set, sign_with(&self.bytes, message, opt_rand))
    }
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("parameter_set", &self.set)
            .finish_non_exhaustive()
    }
}

/// An SLH-DSA public key: PK.seed ‖ PK.root (FIPS 205 Figure 16).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyingKey {
    set: ParameterSet,
    /// The key in the first 2n bytes.
    bytes: [u8; 2 * MAX_N],
}

impl VerifyingKey {
    /// Parses the 2n-byte public key PK.seed ‖ PK.root, the only check FIPS
    /// 205 section 3.1 asks of a public key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `bytes` is 2n bytes long.
    pub fn from_bytes(set: ParameterSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != set.public_key_len() {
            return Err(Error::InvalidLength);
        }
        Ok(Self {
            set,
            bytes: node(bytes),
        })
    }

    /// The parameter set.
    pub fn parameter_set(&self) -> ParameterSet {
        self.set
    }

    /// The 2n-byte public key PK.seed ‖ PK.root.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.set.public_key_len()]
    }

    /// slh_verify_internal(M, SIG, PK) (FIPS 205 Algorithm 20): checks a
    /// signature over `message` as given.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] when the signature does not verify,
    /// including when it has the wrong length.
    pub fn verify_internal(&self, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        self.verify_pieces(&[message], signature)
    }

    /// slh_verify(M, SIG, ctx, PK) (FIPS 205 Algorithm 24).
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`] when `context` is longer than 255 bytes, and
    /// [`Error::InvalidSignature`] when the signature does not verify.
    pub fn verify(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<(), Error> {
        let header = header(0, context)?;
        self.verify_pieces(&[&header, context, message], signature)
    }

    /// hash_slh_verify(M, SIG, ctx, PH, PK) (FIPS 205 Algorithm 25).
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`] when `context` is longer than 255 bytes,
    /// [`Error::UnsupportedHash`] for SHA-1, and [`Error::InvalidSignature`]
    /// when the signature does not verify.
    pub fn verify_prehash(
        &self,
        message: &[u8],
        context: &[u8],
        hash: Algorithm,
        signature: &[u8],
    ) -> Result<(), Error> {
        let prehashed = Prehashed::new(message, context, hash)?;
        self.verify_pieces(&prehashed.pieces(context), signature)
    }

    fn verify_pieces(&self, message: &[&[u8]], signature: &[u8]) -> Result<(), Error> {
        if dispatch!(self.set, verify_with(self, message, signature)) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

/// `domain ‖ len(ctx)`, the start of M′ in Algorithms 22 to 25.
fn header(domain: u8, context: &[u8]) -> Result<[u8; 2], Error> {
    let len = u8::try_from(context.len()).map_err(|_| Error::ContextTooLong)?;
    Ok([domain, len])
}

/// The parts of M′ = `1 ‖ len(ctx) ‖ ctx ‖ OID ‖ PH(M)` (Algorithm 23 lines
/// 8 to 24) other than ctx.
struct Prehashed {
    header: [u8; 2],
    oid: [u8; 11],
    digest: [u8; 64],
    len: usize,
}

impl Prehashed {
    fn new(message: &[u8], context: &[u8], hash: Algorithm) -> Result<Self, Error> {
        let header = header(1, context)?;
        let (arc, len) = prehash_spec(hash).ok_or(Error::UnsupportedHash)?;
        let mut hasher = Hasher::new(hash);
        hasher.update(message);
        let mut digest = [0u8; 64];
        let finished = if hash.is_xof() {
            hasher.finalize_xof_into(&mut digest[..len])
        } else {
            hasher.finalize_into(&mut digest[..len])
        };
        finished.map_err(|_| Error::UnsupportedHash)?;
        let oid = [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, arc,
        ];
        Ok(Self {
            header,
            oid,
            digest,
            len,
        })
    }

    fn pieces<'a>(&'a self, context: &'a [u8]) -> [&'a [u8]; 4] {
        [&self.header, context, &self.oid, &self.digest[..self.len]]
    }
}

/// The arc of `hash` under NIST's hashAlgs, 2.16.840.1.101.3.4.2, whose DER
/// encoding HashSLH-DSA signs, and the length of PH(M) in bytes. FIPS 205
/// Algorithm 23 spells out SHA-256, SHA-512, SHAKE128 (256 bits) and
/// SHAKE256 (512 bits) and allows the other approved functions.
fn prehash_spec(hash: Algorithm) -> Option<(u8, usize)> {
    Some(match hash {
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
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{Error, ParameterSet, SigningKey, VerifyingKey};
    use oxi_ssl_hash::Algorithm;
    use oxi_ssl_rand::Rng;

    fn key() -> SigningKey {
        key_of(ParameterSet::Sha2_128f)
    }

    fn key_of(set: ParameterSet) -> SigningKey {
        let n = set.n();
        SigningKey::from_seeds(set, &[1; 32][..n], &[2; 32][..n], &[3; 32][..n])
            .unwrap_or_else(|err| panic!("{err}"))
    }

    /// An `Rng` that counts up from its byte.
    struct CountingRng(u8);

    impl Rng for CountingRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
            for byte in dest {
                *byte = self.0;
                self.0 = self.0.wrapping_add(1);
            }
            Ok(())
        }
    }

    /// The key stays behind one pointer, so a move copies no key.
    #[test]
    fn moving_a_signing_key_copies_a_pointer_not_the_key() {
        assert!(size_of::<SigningKey>() <= 2 * size_of::<usize>());
    }

    /// Algorithm 21: `generate` draws SK.seed, SK.prf and PK.seed in that
    /// order and computes PK.root from them.
    #[test]
    fn generate_draws_the_three_seeds_in_order() {
        for set in [ParameterSet::Sha2_128f, ParameterSet::Shake128f] {
            let n = set.n();
            let seeds: Vec<u8> = (0u8..).take(3 * n).collect();
            let generated = SigningKey::generate(set, &mut CountingRng(0))
                .unwrap_or_else(|err| panic!("{err}"));
            let expected =
                SigningKey::from_seeds(set, &seeds[..n], &seeds[n..2 * n], &seeds[2 * n..])
                    .unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(
                *generated.to_bytes(),
                *expected.to_bytes(),
                "{}",
                set.name()
            );
        }
    }

    #[test]
    fn from_seeds_rejects_a_short_seed() {
        let result = SigningKey::from_seeds(ParameterSet::Shake128f, &[0; 15], &[0; 16], &[0; 16]);
        assert_eq!(result.err(), Some(Error::InvalidLength));
    }

    #[test]
    fn from_bytes_round_trips_to_bytes() {
        let key = key();
        let parsed = SigningKey::from_bytes(key.parameter_set(), &key.to_bytes());
        assert_eq!(
            parsed.map(|parsed| parsed.verifying_key()),
            Ok(key.verifying_key())
        );
    }

    #[test]
    fn from_bytes_rejects_a_wrong_root() {
        let key = key();
        let mut bytes = key.to_bytes();
        if let Some(last) = bytes.last_mut() {
            *last ^= 1;
        }
        let result = SigningKey::from_bytes(key.parameter_set(), &bytes);
        assert_eq!(result.err(), Some(Error::RootMismatch));
    }

    #[test]
    fn verifying_key_from_bytes_rejects_a_wrong_length() {
        let result = VerifyingKey::from_bytes(ParameterSet::Sha2_256s, &[0; 63]);
        assert_eq!(result, Err(Error::InvalidLength));
    }

    #[test]
    fn sign_internal_rejects_addrnd_of_the_wrong_length() {
        assert_eq!(
            key().sign_internal(b"m", Some(&[0; 17])),
            Err(Error::InvalidLength)
        );
    }

    /// Every function that takes a context refuses one of 256 bytes, even
    /// where its first 255 bytes would sign or verify.
    #[test]
    fn every_entry_point_rejects_a_256_byte_context() {
        let key = key_of(ParameterSet::Shake128f);
        let verifying_key = key.verifying_key();
        let long = [7u8; 256];
        let short = &long[..255];
        let hash = Algorithm::Sha256;
        let pure = key.sign_deterministic(b"m", short).unwrap_or_default();
        let prehashed = key
            .sign_prehash_deterministic(b"m", short, hash)
            .unwrap_or_default();
        assert_eq!(verifying_key.verify(b"m", short, &pure), Ok(()));
        assert_eq!(
            verifying_key.verify_prehash(b"m", short, hash, &prehashed),
            Ok(())
        );
        let results = [
            ("sign", key.sign(b"m", &long, &mut CountingRng(0)).map(drop)),
            (
                "sign_deterministic",
                key.sign_deterministic(b"m", &long).map(drop),
            ),
            (
                "sign_prehash",
                key.sign_prehash(b"m", &long, hash, &mut CountingRng(0))
                    .map(drop),
            ),
            (
                "sign_prehash_deterministic",
                key.sign_prehash_deterministic(b"m", &long, hash).map(drop),
            ),
            ("verify", verifying_key.verify(b"m", &long, &pure)),
            (
                "verify_prehash",
                verifying_key.verify_prehash(b"m", &long, hash, &prehashed),
            ),
        ];
        for (entry_point, result) in results {
            assert_eq!(result, Err(Error::ContextTooLong), "{entry_point}");
        }
    }

    #[test]
    fn sign_prehash_rejects_sha1() {
        let result = key().sign_prehash_deterministic(b"m", b"", Algorithm::Sha1);
        assert_eq!(result, Err(Error::UnsupportedHash));
    }

    /// A valid signature with bytes added at its end or taken from it never
    /// verifies, in a SHA2 and a SHAKE set: extra whole n-byte nodes, which
    /// a reader of whole nodes would skip, a stray byte, or a missing node.
    #[test]
    fn verify_rejects_a_signature_of_any_other_length() {
        for set in [ParameterSet::Sha2_128f, ParameterSet::Shake128f] {
            let key = key_of(set);
            let verifying_key = key.verifying_key();
            let signature = key.sign_deterministic(b"m", b"").unwrap_or_default();
            assert_eq!(verifying_key.verify(b"m", b"", &signature), Ok(()));
            let n = set.n();
            let len = signature.len();
            let longer = |extra: usize| -> Vec<u8> {
                signature
                    .iter()
                    .chain(&signature[..extra])
                    .copied()
                    .collect()
            };
            let wrong = [
                ("1 byte more", longer(1)),
                ("n bytes more", longer(n)),
                ("3n bytes more", longer(3 * n)),
                ("1 byte less", signature[..len - 1].to_vec()),
                ("n bytes less", signature[..len - n].to_vec()),
                ("R alone", signature[..n].to_vec()),
                ("empty", Vec::new()),
            ];
            for (what, signature) in wrong {
                assert_eq!(
                    verifying_key.verify(b"m", b"", &signature),
                    Err(Error::InvalidSignature),
                    "{}: {what}",
                    set.name()
                );
            }
        }
    }

    #[test]
    fn verify_accepts_a_deterministic_signature() {
        let key = key();
        let signature = key.sign_deterministic(b"m", b"ctx").unwrap_or_default();
        assert_eq!(key.verifying_key().verify(b"m", b"ctx", &signature), Ok(()));
    }

    #[test]
    fn verify_rejects_another_context() {
        let key = key();
        let signature = key.sign_deterministic(b"m", b"ctx").unwrap_or_default();
        assert_eq!(
            key.verifying_key().verify(b"m", b"cty", &signature),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn pure_signature_does_not_verify_as_prehash() {
        let key = key();
        let signature = key.sign_deterministic(b"m", b"").unwrap_or_default();
        let result = key
            .verifying_key()
            .verify_prehash(b"m", b"", Algorithm::Sha256, &signature);
        assert_eq!(result, Err(Error::InvalidSignature));
    }

    #[test]
    fn error_explains_itself() {
        assert_eq!(
            alloc::string::ToString::to_string(&Error::ContextTooLong),
            "SLH-DSA context string is longer than 255 bytes"
        );
    }
}
