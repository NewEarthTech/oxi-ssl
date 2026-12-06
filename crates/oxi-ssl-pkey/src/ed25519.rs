//! Ed25519, Ed25519ctx, and Ed25519ph signatures (RFC 8032).
//!
//! ```
//! # use oxi_ssl_pkey::ed25519::SigningKey;
//! let key = SigningKey::from_seed(&[0x42; 32]);
//! let signature = key.sign(b"message");
//! key.verifying_key().verify(b"message", &signature)?;
//! # Ok::<(), oxi_ssl_pkey::ed25519::Error>(())
//! ```
//!
//! Verification accepts and rejects what OpenSSL does. S must be below the
//! group order L. The public key decodes leniently: a y-coordinate from p to
//! 2^255 - 1 is taken modulo p, and the sign bit of x = 0 is ignored. R is
//! not decoded: the signature is valid when `[S]B - [k]A` encodes to exactly
//! the 32 bytes of R. That equation has no cofactor, so a public key of small
//! or mixed order verifies only for messages where multiplying by k kills its
//! small-order part, and an R of small order other than the identity never
//! verifies.

use alloc::boxed::Box;

use oxi_ssl_hash::{Digest, Sha512};
use oxi_ssl_rand::Rng;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::curve25519::edwards::{Point, mul_base};
use crate::curve25519::scalar::Scalar;
use crate::reveal::draw_secret;

/// The prefix of dom2 (RFC 8032, section 5.1).
const DOM2_PREFIX: &[u8; 32] = b"SigEd25519 no Ed25519 collisions";

/// dom2(phflag, context), which Ed25519ctx and Ed25519ph put before every
/// hashed input. Plain Ed25519 has none.
#[derive(Clone, Copy)]
struct Dom<'a> {
    flag: u8,
    len: u8,
    context: &'a [u8],
}

impl<'a> Dom<'a> {
    fn new(flag: u8, context: &'a [u8]) -> Result<Self, Error> {
        let len = u8::try_from(context.len()).map_err(|_| Error::InvalidContext)?;
        Ok(Self { flag, len, context })
    }

    /// Ed25519ctx, whose context must hold 1 to 255 bytes.
    fn ctx(context: &'a [u8]) -> Result<Self, Error> {
        if context.is_empty() {
            return Err(Error::InvalidContext);
        }
        Self::new(0, context)
    }

    /// Ed25519ph, whose context may hold 0 to 255 bytes.
    fn ph(context: &'a [u8]) -> Result<Self, Error> {
        Self::new(1, context)
    }
}

/// SHA-512 with dom2 already fed.
fn hasher(dom: Option<Dom<'_>>) -> Sha512 {
    let mut hash = Sha512::default();
    if let Some(dom) = dom {
        hash.update(DOM2_PREFIX);
        hash.update(&[dom.flag, dom.len]);
        hash.update(dom.context);
    }
    hash
}

/// k = SHA-512(dom2 || R || A || M) mod L, over the bytes as given.
fn challenge(dom: Option<Dom<'_>>, r: &[u8], a: &[u8; 32], msg: &[u8]) -> Scalar {
    let mut hash = hasher(dom);
    hash.update(r);
    hash.update(a);
    hash.update(msg);
    let mut digest = [0u8; 64];
    hash.finalize_into(&mut digest);
    let mut k = Scalar::ZERO;
    k.assign_bytes_mod_order_wide(&digest);
    k
}

/// The secret half of a signing key: the seed, the secret scalar s, and the
/// nonce prefix. It lives in one heap allocation, so moving a key copies a
/// pointer, and it is zeroized on drop.
struct Secret {
    seed: [u8; 32],
    scalar: Scalar,
    prefix: [u8; 32],
}

impl Secret {
    /// An allocation for a key, zeroed, to derive the key into.
    fn boxed() -> Box<Self> {
        Box::new(Self {
            seed: [0; 32],
            scalar: Scalar::ZERO,
            prefix: [0; 32],
        })
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.prefix.zeroize();
    }
}

/// An Ed25519 signing key: the 32-byte seed of RFC 8032, with the secret
/// scalar, the nonce prefix, and the public key derived from it once.
///
/// The seed, the scalar, and the prefix live in one heap allocation, which
/// is zeroized when the key drops; moving the key copies a pointer, not the
/// secrets.
pub struct SigningKey {
    secret: Box<Secret>,
    verifying_key: VerifyingKey,
}

impl SigningKey {
    /// The signing key with the 32-byte `seed`.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut secret = Secret::boxed();
        secret.seed = *seed;
        Self::expand(secret)
    }

    /// A signing key with a 32-byte seed drawn from `rng`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Random`] when `rng` fails.
    pub fn generate(rng: &mut impl Rng) -> Result<Self, Error> {
        Self::generate_dyn(rng)
    }

    /// [`Self::generate`] through a `dyn` generator: the library then holds
    /// one body whatever generator the caller uses, so the constant-time
    /// scan (`scripts/ct-scans/ed25519.scan`) starts at it with the generator's
    /// state secret and sees the seed from the draw on.
    #[inline(never)]
    fn generate_dyn(rng: &mut dyn Rng) -> Result<Self, Error> {
        let mut secret = Secret::boxed();
        draw_secret(rng, &mut secret.seed).map_err(Error::Random)?;
        Ok(Self::expand(secret))
    }

    /// Derives the scalar and the prefix from the seed in `secret`, in
    /// place (RFC 8032, section 5.1.5), and the public key from the scalar.
    /// The hash of the seed and its clamped low half are zeroized, and the
    /// stack the derivation used is zeroed.
    fn expand(mut secret: Box<Secret>) -> Self {
        crate::curve25519::wiping_stack(move || {
            let mut hash = Sha512::default();
            hash.update(&secret.seed);
            let mut h = [0u8; 64];
            hash.finalize_into(&mut h);
            let mut clamped = [0u8; 32];
            clamped.copy_from_slice(&h[..32]);
            secret.prefix.copy_from_slice(&h[32..]);
            h.zeroize();
            clamped[0] &= 248;
            clamped[31] &= 127;
            clamped[31] |= 64;
            secret.scalar.assign_bytes_mod_order(&clamped);
            clamped.zeroize();
            let public = mul_base(&secret.scalar);
            Self {
                secret,
                verifying_key: VerifyingKey {
                    bytes: public.encode(),
                    point: public.to_point(),
                },
            }
        })
    }

    /// The 32-byte seed.
    pub fn seed(&self) -> &[u8; 32] {
        &self.secret.seed
    }

    /// The public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key.clone()
    }

    /// The Ed25519 signature of `msg`.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.sign_with(None, msg)
    }

    /// The Ed25519ctx signature of `msg` under `context`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidContext`] when `context` is empty or longer
    /// than 255 bytes. RFC 8032 leaves an empty context to plain Ed25519, and
    /// OpenSSL refuses it too.
    pub fn sign_ctx(&self, msg: &[u8], context: &[u8]) -> Result<[u8; 64], Error> {
        Ok(self.sign_with(Some(Dom::ctx(context)?), msg))
    }

    /// The Ed25519ph signature of `msg` under `context`: the signature of
    /// SHA-512(`msg`), as OpenSSL makes from the whole message.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidContext`] when `context` is longer than 255
    /// bytes.
    pub fn sign_prehash(&self, msg: &[u8], context: &[u8]) -> Result<[u8; 64], Error> {
        let dom = Dom::ph(context)?;
        Ok(self.sign_with(Some(dom), &Sha512::digest(msg)))
    }

    /// RFC 8032, section 5.1.6. The nonce r lives in a [`Scalar`], which
    /// zeroizes on drop, the hash it comes from is zeroized, and the stack
    /// signing used is zeroed.
    fn sign_with(&self, dom: Option<Dom<'_>>, msg: &[u8]) -> [u8; 64] {
        crate::curve25519::wiping_stack(move || {
            let mut hash = hasher(dom);
            hash.update(&self.secret.prefix);
            hash.update(msg);
            let mut digest = [0u8; 64];
            hash.finalize_into(&mut digest);
            let mut r = Scalar::ZERO;
            r.assign_bytes_mod_order_wide(&digest);
            digest.zeroize();
            let r_bytes = mul_base(&r).encode();
            let k = challenge(dom, &r_bytes, &self.verifying_key.bytes, msg);
            let s = k.mul_add(&self.secret.scalar, &r);
            let mut signature = [0u8; 64];
            signature[..32].copy_from_slice(&r_bytes);
            signature[32..].copy_from_slice(&s.to_bytes());
            signature
        })
    }
}

impl ZeroizeOnDrop for SigningKey {}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("verifying_key", &self.verifying_key)
            .finish_non_exhaustive()
    }
}

/// An Ed25519 public key: its 32-byte encoding, kept as given, and the point
/// it decodes to.
#[derive(Clone)]
pub struct VerifyingKey {
    bytes: [u8; 32],
    point: Point,
}

impl VerifyingKey {
    /// The public key with the encoding `bytes`.
    ///
    /// The encoding is decoded as OpenSSL decodes it: a y-coordinate at or
    /// above p is reduced, and the sign bit of x = 0 is ignored. The bytes
    /// are kept as given, and verification hashes them as given.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPublicKey`] when no point has that
    /// y-coordinate.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, Error> {
        let point = Point::decode(bytes).ok_or(Error::InvalidPublicKey)?;
        Ok(Self {
            bytes: *bytes,
            point,
        })
    }

    /// The 32-byte encoding.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Checks the Ed25519 `signature` of `msg`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSignature`] when the signature does not verify.
    pub fn verify(&self, msg: &[u8], signature: &[u8; 64]) -> Result<(), Error> {
        self.verify_with(None, msg, signature)
    }

    /// Checks the Ed25519ctx `signature` of `msg` under `context`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidContext`] when `context` is empty or longer
    /// than 255 bytes, and [`Error::InvalidSignature`] when the signature does
    /// not verify.
    pub fn verify_ctx(
        &self,
        msg: &[u8],
        context: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        self.verify_with(Some(Dom::ctx(context)?), msg, signature)
    }

    /// Checks the Ed25519ph `signature` of `msg` under `context`, where `msg`
    /// is the whole message, not its hash.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidContext`] when `context` is longer than 255
    /// bytes, and [`Error::InvalidSignature`] when the signature does not
    /// verify.
    pub fn verify_prehash(
        &self,
        msg: &[u8],
        context: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        let dom = Dom::ph(context)?;
        self.verify_with(Some(dom), &Sha512::digest(msg), signature)
    }

    /// RFC 8032, section 5.1.7, with the checks OpenSSL makes.
    fn verify_with(
        &self,
        dom: Option<Dom<'_>>,
        msg: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        let (r_bytes, s_bytes) = signature.split_at(32);
        let s_bytes: &[u8; 32] = s_bytes.try_into().map_err(|_| Error::InvalidSignature)?;
        let s = Scalar::from_canonical_bytes(s_bytes).ok_or(Error::InvalidSignature)?;
        let k = challenge(dom, r_bytes, &self.bytes, msg);
        let check = Point::vartime_double_mul_base(&k, &self.point.neg(), &s);
        if check.encode() == r_bytes {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for VerifyingKey {}

impl core::hash::Hash for VerifyingKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl core::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("VerifyingKey").field(&self.bytes).finish()
    }
}

/// An error from Ed25519 key generation, signing, or verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The random generator failed.
    Random(oxi_ssl_rand::Error),
    /// The public key encodes no point on the curve.
    InvalidPublicKey,
    /// The signature does not verify.
    InvalidSignature,
    /// The context is too long, or empty where Ed25519ctx needs one.
    InvalidContext,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Random(err) => write!(f, "random generator failed: {err}"),
            Self::InvalidPublicKey => f.write_str("Ed25519 public key encodes no curve point"),
            Self::InvalidSignature => f.write_str("Ed25519 signature does not verify"),
            Self::InvalidContext => {
                f.write_str("Ed25519 context is empty or longer than 255 bytes")
            }
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Random(err) => Some(err),
            Self::InvalidPublicKey | Self::InvalidSignature | Self::InvalidContext => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{SigningKey, VerifyingKey};

    /// The secrets stay behind one pointer, so moving a key copies none of
    /// them.
    #[test]
    fn moving_a_key_copies_a_pointer_to_the_secrets() {
        assert_eq!(
            size_of::<SigningKey>(),
            size_of::<usize>() + size_of::<VerifyingKey>()
        );
    }
}
