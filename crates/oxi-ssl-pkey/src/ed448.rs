//! Ed448 and Ed448ph signatures (RFC 8032).
//!
//! ```
//! # use oxi_ssl_pkey::ed448::SigningKey;
//! let key = SigningKey::from_seed(&[0x42; 57]);
//! let signature = key.sign(b"message");
//! key.verifying_key().verify(b"message", &signature)?;
//! # Ok::<(), oxi_ssl_pkey::ed448::Error>(())
//! ```
//!
//! Verification accepts and rejects what OpenSSL does. S must be below the
//! group order L, with its 57th byte zero. The public key and R decode
//! strictly as RFC 8032, section 5.2.3 says, and a point with x = 0 (the
//! identity, or the point of order 2) is refused as either. The signature is
//! valid when `[4]([S]B - R - [k]A)` is the identity: the equation has the
//! cofactor, so a small-order part in R or in the public key does not change
//! the verdict.

use oxi_ssl_hash::{Shake256, Xof, XofReader};
use oxi_ssl_rand::Rng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::curve448::edwards::{BASE, Point};
use crate::curve448::scalar::Scalar;

/// The prefix of dom4 (RFC 8032, section 5.2).
const DOM4_PREFIX: &[u8; 8] = b"SigEd448";

/// dom4(phflag, context), which Ed448 and Ed448ph put before every hashed
/// input.
#[derive(Clone, Copy)]
struct Dom<'a> {
    flag: u8,
    len: u8,
    context: &'a [u8],
}

impl<'a> Dom<'a> {
    /// Ed448 (`flag` 0) or Ed448ph (`flag` 1), whose context may hold 0 to
    /// 255 bytes.
    fn new(flag: u8, context: &'a [u8]) -> Result<Self, Error> {
        let len = u8::try_from(context.len()).map_err(|_| Error::InvalidContext)?;
        Ok(Self { flag, len, context })
    }
}

/// SHAKE256 with dom4 already fed.
fn hasher(dom: Dom<'_>) -> Shake256 {
    let mut hash = Shake256::default();
    hash.update(DOM4_PREFIX);
    hash.update(&[dom.flag, dom.len]);
    hash.update(dom.context);
    hash
}

/// The first 114 bytes of `hash`'s output.
fn finalize_114(hash: Shake256) -> [u8; 114] {
    let mut out = [0u8; 114];
    hash.finalize_xof().read(&mut out);
    out
}

/// k = SHAKE256(dom4 || R || A || M, 114) mod L.
fn challenge(dom: Dom<'_>, r: &[u8], a: &[u8; 57], msg: &[u8]) -> Scalar {
    let mut hash = hasher(dom);
    hash.update(r);
    hash.update(a);
    hash.update(msg);
    Scalar::from_bytes_mod_order_wide(&finalize_114(hash))
}

/// PH(M) of Ed448ph: SHAKE256(M, 64).
fn prehash(msg: &[u8]) -> [u8; 64] {
    let mut hash = Shake256::default();
    hash.update(msg);
    let mut out = [0u8; 64];
    hash.finalize_xof().read(&mut out);
    out
}

/// An Ed448 signing key: the 57-byte seed of RFC 8032, with the secret
/// scalar, the nonce prefix, and the public key derived from it once.
pub struct SigningKey {
    seed: [u8; 57],
    scalar: Scalar,
    prefix: [u8; 57],
    verifying_key: VerifyingKey,
}

impl SigningKey {
    /// The signing key with the 57-byte `seed`.
    pub fn from_seed(seed: &[u8; 57]) -> Self {
        let mut hash = Shake256::default();
        hash.update(seed);
        let mut h = finalize_114(hash);
        let (low, high) = h.split_at_mut(57);
        // Clamping clears the low two bits, sets bit 447, and clears the
        // 57th byte, which leaves a 56-byte integer.
        low[0] &= 252;
        low[55] |= 128;
        let mut clamped = [0u8; 56];
        clamped.copy_from_slice(&low[..56]);
        let mut prefix = [0u8; 57];
        prefix.copy_from_slice(high);
        h.zeroize();
        let scalar = Scalar::from_bytes_mod_order(&clamped);
        clamped.zeroize();
        let point = BASE.mul(&scalar);
        Self {
            seed: *seed,
            scalar,
            prefix,
            verifying_key: VerifyingKey {
                bytes: point.encode(),
                point,
            },
        }
    }

    /// A signing key with a 57-byte seed drawn from `rng`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Random`] when `rng` fails.
    pub fn generate(rng: &mut impl Rng) -> Result<Self, Error> {
        let mut seed = [0u8; 57];
        let filled = rng.fill_bytes(&mut seed).map_err(Error::Random);
        let key = filled.map(|()| Self::from_seed(&seed));
        seed.zeroize();
        key
    }

    /// The 57-byte seed.
    pub fn seed(&self) -> &[u8; 57] {
        &self.seed
    }

    /// The public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    /// The Ed448 signature of `msg` with the empty context.
    pub fn sign(&self, msg: &[u8]) -> [u8; 114] {
        self.sign_with(
            Dom {
                flag: 0,
                len: 0,
                context: &[],
            },
            msg,
        )
    }

    /// The Ed448 signature of `msg` under `context`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidContext`] when `context` is longer than 255
    /// bytes.
    pub fn sign_ctx(&self, msg: &[u8], context: &[u8]) -> Result<[u8; 114], Error> {
        Ok(self.sign_with(Dom::new(0, context)?, msg))
    }

    /// The Ed448ph signature of `msg` under `context`: the signature of
    /// SHAKE256(`msg`, 64), as OpenSSL makes from the whole message.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidContext`] when `context` is longer than 255
    /// bytes.
    pub fn sign_prehash(&self, msg: &[u8], context: &[u8]) -> Result<[u8; 114], Error> {
        let dom = Dom::new(1, context)?;
        Ok(self.sign_with(dom, &prehash(msg)))
    }

    /// RFC 8032, section 5.2.6.
    fn sign_with(&self, dom: Dom<'_>, msg: &[u8]) -> [u8; 114] {
        let mut hash = hasher(dom);
        hash.update(&self.prefix);
        hash.update(msg);
        let mut digest = finalize_114(hash);
        let mut r = Scalar::from_bytes_mod_order_wide(&digest);
        digest.zeroize();
        let r_bytes = BASE.mul(&r).encode();
        let k = challenge(dom, &r_bytes, &self.verifying_key.bytes, msg);
        let s = k.mul_add(&self.scalar, &r);
        r.zeroize();
        let mut signature = [0u8; 114];
        signature[..57].copy_from_slice(&r_bytes);
        signature[57..113].copy_from_slice(&s.to_bytes());
        signature
    }
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.scalar.zeroize();
        self.prefix.zeroize();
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

/// An Ed448 public key: its 57-byte encoding and the point it decodes to.
#[derive(Clone, Copy)]
pub struct VerifyingKey {
    bytes: [u8; 57],
    point: Point,
}

impl VerifyingKey {
    /// The public key with the encoding `bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPublicKey`] when the encoding is not
    /// canonical (y at or above p, or a bit set in the 57th byte other than
    /// the sign bit), when no point has that y-coordinate, and when the
    /// point has x = 0, as OpenSSL decides.
    pub fn from_bytes(bytes: &[u8; 57]) -> Result<Self, Error> {
        let point = Point::decode(bytes).ok_or(Error::InvalidPublicKey)?;
        Ok(Self {
            bytes: *bytes,
            point,
        })
    }

    /// The 57-byte encoding.
    pub fn as_bytes(&self) -> &[u8; 57] {
        &self.bytes
    }

    /// Checks the Ed448 `signature` of `msg` with the empty context.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSignature`] when the signature does not verify.
    pub fn verify(&self, msg: &[u8], signature: &[u8; 114]) -> Result<(), Error> {
        self.verify_with(
            Dom {
                flag: 0,
                len: 0,
                context: &[],
            },
            msg,
            signature,
        )
    }

    /// Checks the Ed448 `signature` of `msg` under `context`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidContext`] when `context` is longer than 255
    /// bytes, and [`Error::InvalidSignature`] when the signature does not
    /// verify.
    pub fn verify_ctx(
        &self,
        msg: &[u8],
        context: &[u8],
        signature: &[u8; 114],
    ) -> Result<(), Error> {
        self.verify_with(Dom::new(0, context)?, msg, signature)
    }

    /// Checks the Ed448ph `signature` of `msg` under `context`, where `msg`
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
        signature: &[u8; 114],
    ) -> Result<(), Error> {
        let dom = Dom::new(1, context)?;
        self.verify_with(dom, &prehash(msg), signature)
    }

    /// RFC 8032, section 5.2.7, with the checks OpenSSL makes.
    fn verify_with(&self, dom: Dom<'_>, msg: &[u8], signature: &[u8; 114]) -> Result<(), Error> {
        let (r_bytes, s_bytes) = signature.split_at(57);
        let r_bytes: &[u8; 57] = r_bytes.try_into().map_err(|_| Error::InvalidSignature)?;
        let s_bytes: &[u8; 57] = s_bytes.try_into().map_err(|_| Error::InvalidSignature)?;
        let s = Scalar::from_canonical_bytes(s_bytes).ok_or(Error::InvalidSignature)?;
        let r = Point::decode(r_bytes).ok_or(Error::InvalidSignature)?;
        let k = challenge(dom, r_bytes, &self.bytes, msg);
        let check = Point::vartime_double_mul_base(&k, &self.point.neg(), &s)
            .add(&r.neg())
            .mul_by_cofactor();
        if bool::from(check.ct_eq(&Point::IDENTITY)) {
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

/// An error from Ed448 key generation, signing, or verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The random generator failed.
    Random(oxi_ssl_rand::Error),
    /// The public key is not the canonical encoding of a curve point with
    /// x other than 0.
    InvalidPublicKey,
    /// The signature does not verify.
    InvalidSignature,
    /// The context is longer than 255 bytes.
    InvalidContext,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Random(err) => write!(f, "random generator failed: {err}"),
            Self::InvalidPublicKey => f.write_str("Ed448 public key is not a valid point encoding"),
            Self::InvalidSignature => f.write_str("Ed448 signature does not verify"),
            Self::InvalidContext => f.write_str("Ed448 context is longer than 255 bytes"),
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
