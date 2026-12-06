//! Public and private keys, key generation, and Diffie-Hellman.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_rand::Rng;
use zeroize::{Zeroize, Zeroizing};

use super::curves::{P256, P384, P521, Params};
use super::point::{Affine, Projective};
use super::secret::{SecretScalar, wiping_stack};
use super::{Curve, Error};
use crate::reveal::draw_secret;

/// The longest field element or scalar, P-521's 66 bytes.
pub(super) const MAX_LEN: usize = 66;

/// Draws before [`Error::RandomnessRejected`]. A uniform candidate is out of
/// range with probability below 2^-32 on every curve here.
pub(super) const ATTEMPTS: usize = 64;

#[derive(Clone, Copy)]
pub(super) enum Point {
    P256(Affine<P256, 4>),
    P384(Affine<P384, 6>),
    P521(Affine<P521, 9>),
}

/// A private scalar, alone in its own allocation: it is parsed or drawn in
/// place there, so it is never copied, and the allocation is zeroized on drop.
pub(super) enum Secret {
    P256(Box<SecretScalar<P256, 4>>),
    P384(Box<SecretScalar<P384, 6>>),
    P521(Box<SecretScalar<P521, 9>>),
}

/// An elliptic-curve public key: a point on its curve other than the point
/// at infinity.
#[derive(Clone, Copy)]
pub struct PublicKey {
    pub(super) point: Point,
}

impl PublicKey {
    /// Decodes a SEC 1 point (SEC 1 v2, section 2.3.4), uncompressed
    /// (`04 || X || Y`) or compressed (`02 || X` or `03 || X`), with each
    /// coordinate at the curve's field length.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPublicKey`] when the length or tag is wrong, a
    /// coordinate is at or above the field prime, the point is not on the
    /// curve, or the bytes encode the point at infinity.
    pub fn from_sec1(curve: Curve, bytes: &[u8]) -> Result<Self, Error> {
        let point = match curve {
            Curve::P256 => Affine::from_sec1(bytes).map(Point::P256),
            Curve::P384 => Affine::from_sec1(bytes).map(Point::P384),
            Curve::P521 => Affine::from_sec1(bytes).map(Point::P521),
        };
        point
            .map(|point| Self { point })
            .ok_or(Error::InvalidPublicKey)
    }

    /// The SEC 1 encoding: `02 || X` or `03 || X` when `compressed`, else
    /// `04 || X || Y`.
    pub fn to_sec1(&self, compressed: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 2 * self.curve().field_len());
        match &self.point {
            Point::P256(point) => point.write_sec1(compressed, &mut out),
            Point::P384(point) => point.write_sec1(compressed, &mut out),
            Point::P521(point) => point.write_sec1(compressed, &mut out),
        }
        out
    }

    /// The curve the key is on.
    pub fn curve(&self) -> Curve {
        match self.point {
            Point::P256(_) => Curve::P256,
            Point::P384(_) => Curve::P384,
            Point::P521(_) => Curve::P521,
        }
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        match (&self.point, &other.point) {
            (Point::P256(a), Point::P256(b)) => bool::from(a.ct_eq(b)),
            (Point::P384(a), Point::P384(b)) => bool::from(a.ct_eq(b)),
            (Point::P521(a), Point::P521(b)) => bool::from(a.ct_eq(b)),
            _ => false,
        }
    }
}

impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({:?}, ", self.curve())?;
        for byte in self.to_sec1(false) {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// An elliptic-curve private key `d` in `[1, n - 1]`, with its public key
/// `d G`. The scalar is zeroized on drop. It is kept on the heap, so moving
/// the key copies only a pointer, and every operation with it wipes the stack
/// it used.
pub struct PrivateKey {
    pub(super) secret: Secret,
    public: PublicKey,
}

impl PrivateKey {
    /// Builds a key from its big-endian scalar, exactly the curve's order
    /// length long, and computes the public key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPrivateKey`] when the length is wrong or the value is
    /// zero or at least the group order.
    pub fn from_bytes(curve: Curve, bytes: &[u8]) -> Result<Self, Error> {
        match curve {
            Curve::P256 => Self::new(Secret::P256, Point::P256, |d| parse(d, bytes)),
            Curve::P384 => Self::new(Secret::P384, Point::P384, |d| parse(d, bytes)),
            Curve::P521 => Self::new(Secret::P521, Point::P521, |d| parse(d, bytes)),
        }
    }

    /// Generates a key by rejection sampling (FIPS 186-5, appendix A.2.2):
    /// draw a value `c` of the order's bit length until `c <= n - 2`, then
    /// `d = c + 1`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] when the generator fails, and
    /// [`Error::RandomnessRejected`] when it gives no value in range.
    pub fn generate(curve: Curve, rng: &mut impl Rng) -> Result<Self, Error> {
        Self::generate_dyn(curve, rng)
    }

    /// [`Self::generate`] through a `dyn` generator: the library then holds
    /// key generation for each curve whatever generator the caller uses, so
    /// the constant-time scan (`scripts/ct-scans/ec.scan`), which starts at
    /// it with the generator's state secret, and the stack bound see it.
    #[inline(never)]
    fn generate_dyn(curve: Curve, rng: &mut dyn Rng) -> Result<Self, Error> {
        match curve {
            Curve::P256 => Self::new(Secret::P256, Point::P256, |d| random_scalar(rng, d)),
            Curve::P384 => Self::new(Secret::P384, Point::P384, |d| random_scalar(rng, d)),
            Curve::P521 => Self::new(Secret::P521, Point::P521, |d| random_scalar(rng, d)),
        }
    }

    /// Makes `d` with `make`, in place in its allocation, then `d G`, each
    /// step in [`wiping_stack`].
    ///
    /// The steps return a unit and whether `d G` is a point, written here,
    /// and the `Secret` and `Point` enums are built here, above the wiped
    /// region. An enum built inside it
    /// and copied out would carry that region's stale bytes, secrets among
    /// them, in the room its larger variants use: a P-256 point fills less
    /// of a `Point` than a P-521 one.
    fn new<C: Params<N>, const N: usize>(
        secret: fn(Box<SecretScalar<C, N>>) -> Secret,
        point: fn(Affine<C, N>) -> Point,
        make: impl FnOnce(&mut SecretScalar<C, N>) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let mut d = Box::new(SecretScalar::<C, N>::ZERO);
        wiping_stack(C::CURVE, || make(&mut d))?;
        let mut public = Affine::<C, N>::ZERO;
        if !wiping_stack(C::CURVE, || public_point(&d, &mut public)) {
            return Err(Error::InvalidPrivateKey);
        }
        Ok(Self {
            secret: secret(d),
            public: PublicKey {
                point: point(public),
            },
        })
    }

    /// The curve the key is on.
    pub fn curve(&self) -> Curve {
        self.public.curve()
    }

    /// The public key `d G`.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The scalar `d`, big-endian at the curve's order length.
    pub fn to_bytes(&self) -> SecretBytes {
        wiping_stack(self.curve(), || {
            let mut out = SecretBuf::zeroed(self.curve().order_len());
            match &self.secret {
                Secret::P256(d) => d.write_be_bytes(out.as_mut()),
                Secret::P384(d) => d.write_be_bytes(out.as_mut()),
                Secret::P521(d) => d.write_be_bytes(out.as_mut()),
            }
            SecretBytes(out)
        })
    }

    /// The elliptic-curve cofactor Diffie-Hellman primitive (SP 800-56A Rev. 3,
    /// section 5.7.1.2): the x-coordinate of `d Q`, big-endian at the field
    /// length. The curves have cofactor 1.
    ///
    /// # Errors
    ///
    /// [`Error::CurveMismatch`] when `peer` is on another curve, and
    /// [`Error::InvalidPublicKey`] if the product is the point at infinity,
    /// which a valid key pair cannot produce.
    pub fn diffie_hellman(&self, peer: &PublicKey) -> Result<SharedSecret, Error> {
        wiping_stack(self.curve(), || {
            let buf = match (&self.secret, &peer.point) {
                (Secret::P256(d), Point::P256(q)) => shared_x(d, q),
                (Secret::P384(d), Point::P384(q)) => shared_x(d, q),
                (Secret::P521(d), Point::P521(q)) => shared_x(d, q),
                _ => Err(Error::CurveMismatch),
            }?;
            Ok(SharedSecret(buf))
        })
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("curve", &self.curve())
            .finish_non_exhaustive()
    }
}

/// A Diffie-Hellman shared secret, zeroized on drop.
pub struct SharedSecret(SecretBuf);

impl SharedSecret {
    /// The secret, at the curve's field length.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret(..)")
    }
}

/// A private key's scalar bytes, zeroized on drop.
pub struct SecretBytes(SecretBuf);

impl SecretBytes {
    /// The scalar, big-endian at the curve's order length.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(..)")
    }
}

/// Secret bytes on the heap, so that moving them copies only a pointer.
struct SecretBuf(Box<[u8]>);

impl SecretBuf {
    fn zeroed(len: usize) -> Self {
        Self(vec![0; len].into_boxed_slice())
    }
}

impl AsRef<[u8]> for SecretBuf {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsMut<[u8]> for SecretBuf {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Sets `k` to a uniform scalar in `[1, n - 1]` by rejection sampling
/// (FIPS 186-5, appendices A.2.2 and A.3.2). Whether a discarded candidate
/// was out of range is the only thing the loop's timing shows.
pub(super) fn random_scalar<C: Params<N>, const N: usize>(
    rng: &mut dyn Rng,
    k: &mut SecretScalar<C, N>,
) -> Result<(), Error> {
    let mut buf = Zeroizing::new([0u8; MAX_LEN]);
    let candidate = &mut buf[..C::CURVE.order_len()];
    for _ in 0..ATTEMPTS {
        draw_secret(rng, candidate).map_err(Error::Rng)?;
        if k.assign_candidate(candidate) {
            return Ok(());
        }
    }
    Err(Error::RandomnessRejected)
}

/// `d` from its big-endian bytes.
fn parse<C: Params<N>, const N: usize>(
    d: &mut SecretScalar<C, N>,
    bytes: &[u8],
) -> Result<(), Error> {
    d.assign_be_bytes(bytes)
        .then_some(())
        .ok_or(Error::InvalidPrivateKey)
}

/// `k G` in affine form into `out`, wiping the projective product, and
/// whether it is a point other than the identity
/// ([`Projective::affine_into`]).
pub(super) fn public_point<C: Params<N>, const N: usize>(
    k: &SecretScalar<C, N>,
    out: &mut Affine<C, N>,
) -> bool {
    Zeroizing::new(Projective::<C, N>::mul_base(k)).affine_into(out)
}

/// `x(d Q)`, the shared secret. Kept out of line so that the constant-time
/// scan (`scripts/ct-scans/ec.scan`) can start at it with `d` secret.
#[inline(never)]
fn shared_x<C: Params<N>, const N: usize>(
    d: &SecretScalar<C, N>,
    q: &Affine<C, N>,
) -> Result<SecretBuf, Error> {
    let product = Zeroizing::new(q.to_projective().mul(d));
    let mut shared = Zeroizing::new(Affine::<C, N>::ZERO);
    if !product.affine_into(&mut shared) {
        return Err(Error::InvalidPublicKey);
    }
    let mut out = SecretBuf::zeroed(C::CURVE.field_len());
    shared.x().write_be_bytes(out.as_mut());
    Ok(out)
}
