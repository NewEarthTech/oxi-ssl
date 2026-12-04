//! Public and private keys, key generation, and Diffie-Hellman.

use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_rand::Rng;
use zeroize::Zeroize;

use super::curves::{P256, P384, P521, Params, Scalar};
use super::point::{Affine, Projective};
use super::residue::Modulus;
use super::{Curve, Error};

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

pub(super) enum Secret {
    P256(Scalar<P256, 4>),
    P384(Scalar<P384, 6>),
    P521(Scalar<P521, 9>),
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
/// `d G`. The scalar is zeroized on drop.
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
        let secret = match curve {
            Curve::P256 => Secret::P256(parse_scalar::<P256, 4>(bytes)?),
            Curve::P384 => Secret::P384(parse_scalar::<P384, 6>(bytes)?),
            Curve::P521 => Secret::P521(parse_scalar::<P521, 9>(bytes)?),
        };
        Self::from_secret(secret)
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
        let secret = match curve {
            Curve::P256 => Secret::P256(random_scalar::<P256, 4>(rng)?),
            Curve::P384 => Secret::P384(random_scalar::<P384, 6>(rng)?),
            Curve::P521 => Secret::P521(random_scalar::<P521, 9>(rng)?),
        };
        Self::from_secret(secret)
    }

    fn from_secret(secret: Secret) -> Result<Self, Error> {
        let point = match &secret {
            Secret::P256(d) => public_point(d).map(Point::P256),
            Secret::P384(d) => public_point(d).map(Point::P384),
            Secret::P521(d) => public_point(d).map(Point::P521),
        };
        let public = PublicKey {
            point: point.ok_or(Error::InvalidPrivateKey)?,
        };
        Ok(Self { secret, public })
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
        let mut out = SecretBuf::zeroed(self.curve().order_len());
        match &self.secret {
            Secret::P256(d) => d.write_be_bytes(out.as_mut()),
            Secret::P384(d) => d.write_be_bytes(out.as_mut()),
            Secret::P521(d) => d.write_be_bytes(out.as_mut()),
        }
        SecretBytes(out)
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
        let buf = match (&self.secret, &peer.point) {
            (Secret::P256(d), Point::P256(q)) => shared_x(d, q),
            (Secret::P384(d), Point::P384(q)) => shared_x(d, q),
            (Secret::P521(d), Point::P521(q)) => shared_x(d, q),
            _ => Err(Error::CurveMismatch),
        }?;
        Ok(SharedSecret(buf))
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        match &mut self.secret {
            Secret::P256(d) => d.zeroize(),
            Secret::P384(d) => d.zeroize(),
            Secret::P521(d) => d.zeroize(),
        }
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

struct SecretBuf {
    bytes: [u8; MAX_LEN],
    len: usize,
}

impl SecretBuf {
    fn zeroed(len: usize) -> Self {
        Self {
            bytes: [0; MAX_LEN],
            len: len.min(MAX_LEN),
        }
    }
}

impl AsRef<[u8]> for SecretBuf {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl AsMut<[u8]> for SecretBuf {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.len]
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

fn parse_scalar<C: Params<N>, const N: usize>(bytes: &[u8]) -> Result<Scalar<C, N>, Error> {
    if bytes.len() != C::CURVE.order_len() {
        return Err(Error::InvalidPrivateKey);
    }
    let parsed = Scalar::<C, N>::from_be_bytes(bytes);
    let d = parsed.unwrap_or(Scalar::<C, N>::ZERO);
    if bool::from(parsed.is_some() & !d.is_zero()) {
        Ok(d)
    } else {
        Err(Error::InvalidPrivateKey)
    }
}

/// A uniform scalar in `[1, n - 1]` by rejection sampling (FIPS 186-5,
/// appendices A.2.2 and A.3.2). Whether a discarded candidate was out of
/// range is the only thing the loop's timing shows.
pub(super) fn random_scalar<C: Params<N>, const N: usize>(
    rng: &mut impl Rng,
) -> Result<Scalar<C, N>, Error> {
    let len = C::CURVE.order_len();
    let excess_bits = 8 * len - <C::Order as Modulus<N>>::BITS;
    let mut buf = [0u8; MAX_LEN];
    let candidate = &mut buf[..len];
    let mut outcome = Err(Error::RandomnessRejected);
    for _ in 0..ATTEMPTS {
        if let Err(err) = rng.fill_bytes(candidate) {
            outcome = Err(Error::Rng(err));
            break;
        }
        if let Some(top) = candidate.first_mut() {
            *top &= 0xff >> excess_bits;
        }
        let c = Scalar::<C, N>::from_be_bytes(candidate);
        let k = c.unwrap_or(Scalar::<C, N>::ZERO).add(&Scalar::<C, N>::ONE);
        if bool::from(c.is_some() & !k.is_zero()) {
            outcome = Ok(k);
            break;
        }
    }
    buf.zeroize();
    outcome
}

fn public_point<C: Params<N>, const N: usize>(d: &Scalar<C, N>) -> Option<Affine<C, N>> {
    Projective::<C, N>::GENERATOR.mul(d).to_affine()
}

fn shared_x<C: Params<N>, const N: usize>(
    d: &Scalar<C, N>,
    q: &Affine<C, N>,
) -> Result<SecretBuf, Error> {
    let mut shared = q
        .to_projective()
        .mul(d)
        .to_affine()
        .ok_or(Error::InvalidPublicKey)?;
    let mut out = SecretBuf::zeroed(C::CURVE.field_len());
    shared.x().write_be_bytes(out.as_mut());
    shared.zeroize();
    Ok(out)
}
