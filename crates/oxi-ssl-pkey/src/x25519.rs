//! X25519 key agreement (RFC 7748).
//!
//! ```
//! # use oxi_ssl_pkey::x25519::{PrivateKey, PublicKey};
//! let alice = PrivateKey::from_bytes(&[0x11; 32]);
//! let bob = PrivateKey::from_bytes(&[0x22; 32]);
//! let alice_secret = alice.diffie_hellman(&bob.public_key())?;
//! let bob_secret = bob.diffie_hellman(&alice.public_key())?;
//! assert_eq!(alice_secret.as_bytes(), bob_secret.as_bytes());
//! # Ok::<(), oxi_ssl_pkey::x25519::Error>(())
//! ```

use oxi_ssl_rand::Rng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The u-coordinate of the curve25519 base point.
const BASE_POINT: [u8; 32] = {
    let mut u = [0u8; 32];
    u[0] = 9;
    u
};

/// The X25519 function of RFC 7748: multiplies the point with u-coordinate
/// `u` by `scalar` after clamping it, and returns the resulting u-coordinate.
///
/// The top bit of `u` is ignored and u-coordinates at or above 2^255 - 19 are
/// reduced, as RFC 7748 requires. The result is all zeros when `u` is a point
/// of small order; [`PrivateKey::diffie_hellman`] refuses that result.
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    crate::curve25519::montgomery::x25519(scalar, u)
}

/// An X25519 private key: 32 bytes, kept as given. Clamping happens inside the
/// scalar multiplication.
pub struct PrivateKey([u8; 32]);

impl PrivateKey {
    /// A private key holding `bytes`.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(*bytes)
    }

    /// A private key of 32 bytes drawn from `rng`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Random`] when `rng` fails.
    pub fn generate(rng: &mut impl Rng) -> Result<Self, Error> {
        let mut key = Self([0; 32]);
        rng.fill_bytes(&mut key.0).map_err(Error::Random)?;
        Ok(key)
    }

    /// The private key bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The public key: the u-coordinate of this key times the base point.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(x25519(&self.0, &BASE_POINT))
    }

    /// The shared secret with `peer`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ZeroSharedSecret`] when the result is all zeros, which
    /// happens when `peer` is a point of small order. OpenSSL refuses that
    /// result too.
    pub fn diffie_hellman(&self, peer: &PublicKey) -> Result<SharedSecret, Error> {
        let secret = SharedSecret(x25519(&self.0, &peer.0));
        if bool::from(secret.0.ct_eq(&[0; 32])) {
            return Err(Error::ZeroSharedSecret);
        }
        Ok(secret)
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for PrivateKey {}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PrivateKey(..)")
    }
}

/// An X25519 public key: the 32-byte u-coordinate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    /// A public key holding the u-coordinate `bytes`. Every 32-byte string is
    /// accepted, as RFC 7748 requires.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(*bytes)
    }

    /// The u-coordinate bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The 32-byte result of an X25519 key agreement.
pub struct SharedSecret([u8; 32]);

impl SharedSecret {
    /// The shared secret bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SharedSecret {}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedSecret(..)")
    }
}

/// An error from X25519 key generation or key agreement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The random generator failed.
    Random(oxi_ssl_rand::Error),
    /// The shared secret is all zeros because the peer's public key is a point
    /// of small order.
    ZeroSharedSecret,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Random(err) => write!(f, "random generator failed: {err}"),
            Self::ZeroSharedSecret => f.write_str("X25519 shared secret is all zeros"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Random(err) => Some(err),
            Self::ZeroSharedSecret => None,
        }
    }
}
