//! X448 key agreement (RFC 7748).
//!
//! ```
//! # use oxi_ssl_pkey::x448::{PrivateKey, PublicKey};
//! let alice = PrivateKey::from_bytes(&[0x11; 56]);
//! let bob = PrivateKey::from_bytes(&[0x22; 56]);
//! let alice_secret = alice.diffie_hellman(&bob.public_key())?;
//! let bob_secret = bob.diffie_hellman(&alice.public_key())?;
//! assert_eq!(alice_secret.as_bytes(), bob_secret.as_bytes());
//! # Ok::<(), oxi_ssl_pkey::x448::Error>(())
//! ```

use alloc::boxed::Box;

use oxi_ssl_rand::Rng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::reveal::{draw_secret, reveal};

/// The u-coordinate of the curve448 base point.
const BASE_POINT: [u8; 56] = {
    let mut u = [0u8; 56];
    u[0] = 5;
    u
};

/// The X448 function of RFC 7748: multiplies the point with u-coordinate
/// `u` by `scalar` after clamping it, and writes the resulting u-coordinate
/// to `out`.
///
/// U-coordinates at or above 2^448 - 2^224 - 1 are reduced, as RFC 7748
/// requires. The result is all zeros when `u` is a point
/// of small order; [`PrivateKey::diffie_hellman`] refuses that result.
///
/// The result goes straight to `out`, so no copy of it is left behind, and
/// wiping `out` is the caller's job. [`PrivateKey`] and [`SharedSecret`]
/// keep theirs in a heap allocation that zeroizes on drop.
pub fn x448(scalar: &[u8; 56], u: &[u8; 56], out: &mut [u8; 56]) {
    crate::curve448::montgomery::x448(scalar, u, out);
}

/// An X448 private key: 56 bytes, kept as given. Clamping happens inside the
/// scalar multiplication.
///
/// The bytes live in one heap allocation, which is zeroized when the key
/// drops; moving the key copies a pointer, not the key.
pub struct PrivateKey(Box<[u8; 56]>);

impl PrivateKey {
    /// A private key holding `bytes`.
    pub fn from_bytes(bytes: &[u8; 56]) -> Self {
        let mut key = Self(Box::new([0; 56]));
        *key.0 = *bytes;
        key
    }

    /// A private key of 56 bytes drawn from `rng`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Random`] when `rng` fails.
    pub fn generate(rng: &mut impl Rng) -> Result<Self, Error> {
        Self::generate_dyn(rng)
    }

    /// [`Self::generate`] through a `dyn` generator: the library then holds
    /// one body whatever generator the caller uses, so the constant-time
    /// scan (`scripts/ct-scans/x448.scan`) starts at it with the generator's
    /// state secret and sees the key from the draw on.
    #[inline(never)]
    fn generate_dyn(rng: &mut dyn Rng) -> Result<Self, Error> {
        let mut key = Self(Box::new([0; 56]));
        draw_secret(rng, &mut *key.0).map_err(Error::Random)?;
        Ok(key)
    }

    /// The private key bytes.
    pub fn as_bytes(&self) -> &[u8; 56] {
        &self.0
    }

    /// The public key: the u-coordinate of this key times the base point.
    pub fn public_key(&self) -> PublicKey {
        let mut key = PublicKey([0; 56]);
        crate::curve448::montgomery::x448(&self.0, &BASE_POINT, &mut key.0);
        key
    }

    /// The shared secret with `peer`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ZeroSharedSecret`] when the result is all zeros, which
    /// happens when `peer` is a point of small order. OpenSSL refuses that
    /// result too.
    pub fn diffie_hellman(&self, peer: &PublicKey) -> Result<SharedSecret, Error> {
        let mut secret = SharedSecret(Box::new([0; 56]));
        crate::curve448::montgomery::x448(&self.0, &peer.0, &mut secret.0);
        if reveal(secret.0.ct_eq(&[0; 56])) {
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

/// An X448 public key: the 56-byte u-coordinate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; 56]);

impl PublicKey {
    /// A public key holding the u-coordinate `bytes`. Every 56-byte string is
    /// accepted, as RFC 7748 requires.
    pub fn from_bytes(bytes: &[u8; 56]) -> Self {
        Self(*bytes)
    }

    /// The u-coordinate bytes.
    pub fn as_bytes(&self) -> &[u8; 56] {
        &self.0
    }
}

/// The 56-byte result of an X448 key agreement.
///
/// The bytes live in one heap allocation, which is zeroized when the secret
/// drops; moving it copies a pointer, not the secret.
pub struct SharedSecret(Box<[u8; 56]>);

impl SharedSecret {
    /// The shared secret bytes.
    pub fn as_bytes(&self) -> &[u8; 56] {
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

/// An error from X448 key generation or key agreement.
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
            Self::ZeroSharedSecret => f.write_str("X448 shared secret is all zeros"),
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

#[cfg(test)]
mod tests {
    use super::{PrivateKey, SharedSecret};

    /// The key and the secret stay behind one pointer, so a move copies no
    /// secret.
    #[test]
    fn moving_a_key_or_a_secret_copies_a_pointer() {
        assert_eq!(size_of::<PrivateKey>(), size_of::<usize>());
        assert_eq!(size_of::<SharedSecret>(), size_of::<usize>());
    }
}
