//! Elliptic-curve Diffie-Hellman and ECDSA over the NIST prime curves P-256,
//! P-384, and P-521 (SP 800-186, SP 800-56A Rev. 3, FIPS 186-5).
//!
//! Operations on secret values run in constant time: field and scalar
//! arithmetic have no secret-dependent branches or indexes, point addition
//! uses complete formulas, scalar multiplication uses a fixed window whose
//! table lookups read every entry, and inversion uses Fermat's little theorem.
//!
//! ```
//! use oxi_ssl_pkey::ec::{Curve, PrivateKey};
//!
//! let alice = PrivateKey::from_bytes(Curve::P256, &[0x11; 32])?;
//! let bob = PrivateKey::from_bytes(Curve::P256, &[0x22; 32])?;
//! let ours = alice.diffie_hellman(bob.public_key())?;
//! let theirs = bob.diffie_hellman(alice.public_key())?;
//! assert_eq!(ours.as_bytes(), theirs.as_bytes());
//! # Ok::<(), oxi_ssl_pkey::ec::Error>(())
//! ```
//!
//! ECDSA signs a digest the caller computes. Deterministic signing (RFC 6979)
//! also takes the hash that made it:
//!
//! ```
//! use oxi_ssl_hash::{Algorithm, Hasher};
//! use oxi_ssl_pkey::ec::{Curve, PrivateKey, Signature};
//!
//! let key = PrivateKey::from_bytes(Curve::P384, &[0x11; 48])?;
//! let mut hasher = Hasher::new(Algorithm::Sha384);
//! hasher.update(b"message");
//! let digest = hasher.finalize();
//! let signature = key.sign_digest_deterministic(&digest, Algorithm::Sha384)?;
//! let der = signature.to_der();
//! key.public_key().verify_digest(&digest, &Signature::from_der(Curve::P384, &der)?)?;
//! # Ok::<(), oxi_ssl_pkey::ec::Error>(())
//! ```

mod curves;
mod der;
mod ecdsa;
mod keys;
mod point;
mod residue;
mod rfc6979;
mod secret;

pub use ecdsa::Signature;
pub use keys::{PrivateKey, PublicKey, SecretBytes, SharedSecret};

/// A NIST prime curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Curve {
    /// P-256, which OpenSSL calls `prime256v1`.
    P256,
    /// P-384, which OpenSSL calls `secp384r1`.
    P384,
    /// P-521, which OpenSSL calls `secp521r1`.
    P521,
}

impl Curve {
    /// Looks up a curve by the names `openssl genpkey -pkeyopt
    /// ec_paramgen_curve:` accepts: `prime256v1`, `secp384r1`, and
    /// `secp521r1` in any letter case, and `P-256`, `P-384`, and `P-521`
    /// exactly.
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::P256, Self::P384, Self::P521]
            .into_iter()
            .find(|curve| name.eq_ignore_ascii_case(curve.name()) || name == curve.nist_name())
    }

    /// OpenSSL's short name for the curve, as `openssl ecparam -list_curves`
    /// prints it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::P256 => "prime256v1",
            Self::P384 => "secp384r1",
            Self::P521 => "secp521r1",
        }
    }

    /// The curve's name in FIPS 186-5 and SP 800-186.
    pub const fn nist_name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
        }
    }

    /// The contents octets of the DER encoding of the curve's object
    /// identifier: 1.2.840.10045.3.1.7, 1.3.132.0.34, or 1.3.132.0.35.
    pub const fn oid(self) -> &'static [u8] {
        match self {
            Self::P256 => &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
            Self::P384 => &[0x2b, 0x81, 0x04, 0x00, 0x22],
            Self::P521 => &[0x2b, 0x81, 0x04, 0x00, 0x23],
        }
    }

    /// The length in bytes of a field element: 32, 48, or 66.
    pub const fn field_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    /// The length in bytes of the group order, and so of a private key or a
    /// signature component: 32, 48, or 66.
    pub const fn order_len(self) -> usize {
        self.field_len()
    }
}

/// An error from an elliptic-curve operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A public key is not a valid SEC 1 point on the curve: the wrong
    /// length or tag, a coordinate at or above the field prime, a point off
    /// the curve, or the point at infinity.
    InvalidPublicKey,
    /// A private key is not a big-endian integer of the order's length in
    /// the range `[1, n - 1]`.
    InvalidPrivateKey,
    /// Two keys, or a key and a signature, belong to different curves.
    CurveMismatch,
    /// A signature is not strict DER, has `r` or `s` outside `[1, n - 1]`,
    /// or does not verify.
    InvalidSignature,
    /// A caller-supplied ECDSA nonce has the wrong length, is outside
    /// `[1, n - 1]`, or gives `r = 0` or `s = 0`.
    InvalidNonce,
    /// Deterministic signing was asked for with SHAKE128 or SHAKE256, which
    /// are extendable-output functions and so cannot key RFC 6979's HMAC, or
    /// with a digest whose length is not the hash's output length. Every
    /// other hash in `oxi_ssl_hash::Algorithm::ALL` is supported.
    InvalidDigest,
    /// The random generator failed.
    Rng(oxi_ssl_rand::Error),
    /// The random generator gave no value in range after many tries, which a
    /// working generator does with negligible probability.
    RandomnessRejected,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidPublicKey => f.write_str("invalid elliptic-curve public key"),
            Self::InvalidPrivateKey => f.write_str("invalid elliptic-curve private key"),
            Self::CurveMismatch => f.write_str("elliptic-curve inputs are on different curves"),
            Self::InvalidSignature => f.write_str("invalid ECDSA signature"),
            Self::InvalidNonce => f.write_str("invalid ECDSA nonce"),
            Self::InvalidDigest => {
                f.write_str("digest unsupported for deterministic ECDSA or of the wrong length")
            }
            Self::Rng(err) => write!(f, "random generator failed: {err}"),
            Self::RandomnessRejected => {
                f.write_str("random generator gave no value in range after many tries")
            }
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
