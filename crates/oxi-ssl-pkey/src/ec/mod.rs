//! Elliptic-curve Diffie-Hellman and ECDSA over the NIST prime curves P-256,
//! P-384, and P-521 (SP 800-186, SP 800-56A Rev. 3, FIPS 186-5).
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
//! use oxi_ssl_hash::{Algorithm, Digest, Sha384};
//! use oxi_ssl_pkey::ec::{Curve, PrivateKey, Signature};
//!
//! let key = PrivateKey::from_bytes(Curve::P384, &[0x11; 48])?;
//! let digest = Sha384::digest(b"message");
//! let signature = key.sign_digest_deterministic(&digest, Algorithm::Sha384)?;
//! let der = signature.to_der();
//! key.public_key().verify_digest(&digest, &Signature::from_der(Curve::P384, &der)?)?;
//! # Ok::<(), oxi_ssl_pkey::ec::Error>(())
//! ```
//!
//! # Methods
//!
//! Field elements and scalars are Montgomery residues (Montgomery,
//! "Modular multiplication without trial division", 1985); P-521's Mersenne
//! prime reduces without multiplying, and P-256's field keeps its residues
//! below 2^256 rather than below p, folding a carry back in as
//! `2^256 mod p` so that no operation needs a select (`p256`). Runs of
//! doublings and most additions use Jacobian coordinates (Hankerson,
//! Menezes, and Vanstone, "Guide to Elliptic Curve Cryptography", 2004,
//! section 3.2.2), whose addition is not complete; each use below rules out
//! the cases it misses, and the rest add by the complete formulas of Renes,
//! Costello, and Batina ("Complete addition formulas for prime order
//! elliptic curves", EUROCRYPT 2016, algorithm 4).
//!
//! - `k G` (key generation, signing) uses the fixed-base comb of Lim and Lee
//!   ("More flexible exponentiation with precomputation", CRYPTO 1994) over
//!   signed 5-bit digits and a precomputed affine table, 13, 20, and 27 rows
//!   of 16 points (13,312, 30,720, and 62,208 bytes), that
//!   `scripts/ec-base-tables.py` writes: 15 doublings and one mixed
//!   addition per digit, on `min(k, n - k)`, which keeps the accumulator
//!   from ever equalling plus or minus the entry it adds.
//! - `d Q` (ECDH) uses signed 5-bit windows over a table of `1..=16` times
//!   `Q`: five doublings and one addition per digit, the last addition by
//!   the complete formulas.
//! - `u1 G + u2 Q` (verification) interleaves width-5 NAFs in variable time,
//!   inverts `s` by the binary extended Euclidean algorithm, and compares
//!   `x mod n` with `r` in projective coordinates.
//! - Inversion of a secret raises it to `m - 2`, by an addition chain for
//!   P-256's field and by sliding windows (Menezes, van Oorschot, and
//!   Vanstone, "Handbook of Applied Cryptography", 1996, algorithm 14.85)
//!   for the others, whose exponent is public; a P-256 nonce is inverted by
//!   the constant-time divsteps of Bernstein and Yang (`safegcd`).
//!
//! # Side channels
//!
//! Signing, key generation, and ECDH run in constant time in the private key
//! and the nonce: field and scalar arithmetic have no secret-dependent
//! branches or indexes, every table lookup reads every entry and selects
//! through `subtle`, every digit takes the same steps whatever its value,
//! and the formulas are complete. `scripts/ct-scans/ec.scan` checks the
//! optimized code for riscv64gc and x86_64. The branches that remain decide
//! only what the caller sees anyway: whether a key or nonce is in
//! `[1, n - 1]` (an error), whether a product is the point at infinity
//! (which no valid key gives, and which is an error), and whether a nonce
//! gave `r = 0` or `s = 0` or an RFC 6979 candidate was out of range (a new
//! nonce, at odds below 2^-32). Verification handles only public data and
//! runs in variable time.
//!
//! # Stack
//!
//! Every operation with a secret wipes the stack it used: 8192, 9728, and
//! 13,312 bytes below the method's own frame for P-256, P-384, and P-521.
//! The wipe writes all of that region, so it sets the least free stack a
//! caller needs. On thumbv7em that is 8400, 9936, and 13,520 bytes: the
//! wipe's frame, 8208, 9744, and 13,328 bytes with the registers it saves,
//! under the largest method frame, the 192 bytes of `PrivateKey::from_bytes`
//! and `PrivateKey::generate`. The computation itself takes at most 4980,
//! 6292, and 10,468 bytes: deterministic signing for P-256 and P-384, ECDH
//! for P-521. A task stack of 16,384 bytes leaves 2864 bytes for the
//! caller's own frames on P-521; one of 8192 bytes is too small for any
//! curve. A stack that is too small faults on a target with a guard region
//! and overwrites memory on one without.
//!
//! These are static bounds of the release build from
//! `scripts/stack-bound.py`, which adds frame sizes along the call graph of
//! the compiled code of oxi-ssl-pkey and the crates it uses. They leave out
//! the compiler's memory-copy helpers, the allocator, and code reached only
//! by a panic. Key generation and random-nonce signing also call the
//! generator's `fill_bytes` inside the wiped region, which the bound cannot
//! see through the `dyn` call, so its stack adds to theirs.

mod base_table;
mod curves;
mod der;
mod ecdsa;
mod keys;
mod p256;
mod point;
mod residue;
mod rfc6979;
mod safegcd;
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
