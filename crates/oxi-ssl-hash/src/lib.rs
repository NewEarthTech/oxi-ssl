//! Message digests: SHA-1, SHA-2 (FIPS 180-4), SHA-3 and SHAKE (FIPS 202),
//! cSHAKE (NIST SP 800-185), the original Keccak, MD5 (RFC 1321),
//! RIPEMD-160, BLAKE2 (RFC 7693), and ML-DSA's external μ (FIPS 204);
//! HMAC (FIPS 198-1), KMAC (NIST SP 800-185), the BLAKE2 MACs, and SipHash;
//! and the key derivation functions OpenSSL's default provider offers:
//! HKDF, PBKDF2, scrypt, Argon2, SSKDF, the X9.63 and X9.42 KDFs, the TLS
//! 1.0 to 1.2 PRF, TLS 1.3's derivations, KBKDF over HMAC, CMAC, and KMAC,
//! SSHKDF, the IKEv2, SNMP, SRTP, and Kerberos 5 KDFs, HMAC_DRBG, and
//! `EVP_BytesToKey`. PKCS #12's KDF is `oxi_ssl_pkcs::pkcs12::derive_key`.
//!
//! Each hash function is a type that implements [`Digest`], or [`Xof`] for
//! SHAKE, so callers that know their algorithm at compile time get a
//! fixed-size output array. [`Hasher`] picks the algorithm at run time from
//! an [`Algorithm`], which [`Algorithm::from_name`] parses from the names
//! OpenSSL accepts.
//!
//! Every state finishes in place: [`Digest::finalize_into`] writes the
//! digest where the caller keeps it, [`Xof::reader`] squeezes from the state
//! it borrows, and [`Hmac::set_key`] keys an HMAC where it lives. None of
//! them moves a state, so no copy of the input, the key, or a chaining value
//! is left on the stack, and every state wipes itself when it finishes and
//! when it is dropped.
//!
//! Part of the oxi-ssl workspace. Core crates are `no_std` + `alloc`;
//! the default `std` feature enables std-only conveniences.
//!
//! # Examples
//!
//! ```
//! use oxi_ssl_hash::{Digest, Sha3_256, Shake128, Xof, XofReader};
//!
//! let mut sha3 = Sha3_256::default();
//! sha3.update(b"abc");
//! let mut digest = [0u8; 32];
//! sha3.finalize_into(&mut digest);
//! assert_eq!(digest[..4], [0x3a, 0x98, 0x5d, 0xa7]);
//!
//! let mut shake = Shake128::default();
//! shake.update(b"abc");
//! let mut out = [0u8; 4];
//! shake.reader().read(&mut out);
//! assert_eq!(out, [0x58, 0x81, 0x09, 0x2d]);
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod algorithm;
pub mod argon2;
mod blake2;
mod block;
pub mod bytes_to_key;
mod counter;
pub mod cshake;
pub mod hkdf;
mod hmac;
pub mod hmac_drbg;
pub mod ikev2kdf;
pub mod kbkdf;
mod keccak;
pub mod kmac;
pub mod krb5kdf;
mod md5;
pub mod ml_dsa_mu;
pub mod pbkdf2;
mod registry;
mod ripemd160;
pub mod scrypt;
mod sha1;
mod sha2;
pub mod sha256;
mod sha3;
mod siphash;
pub mod snmpkdf;
pub mod srtpkdf;
pub mod sshkdf;
pub mod sskdf;
mod stack;
pub mod tls13_kdf;
pub mod tls1_prf;
pub mod x942kdf;
pub mod x963kdf;

use zeroize::Zeroize;

pub use algorithm::{Algorithm, Error, Hasher};
pub use blake2::{Blake2b, Blake2b512, Blake2bMac, Blake2s, Blake2s256, Blake2sMac};
pub use cshake::{CShake128, CShake256};
pub use hmac::Hmac;
pub use keccak::keccak_f1600;
pub use kmac::{Kmac128, Kmac256};
pub use md5::{Md5, Md5Sha1};
pub use ml_dsa_mu::MlDsaMu;
pub use registry::{Kdf, Mac, MessageDigest};
pub use ripemd160::Ripemd160;
pub use sha1::Sha1;
pub use sha2::{Sha224, Sha256, Sha256_192, Sha384, Sha512, Sha512_224, Sha512_256};
pub use sha3::{
    Keccak224, Keccak256, Keccak384, Keccak512, KeccakKmac128, KeccakKmac256, Sha3_224, Sha3_256,
    Sha3_384, Sha3_512, Shake128, Shake256,
};
pub use siphash::SipHash;

/// A fixed-output hash function.
///
/// [`Default`] gives a fresh state. Feed it with [`update`](Digest::update)
/// any number of times, then [`finalize_into`](Digest::finalize_into) it,
/// which leaves a fresh state behind.
pub trait Digest: Clone + Default {
    /// Output length in bytes.
    const OUTPUT_LEN: usize;
    /// Input block length in bytes (HMAC uses it).
    const BLOCK_LEN: usize;
    /// The digest, a `[u8; OUTPUT_LEN]`.
    type Output: AsRef<[u8]> + AsMut<[u8]> + Eq + core::fmt::Debug + Zeroize;
    /// An output of zero bytes, `[0; OUTPUT_LEN]`, to write a digest into.
    const ZEROED_OUTPUT: Self::Output;

    /// Feeds message bytes.
    ///
    /// SHA-1, SHA-224, SHA-256, MD5, and RIPEMD-160 count the message
    /// length in bits modulo 2^64, and the SHA-512 family modulo 2^128: FIPS
    /// 180-4 allows no longer message, and longer input wraps the count
    /// without an error. BLAKE2b counts bytes modulo 2^128 and BLAKE2s
    /// modulo 2^64. SHA-3 and Keccak have no length limit.
    fn update(&mut self, data: &[u8]);

    /// Pads the message, writes the digest into `out`, and resets this
    /// state to [`Default`], wiping everything it absorbed.
    fn finalize_into(&mut self, out: &mut Self::Output);

    /// The digest of `data` in one call.
    ///
    /// The state is wiped in place, but the digest is returned by value, so
    /// copies of it may stay on the stack: write a secret digest with
    /// [`finalize_into`](Digest::finalize_into) where it is kept.
    fn digest(data: &[u8]) -> Self::Output {
        let mut state = Self::default();
        state.update(data);
        let mut out = Self::ZEROED_OUTPUT;
        state.finalize_into(&mut out);
        out
    }
}

/// An extendable-output function.
///
/// [`Default`] gives a fresh state. Feed it with [`update`](Xof::update),
/// then read the output through [`reader`](Xof::reader).
pub trait Xof: Clone + Default {
    /// Feeds message bytes.
    fn update(&mut self, data: &[u8]);

    /// Pads the message in place and returns a reader over the output
    /// stream. The reader borrows this state and squeezes from it; dropping
    /// the reader wipes the state and resets it for a new message: to
    /// [`Default`], or for cSHAKE to the function name and customization
    /// string it was made with.
    fn reader(&mut self) -> impl XofReader;
}

/// Squeezes XOF output. Successive reads continue one output stream, so
/// read(a) then read(b) equals one read of a.len() + b.len() bytes.
pub trait XofReader {
    /// Fills `out` with the next `out.len()` bytes of output.
    fn read(&mut self, out: &mut [u8]);
}
