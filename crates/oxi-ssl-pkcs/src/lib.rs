//! Key files: PKCS#8 private keys, plain and encrypted, and
//! SubjectPublicKeyInfo public keys, in DER and PEM, read and written byte
//! for byte the way OpenSSL 4.1 does, the traditional forms of EC and RSA
//! keys, SEC1 and PKCS#1, and Diffie-Hellman parameters, PKCS #3's and
//! X9.42's ([`DhParameters`]).
//!
//! Two layers:
//!
//! - The containers [`AlgorithmIdentifier`], [`SubjectPublicKeyInfo`],
//!   [`PrivateKeyInfo`], and [`EncryptedPrivateKeyInfo`] parse DER without
//!   copying and write it back.
//! - The typed keys [`PrivateKey`] and [`PublicKey`] hold a key of any
//!   algorithm in [`KeyAlgorithm`], and convert to and from the containers,
//!   DER, and PEM. Every buffer that holds an encoded private key is
//!   zeroized on drop.
//!
//! ML-KEM and ML-DSA private keys come in six forms, [`MlKeyFormat`].
//! [`DecodeOptions`] and [`EncodeOptions`] choose among them the way
//! OpenSSL's `input_formats`, `prefer_seed`, `output_formats`, and
//! `retain_seed` parameters do. By default a key that knows its seed is
//! written as `seed-priv` and any other as `priv-only`.
//!
//! An ML-KEM key read from its expanded form, without its seed, must pass a
//! pairwise test whose message is drawn fresh from an
//! [`oxi_ssl_rand::Rng`], as OpenSSL's import does by default. The `_with`
//! readers take the generator; with `std`, `from_der`, `from_pem`, and
//! `from_pkcs8` use [`oxi_ssl_rand::SystemRng`].
//!
//! Encrypted keys use PBES2 with PBKDF2 and AES-CBC ([`Pbes2Parameters`]),
//! written by default as OpenSSL 4.1 writes them: HMAC-SHA-256, 2,048
//! iterations, a 16-byte salt, and AES-256-CBC ([`EncryptOptions`]).
//!
//! [`pkcs12`] reads and writes PKCS #12 files, a key with its certificates
//! under a password, as OpenSSL 4.1 does.
//!
//! Part of the oxi-ssl workspace. Core crates are `no_std` + `alloc`;
//! the default `std` feature enables std-only conveniences.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod algorithm;
mod dh_der;
mod ec_der;
mod encrypted;
mod error;
mod key;
mod ml;
mod ms_blob;
pub mod pkcs12;
mod pkcs8;
mod rsa_der;
mod spki;
#[cfg(test)]
mod timing;
mod traditional;

pub use algorithm::{AlgorithmIdentifier, KeyAlgorithm};
pub use dh_der::{DhParameters, DhValue, Pkcs3, X942};
pub use ec_der::{EcParameters, PointFormat};
pub use encrypted::{
    EncryptOptions, EncryptedPrivateKeyInfo, Pbes2Cipher, Pbes2Parameters, Pbkdf2Prf,
    ScryptParameters,
};
pub use error::Error;
pub use key::{PrivateKey, PublicKey};
pub use ml::{DecodeOptions, EncodeOptions, MlKeyFormat};
pub use pkcs8::PrivateKeyInfo;
pub use rsa_der::RsaPssParameters;
pub use spki::SubjectPublicKeyInfo;
pub use traditional::PemCipher;
