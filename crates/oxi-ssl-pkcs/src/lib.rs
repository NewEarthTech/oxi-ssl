//! Key files: PKCS#8 private keys and SubjectPublicKeyInfo public keys, in
//! DER and PEM, read and written byte for byte the way OpenSSL 4.1 does.
//!
//! Two layers:
//!
//! - The containers [`AlgorithmIdentifier`], [`SubjectPublicKeyInfo`], and
//!   [`PrivateKeyInfo`] parse DER without copying and write it back.
//! - The typed keys [`PrivateKey`] and [`PublicKey`] hold a key of any
//!   algorithm in [`KeyAlgorithm`], and convert to and from the containers,
//!   DER, and PEM. Every buffer that holds an encoded private key is
//!   zeroized on drop.
//!
//! Part of the oxi-ssl workspace. Core crates are `no_std` + `alloc`;
//! the default `std` feature enables std-only conveniences.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod algorithm;
mod ec_der;
mod error;
mod key;
mod pkcs8;
mod spki;

pub use algorithm::{AlgorithmIdentifier, KeyAlgorithm};
pub use ec_der::PointFormat;
pub use error::Error;
pub use key::{PrivateKey, PublicKey};
pub use pkcs8::PrivateKeyInfo;
pub use spki::SubjectPublicKeyInfo;
