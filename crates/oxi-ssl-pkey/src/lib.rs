//! Public-key algorithms: the post-quantum ML-KEM, ML-DSA, and SLH-DSA, and
//! RSA, the NIST curves, Ed25519, Ed448, X25519, X448, and finite-field DH.
//!
//! Part of the oxi-ssl workspace. Core crates are `no_std` + `alloc`;
//! the default `std` feature enables std-only conveniences.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod curve25519;
mod curve448;
pub mod dh;
pub mod ec;
pub mod ed25519;
pub mod ed448;
pub mod ml_dsa;
pub mod ml_kem;
mod reveal;
pub mod rsa;
pub mod slh_dsa;
mod stack;
#[cfg(test)]
mod timing;
pub mod x25519;
pub mod x448;
