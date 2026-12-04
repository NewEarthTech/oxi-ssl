//! Public-key algorithms: the post-quantum ML-KEM, ML-DSA, and SLH-DSA, and
//! (to come) RSA, EC, Ed25519, Ed448, X25519, X448, and DH.
//!
//! Part of the oxi-ssl workspace. Core crates are `no_std` + `alloc`;
//! the default `std` feature enables std-only conveniences.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod ml_dsa;
pub mod ml_kem;
pub mod slh_dsa;
