//! ASN.1 DER reader and writer (ITU-T X.680 and X.690).
//!
//! [`Reader`] parses DER without copying and enforces the DER rules of X.690
//! sections 10 and 11: definite lengths in their shortest form, minimal
//! identifier, INTEGER, and OBJECT IDENTIFIER encodings, BOOLEAN as 0x00 or
//! 0xFF only, zero BIT STRING padding, and times to the second in UTC. It
//! never panics on input and bounds how deep constructed elements nest.
//! [`Writer`] builds DER and fills in every length itself. [`ber_to_der`]
//! rewrites BER as DER, for the formats that make a receiver accept BER.
//!
//! Each primitive type is a Rust type that implements [`Primitive`]: `bool`,
//! `u64`, [`Integer`], [`BitString`], [`OctetString`], [`Null`],
//! [`ObjectIdentifier`], [`Utf8String`], [`PrintableString`], [`Ia5String`],
//! [`UtcTime`], and [`GeneralizedTime`].
//!
//! Part of the oxi-ssl workspace. Core crates are `no_std` + `alloc`;
//! the default `std` feature enables std-only conveniences.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod ber;
mod bit_string;
mod error;
mod integer;
mod oid;
mod primitive;
mod reader;
mod string;
mod tag;
mod time;
mod writer;

pub use ber::{ber_to_der, ber_to_der_prefix};
pub use bit_string::BitString;
pub use error::Error;
pub use integer::Integer;
pub use oid::ObjectIdentifier;
pub use primitive::{Null, OctetString, Primitive};
pub use reader::{Element, Reader};
pub use string::{Ia5String, PrintableString, Utf8String};
pub use tag::{Class, Tag};
pub use time::{DateTime, GeneralizedTime, UtcTime};
pub use writer::Writer;
