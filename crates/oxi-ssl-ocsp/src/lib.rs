//! OCSP (RFC 6960): requests and responses read from BER and DER and
//! written back byte for byte, built and signed with every key type
//! oxi-ssl signs with, post-quantum ones included, verified as `openssl
//! ocsp` 4.1.1 verifies them, and turned into a typed status.
//!
//! - [`CertId`] names a certificate by its issuer's name and key hashes
//!   and its serial number, under SHA-1 (OpenSSL's default), SHA-256, or
//!   another SHA-2 or SHA-3 digest, and matches as 4.1.1 matches.
//! - [`OcspRequest`] and [`RequestBuilder`] read, build, and sign
//!   requests, the nonce (RFC 8954) among their extensions.
//! - [`OcspResponse`] holds a status and, when `successful`, a
//!   [`BasicResponse`]: the responder ID, producedAt, one
//!   [`SingleResponse`] per certificate with its [`CertStatus`] and
//!   thisUpdate and nextUpdate, the extensions, the signature, and the
//!   certificates. [`BasicResponseBuilder`] signs one with RSA (PKCS #1
//!   v1.5 and PSS), ECDSA, Ed25519, Ed448, ML-DSA, or SLH-DSA, under
//!   4.1.1's default algorithms ([`default_signature_algorithm`]), and
//!   [`Responder`] answers a request from a [`StatusSource`] as `openssl
//!   ocsp -index` does.
//! - [`BasicResponse::verify`] checks the signature, the responder's
//!   path through oxi-ssl-x509, and its authority to answer (the CA
//!   itself, a responder the CA delegated to with id-kp-OCSPSigning, or a
//!   root trusted for OCSP signing), honoring id-pkix-ocsp-nocheck, and
//!   fails with the outcome OpenSSL reports ([`Error::reason`]).
//! - Only a [`Verified`] response gives a [`Status`], and only for a
//!   SingleResponse whose thisUpdate and nextUpdate fit the
//!   [`StatusCheck`]'s window, so an unknown, missing, or stale status
//!   never reads as good. [`check_nonce`] compares the nonces.
//! - [`print_request`] and [`print_response`] write the `-req_text` and
//!   `-resp_text` forms.
//!
//! Every reader takes [`Limits`]. Nothing here reads a clock.
//!
//! Part of the oxi-ssl workspace. Core crates are `no_std` + `alloc`;
//! the default `std` feature enables std-only conveniences.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod ber;
mod cert_id;
mod error;
mod ext;
mod limits;
pub mod oid;
mod print;
mod request;
mod responder;
mod response;
mod signature;
mod time;
mod verify;

pub use cert_id::{CertId, key_hash};
pub use error::Error;
pub use ext::nonce_extension;
pub use limits::Limits;
pub use print::{print_request, print_response};
pub use request::{OcspRequest, Request, RequestBuilder, RequestSignature};
pub use responder::{BasicResponseBuilder, Responder, StatusSource};
pub use response::{
    BasicResponse, CertStatus, OcspResponse, ResponderId, ResponseBytes, ResponseStatus,
    RevocationReason, SingleResponse,
};
pub use signature::default_signature_algorithm;
pub use verify::{
    NonceCheck, Status, StatusCheck, Verified, VerifyOptions, check_nonce, ocsp_signing_anchors,
};
