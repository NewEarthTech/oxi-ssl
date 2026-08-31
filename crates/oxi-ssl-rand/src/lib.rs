//! DRBG and OS entropy seam (OpenSSL RAND parity).
//!
//! The DRBG is implemented in-tree; raw entropy will come from `getrandom`
//! behind a trait seam (see ADR 0004). No entropy source is wired yet.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
