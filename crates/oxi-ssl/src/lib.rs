//! oxi-ssl: a from-spec, safe-Rust rewrite of OpenSSL.
//!
//! This facade re-exports the workspace crates. The OpenSSL release line
//! this release replaces is [`PARITY_TARGET`]; docs/PARITY.md says what
//! parity covers, and docs/adr/ holds the versioning scheme (ADR 0002).

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// The version of this crate, which every oxi-ssl crate shares (ADR 0002).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The OpenSSL release line this release of oxi-ssl replaces, as
/// `major.minor`.
///
/// It is declared apart from [`VERSION`], which is oxi-ssl's own semver
/// (ADR 0002). The target is the newest OpenSSL release line (ADR 0005):
/// oxi-ssl matches that line's command-line behavior, file formats, and
/// wire protocol, but not its C API. The differential tests compare
/// oxi-ssl with an `openssl` binary of this line.
pub const PARITY_TARGET: &str = "4.1";

pub use oxi_ssl_asn1 as asn1;
pub use oxi_ssl_bignum as bignum;
pub use oxi_ssl_cms as cms;
pub use oxi_ssl_hash as hash;
pub use oxi_ssl_ocsp as ocsp;
pub use oxi_ssl_pem as pem;
pub use oxi_ssl_pkcs as pkcs;
pub use oxi_ssl_pkey as pkey;
pub use oxi_ssl_rand as rand;
pub use oxi_ssl_symm as symm;
#[cfg(feature = "std")]
pub use oxi_ssl_tls as tls;
pub use oxi_ssl_x509 as x509;
