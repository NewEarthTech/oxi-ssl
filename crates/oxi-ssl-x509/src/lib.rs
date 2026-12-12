//! X.509 certificates (RFC 5280): parse them from DER and PEM and write them
//! back byte for byte, check a certificate's signature against its issuer's
//! key, and build and sign new ones.
//!
//! - [`Certificate`] owns the DER it was read from and knows its
//!   TBSCertificate, signatureAlgorithm, and signatureValue by their places
//!   in those bytes, so a signature is always checked over the TBS as read.
//! - Signature algorithms form one registry, [`Algorithm`]: a table row per
//!   algorithm with its object identifier, its parameters rule, the key it
//!   needs, its digest, and how its signature bytes are laid out. An
//!   AlgorithmIdentifier parses into a [`SignatureAlgorithm`]; one the
//!   registry does not know parses as [`SignatureAlgorithm::Unknown`], so
//!   its certificate still reads and writes back, and only verification
//!   refuses it.
//! - The subjectPublicKeyInfo keeps its bytes and decodes through
//!   oxi-ssl-pkcs on demand, so a certificate whose key oxi-ssl cannot use
//!   yet still parses.
//! - [`Name`] holds the RDNSequence as typed attribute values,
//!   [`Extensions`] each extension's identifier, criticality, and value in
//!   order, and the [`ExtensionValue`] views decode the ones TLS and path
//!   validation need.
//! - [`CertificateBuilder`] encodes a version 3 TBSCertificate and signs it
//!   with an issuer [`PrivateKey`](oxi_ssl_pkcs::PrivateKey).
//!
//! - [`verify`] builds a path from a target certificate to a [`TrustStore`]
//!   through untrusted intermediates and validates it under RFC 5280
//!   section 6.1, with the RFC 9618 policy graph, name constraints, a
//!   [`Purpose`], RFC 9525 service identity, and a security level. A
//!   failure is a [`VerifyError`] that carries the depth and the number and
//!   text `openssl verify` prints.
//! - [`verify_report`] runs the same validation and gives every failure
//!   and every certificate that passed, in the order OpenSSL's verify
//!   callback sees them, going on past failures as `openssl verify` or
//!   `s_client` does ([`Continuation`]), with the chain's origins and the
//!   policy sets, for the commands to print.
//! - [`Name::print`] prints a name under any set of `-nameopt` flags
//!   ([`NameFlags`], [`NameOptions`]) as the commands do ([`NameContext`]).
//!
//! - [`CertificateRequest`] and [`CertificateRequestBuilder`] read, check,
//!   build and sign PKCS #10 requests, and [`CertificateBuilder::from_request`]
//!   issues a certificate from one.
//! - [`CertificateRevocationList`] and [`CrlBuilder`] read, check, build
//!   and sign CRLs, and [`verify`] checks revocation with them when
//!   [`VerifyOptions::crl_check`] asks.
//!
//! Part of the oxi-ssl workspace. Core crates are `no_std` + `alloc`;
//! the default `std` feature enables std-only conveniences.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod algorithm;
mod any;
mod certificate;
mod crl;
mod error;
mod extension;
mod general_name;
pub mod name;
mod request;
mod sign;
mod signed;
mod time;
mod verify;
mod views;

pub use algorithm::{
    Algorithm, ParametersRule, RsaPssParameters, SignatureAlgorithm, SignatureLayout,
};
pub use any::Any;
pub use certificate::{Certificate, PEM_LABEL, SerialNumber, Version};
pub use crl::{
    CRL_PEM_LABEL, CertificateIssuer, CertificateRevocationList, CrlBuilder, CrlDistributionPoints,
    CrlNumber, CrlReason, CrlScope, CrlVersion, DeltaCrlIndicator, DistributionPoint,
    DistributionPointName, FreshestCrl, InvalidityDate, IssuingDistributionPoint, ReasonFlags,
    RevokedCertificate,
};
pub use error::Error;
pub use extension::{Extension, ExtensionValue, Extensions};
pub use general_name::GeneralName;
pub use name::{
    AttributeTypeAndValue, AttributeValue, Name, NameContext, NameFlags, NameOptions,
    RelativeDistinguishedName,
};
pub use request::{
    CertificateRequest, CertificateRequestBuilder, REQUEST_PEM_LABEL, RequestAttribute,
};
pub use sign::{CertificateBuilder, CopyExtensions, Randomness};
pub use time::{Time, Validity};
#[cfg(feature = "std")]
pub use verify::HashedDirectory;
pub use verify::{
    ChainCertificate, Continuation, CrlCheck, DEFAULT_MAX_DEPTH, IpAddress, Lookups, NoRevocation,
    Origin, PolicySets, PossibleCa, Purpose, PurposeFit, ReferenceIdentity, Revocation,
    TrustSettings, TrustStore, ValidPolicy, VerifiedPath, VerifyError, VerifyErrorKind,
    VerifyEvent, VerifyOptions, VerifyReport, date_time_from_unix, subject_hash,
    unix_from_date_time, verify, verify_report, verify_report_with, verify_report_with_lookups,
    verify_with, verify_with_target_key,
};
pub use views::{
    AccessDescription, AuthorityInfoAccess, AuthorityKeyIdentifier, BasicConstraints,
    CertificatePolicies, ExtendedKeyUsage, GeneralSubtree, InhibitAnyPolicy, IssuerAltName,
    KeyUsage, NameConstraints, PolicyConstraints, PolicyInformation, PolicyMapping, PolicyMappings,
    PolicyQualifier, SubjectAltName, SubjectKeyIdentifier,
};

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    /// Hex text to bytes, for test inputs.
    pub(crate) fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text
            .bytes()
            .filter(u8::is_ascii_hexdigit)
            .map(|digit| match digit {
                b'0'..=b'9' => digit - b'0',
                b'a'..=b'f' => digit - b'a' + 10,
                _ => digit - b'A' + 10,
            })
            .collect();
        digits
            .chunks(2)
            .map(|pair| pair[0] << 4 | pair[1])
            .collect()
    }
}
