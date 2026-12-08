//! CMS (RFC 5652) and PKCS #7 v1.5 (RFC 2315) messages: read them from BER,
//! DER, and PEM and write them back byte for byte, build and verify
//! SignedData for every key type oxi-ssl signs with, post-quantum ones
//! included, and read the other content types.
//!
//! - [`ContentInfo`] owns the bytes it was read from and parses them into a
//!   [`Content`]: `data`, [`SignedData`], [`DigestedData`],
//!   [`EncryptedData`], [`EnvelopedData`], or another type kept as read.
//!   BER is read as OpenSSL reads it, with indefinite lengths and
//!   constructed OCTET STRINGs, within [`Limits`].
//! - [`SignedDataBuilder`] signs content with one or more [`Signer`]s: RSA
//!   (PKCS #1 v1.5 and PSS), ECDSA, Ed25519, Ed448, ML-DSA, and SLH-DSA,
//!   each with OpenSSL 4.1.1's default digest, signed attributes or none,
//!   by issuer and serial number or subject key identifier, attached or
//!   detached, and writes what `openssl cms -sign` writes.
//!   [`ContentInfo::certificates_only`] writes the certs-only form.
//! - [`SignedData::verify`] checks a message as `openssl cms -verify` does,
//!   path validation through oxi-ssl-x509 included, and fails with the
//!   outcome OpenSSL reports ([`Error::reason`]);
//!   [`SignedData::verify_each`] checks each signer on its own
//!   (`-verify_partial`).
//! - [`SignedData::resign`] adds a signer to a signed message (`-resign`),
//!   [`SignedDataBuilder::message_digest`] signs a digest given in place of
//!   the content (`-digest`), and [`ReceiptRequest`], [`SignedData::receipt`]
//!   and [`SignedData::check_receipt`] request, sign and check signed
//!   receipts (RFC 2634).
//!
//! PKCS #7 v1.5's SignedData, EnvelopedData, and certs-only messages, as
//! `openssl smime`, `pkcs7`, and `crl2pkcs7` write them, read as the
//! same types: PKCS #7 is the subset of CMS those commands use.
//!
//! Part of the oxi-ssl workspace. Core crates are `no_std` + `alloc`;
//! the default `std` feature enables std-only conveniences.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod algorithm;
mod attribute;
mod ber;
mod cipher;
mod content_info;
mod decrypt;
mod encrypt;
mod enveloped;
mod error;
mod kek;
mod limits;
pub mod oid;
mod print;
mod receipt;
mod recipient;
mod sign;
mod signed_data;
#[cfg(test)]
mod tests;
mod verify;

pub use algorithm::{AlgorithmIdentifier, PssSalt, PssSettings, RsaPadding, default_digest};
pub use attribute::{AlgorithmProtection, Attribute, Attributes, EssCertId, SigningCertificate};
pub use cipher::{ContentCipher, KeyWrap};
pub use content_info::{CMS_PEM_LABEL, Content, ContentInfo, PKCS7_PEM_LABEL};
pub use decrypt::{DecryptOptions, DecryptionKey};
pub use encrypt::{EnvelopedDataBuilder, EnvelopedDataStream, Recipient};
pub use enveloped::{
    AuthEnvelopedData, DigestedData, EncryptedContentInfo, EncryptedData, EnvelopedData,
    OriginatorInfo,
};
pub use error::{ContentFailure, Error};
pub use kek::{AgreementKdf, KeyTransportPadding};
pub use limits::Limits;
pub use print::{ITEMS, print_item};
pub use receipt::{Receipt, ReceiptRequest, ReceiptsFrom, message_signature_digest_attribute};
pub use recipient::{
    KekRecipientInfo, KemRecipientInfo, KeyAgreeRecipientInfo, KeyTransRecipientInfo, Originator,
    PasswordRecipientInfo, RecipientEncryptedKey, RecipientInfo,
};
pub use sign::{SignedDataBuilder, SignedDataStream, Signer};
pub use signed_data::{
    CertificateChoice, CertificateIdentifier, EncapsulatedContentInfo, RevocationInfoChoice,
    SignedData, SignerInfo,
};
pub use verify::{PartialVerification, SignerVerification, Step, Verified, VerifyOptions};
