//! The checks OpenSSL 4.1.1 adds under `-x509_strict`, found by running
//! it on one certificate per defect (docs/research/cli-verify.md,
//! "`-x509_strict`"). Each holds a certificate of the path to a rule of
//! RFC 5280 that path validation does not otherwise check: its CA marks,
//! its names, its key identifiers and its two signature fields.
//!
//! The extension views refuse three of the defects outright: a
//! pathLenConstraint without cA, an empty subjectAltName, and an
//! authorityKeyIdentifier with an issuer or a serial number alone. Without
//! `x509_strict` such a certificate fails with error 41, as the library
//! rules (docs/research/x509-oracle.md); under it 4.1.1 names the defect,
//! so [`Marks`] reads those extensions leniently, and the defect is
//! reported in place of 41.

use alloc::vec::Vec;

use oxi_ssl_asn1::{Class, ObjectIdentifier, Reader, Tag};

use crate::verify::Facts;
use crate::verify::error::VerifyErrorKind;
use crate::{
    AuthorityKeyIdentifier, BasicConstraints, Extension, ExtensionValue, Extensions, KeyUsage,
    SubjectAltName, Version,
};

/// What the strict checks read of a certificate's extensions, where the
/// views would refuse it.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Marks {
    /// basicConstraints: whether it asserts cA, and whether it gives a
    /// pathLenConstraint.
    basic_constraints: Option<(bool, bool)>,
    /// subjectAltName: whether its first element is an empty SEQUENCE,
    /// whatever follows it, as 4.1.1 reads it.
    subject_alt_name: Option<bool>,
    /// authorityKeyIdentifier: whether it gives a key identifier, an
    /// issuer, and a serial number.
    authority_key_id: Option<[bool; 3]>,
}

impl Marks {
    pub(crate) fn read(extensions: &Extensions) -> Self {
        let value = |oid: &ObjectIdentifier| extensions.get(oid).map(Extension::value);
        Self {
            basic_constraints: value(&BasicConstraints::OID).and_then(basic_constraints),
            subject_alt_name: value(&SubjectAltName::OID)
                .map(|value| value.starts_with(&[0x30, 0x00])),
            authority_key_id: value(&AuthorityKeyIdentifier::OID).and_then(authority_key_id),
        }
    }

    /// Whether the authorityKeyIdentifier gives an issuer or a serial
    /// number without the other.
    pub(crate) fn unpaired_authority_key_id(&self) -> bool {
        self.authority_key_id
            .is_some_and(|[_, issuer, serial]| issuer != serial)
    }

    /// Whether the view of extension `oid` refuses a defect the strict
    /// checks report themselves.
    pub(crate) fn excuse(&self, oid: &ObjectIdentifier) -> bool {
        if *oid == BasicConstraints::OID {
            self.basic_constraints == Some((false, true))
        } else if *oid == SubjectAltName::OID {
            self.subject_alt_name == Some(true)
        } else if *oid == AuthorityKeyIdentifier::OID {
            self.unpaired_authority_key_id()
        } else {
            false
        }
    }
}

/// `SEQUENCE { cA BOOLEAN OPTIONAL, pathLenConstraint INTEGER OPTIONAL }`,
/// with a pathLenConstraint read whatever cA says.
fn basic_constraints(value: &[u8]) -> Option<(bool, bool)> {
    let mut fields = Reader::new(value).read_sequence().ok()?;
    let ca = fields.read_optional::<bool>().ok()?.unwrap_or(false);
    let path_length = fields.peek_tag().ok()? == Some(Tag::INTEGER);
    Some((ca, path_length))
}

/// Which of the three context-specific fields of an
/// authorityKeyIdentifier are present, whatever pairs them.
fn authority_key_id(value: &[u8]) -> Option<[bool; 3]> {
    let mut fields = Reader::new(value).read_sequence().ok()?;
    let mut present = [false; 3];
    while let Some(tag) = fields.peek_tag().ok()? {
        if tag.class() != Class::ContextSpecific {
            return None;
        }
        *present.get_mut(usize::try_from(tag.number()).ok()?)? = true;
        fields.read_element().ok()?;
    }
    Some(present)
}

/// Notes the strict failures of `facts`, in the order 4.1.1 reports them.
/// `top` says whether it ends the path, where 4.1.1 asks for no
/// authorityKeyIdentifier.
pub(crate) fn check(facts: &Facts<'_>, top: bool, mut note: impl FnMut(VerifyErrorKind)) {
    use VerifyErrorKind as K;
    let certificate = facts.certificate;
    let marks = &facts.marks;
    let (constrained, ca, path_length) = marks
        .basic_constraints
        .map_or((false, false, false), |(ca, length)| (true, ca, length));
    let usage = facts.key_usage;
    let allows = |bit: u16| usage.is_some_and(|usage| usage.contains(bit));
    let cert_sign = allows(KeyUsage::KEY_CERT_SIGN);
    if !constrained && cert_sign {
        note(K::InvalidCa);
    }
    if constrained && !ca && path_length {
        note(K::PathLengthWithoutCa);
    }
    if path_length && !cert_sign {
        note(K::PathLengthWithoutCertSign);
    }
    if cert_sign && !ca {
        note(K::CertSignWithoutCa);
    }
    if ca && usage.is_none() {
        note(K::CaWithoutKeyUsage);
    }
    if certificate.issuer().is_empty() {
        note(K::EmptyIssuerName);
    }
    if certificate.subject().is_empty()
        && (ca || allows(KeyUsage::CRL_SIGN) || marks.subject_alt_name.is_none())
    {
        note(K::EmptySubjectName);
    }
    if marks.subject_alt_name == Some(true) {
        note(K::EmptySubjectAltName);
    }
    if !certificate.signature_fields_agree() {
        note(K::SignatureFieldsDiffer);
    }
    let v3 = certificate.version() == Version::V3;
    match marks.authority_key_id {
        Some([_, issuer, serial]) if issuer != serial => note(K::UnpairedAuthorityKeyId),
        None | Some([false, false, false]) if v3 && !top && !facts.apparently_self_signed() => {
            note(K::MissingAuthorityKeyId);
        }
        _ => {}
    }
    if v3 && ca && facts.subject_key_id.as_ref().is_none_or(Vec::is_empty) {
        note(K::MissingSubjectKeyId);
    }
}
