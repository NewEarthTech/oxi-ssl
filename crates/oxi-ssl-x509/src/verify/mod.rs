//! Certificate path validation: building a path from a target certificate
//! to a trust anchor through a pool of untrusted intermediates, and
//! validating it under RFC 5280 section 6.1 with the RFC 9618 policy graph,
//! name constraints, a purpose, RFC 9525 service identity, and a security
//! level.
//!
//! [`verify`] is the entry point. Path building ([`builder`]) tries the
//! issuers each certificate's name and authority key identifier lead to,
//! trusted ones first, and hands each complete path to the validator
//! ([`validate`]), a state machine over the path from the anchor down. The
//! first path that validates wins; when none does, the first complete
//! path's failure is reported, or, with no complete path, why the first
//! descent stopped.

use alloc::vec::Vec;
use core::cell::OnceCell;

use oxi_ssl_asn1::{DateTime, ObjectIdentifier};
use oxi_ssl_pkcs::PublicKey;

use crate::{
    AuthorityKeyIdentifier, BasicConstraints, Certificate, CertificatePolicies, Error,
    ExtendedKeyUsage, Extension, ExtensionValue, Extensions, GeneralName, InhibitAnyPolicy,
    KeyUsage, NameConstraints, PolicyConstraints, PolicyMappings, SubjectAltName,
    SubjectKeyIdentifier,
};

mod builder;
mod constraints;
mod error;
mod identity;
mod level;
mod names;
mod policy;
mod purpose;
mod store;
mod time;
mod validate;

pub use error::{VerifyError, VerifyErrorKind};
pub use identity::{IpAddress, ReferenceIdentity};
pub use names::subject_hash;
pub use purpose::Purpose;
pub use store::TrustStore;
pub use time::date_time_from_unix;

/// `openssl verify`'s default limit on intermediates.
pub const DEFAULT_MAX_DEPTH: usize = 100;

/// The inputs of a verification other than the certificates.
///
/// ```
/// use oxi_ssl_asn1::DateTime;
/// use oxi_ssl_x509::{Purpose, ReferenceIdentity, VerifyOptions};
///
/// let mut options = VerifyOptions::new(DateTime::new(2026, 6, 1, 0, 0, 0)?);
/// options.purpose = Some(Purpose::SslServer);
/// options.identities.push(ReferenceIdentity::dns("www.example.com")?);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifyOptions {
    /// The validation time, which validity periods are checked against.
    /// The caller supplies it; nothing here reads a clock.
    pub time: DateTime,
    /// The purpose the target must suit, or `None` for no purpose checks,
    /// as `openssl verify` without `-purpose`.
    pub purpose: Option<Purpose>,
    /// Whether any certificate in the trust store ends a path, not only a
    /// self-signed one (`-partial_chain`).
    pub partial_chain: bool,
    /// The most intermediates a path may have (`-verify_depth`); the
    /// target and the trust anchor do not count.
    pub max_depth: usize,
    /// The user-initial-policy-set (`-policy`); empty means anyPolicy.
    pub initial_policies: Vec<ObjectIdentifier>,
    /// initial-explicit-policy (`-explicit_policy`).
    pub explicit_policy: bool,
    /// initial-policy-mapping-inhibit (`-inhibit_map`).
    pub inhibit_policy_mapping: bool,
    /// initial-any-policy-inhibit (`-inhibit_any`).
    pub inhibit_any_policy: bool,
    /// The identities the target must present, each one
    /// (`-verify_hostname`, `-verify_ip`, `-verify_email`).
    pub identities: Vec<ReferenceIdentity>,
    /// The security level (`-auth_level`), or `None` for no key-size and
    /// digest checks, as `openssl verify` without `-auth_level`.
    pub security_level: Option<u8>,
    /// Whether the trust anchor's own signature is checked when it is
    /// self-signed (`-check_ss_sig`).
    pub check_self_signature: bool,
    /// Whether critical extensions oxi-ssl does not process are let pass
    /// (`-ignore_critical`), against RFC 5280 section 4.2.
    pub ignore_critical: bool,
}

impl VerifyOptions {
    /// The defaults of `openssl verify` at `time`: no purpose, no partial
    /// chains, 100 intermediates, anyPolicy with no policy flags, no
    /// identity, and no security level.
    pub fn new(time: DateTime) -> Self {
        Self {
            time,
            purpose: None,
            partial_chain: false,
            max_depth: DEFAULT_MAX_DEPTH,
            initial_policies: Vec::new(),
            explicit_policy: false,
            inhibit_policy_mapping: false,
            inhibit_any_policy: false,
            identities: Vec::new(),
            security_level: None,
            check_self_signature: false,
            ignore_critical: false,
        }
    }
}

/// A revocation check for each certificate of a path, which CRLs and OCSP
/// supply. The default, [`NoRevocation`], checks nothing.
pub trait Revocation {
    /// Checks the certificate at `depth` of `path` (the target at depth 0,
    /// each certificate's issuer at the next depth, the trust anchor last).
    ///
    /// # Errors
    ///
    /// The verification error to report for the certificate.
    fn check(&self, path: &[&Certificate], depth: usize, time: DateTime)
    -> Result<(), VerifyError>;
}

/// No revocation checking.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoRevocation;

impl Revocation for NoRevocation {
    fn check(&self, _: &[&Certificate], _: usize, _: DateTime) -> Result<(), VerifyError> {
        Ok(())
    }
}

/// A path that validated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPath {
    certificates: Vec<Certificate>,
    policies: Vec<ObjectIdentifier>,
}

impl VerifiedPath {
    /// The path, the target first and the trust anchor last.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// The trust anchor the path ends in.
    pub fn anchor(&self) -> Option<&Certificate> {
        self.certificates.last()
    }

    /// The user_constrained_policy_set (RFC 9618 section 5.5): the policies
    /// valid for the path among those the caller asked for, anyPolicy
    /// included when it is one. Empty when no policy is valid, which fails
    /// only under an explicit-policy requirement.
    pub fn policies(&self) -> &[ObjectIdentifier] {
        &self.policies
    }
}

/// Verifies `target`: builds a path to a trust anchor in `store` through
/// `intermediates` and validates it under `options`.
///
/// # Errors
///
/// The [`VerifyError`] of the first complete path tried, or, when no path
/// reaches a trust anchor, why the search stopped:
/// [`VerifyErrorKind::UnableToGetIssuerCertLocally`],
/// [`VerifyErrorKind::DepthZeroSelfSignedCert`],
/// [`VerifyErrorKind::SelfSignedCertInChain`],
/// [`VerifyErrorKind::UnableToGetIssuerCert`], or
/// [`VerifyErrorKind::CertChainTooLong`].
pub fn verify(
    target: &Certificate,
    intermediates: &[Certificate],
    store: &TrustStore,
    options: &VerifyOptions,
) -> Result<VerifiedPath, VerifyError> {
    verify_with(target, intermediates, store, options, &NoRevocation)
}

/// [`verify`] with a revocation check.
///
/// # Errors
///
/// The errors of [`verify`], and those `revocation` returns.
pub fn verify_with(
    target: &Certificate,
    intermediates: &[Certificate],
    store: &TrustStore,
    options: &VerifyOptions,
    revocation: &dyn Revocation,
) -> Result<VerifiedPath, VerifyError> {
    let mut builder = builder::Builder::new(target, intermediates, store, options);
    let mut first_failure: Option<VerifyError> = None;
    let mut verified: Option<VerifiedPath> = None;
    let dead_end = builder.search(&mut |complete| {
        let facts: Vec<&Facts<'_>> = complete
            .path
            .iter()
            .filter_map(|&index| complete.nodes.get(index))
            .collect();
        match validate::validate(&facts, complete.checked, options, revocation) {
            Ok(policies) => {
                verified = Some(VerifiedPath {
                    certificates: facts.iter().map(|f| f.certificate.clone()).collect(),
                    policies,
                });
                true
            }
            Err(error) => {
                first_failure.get_or_insert(error);
                false
            }
        }
    });
    if let Some(path) = verified {
        return Ok(path);
    }
    Err(first_failure.or(dead_end).unwrap_or(VerifyError::new(
        VerifyErrorKind::UnableToGetIssuerCertLocally,
        0,
    )))
}

/// The extensions oxi-ssl processes when they are critical. Others marked
/// critical fail the certificate (RFC 5280 section 4.2), the key
/// identifiers, alternative issuer names and access descriptions included,
/// which RFC 5280 never lets a CA mark critical, as OpenSSL 4.1.1 does
/// (docs/research/x509-oracle.md).
const HANDLED: [ObjectIdentifier; 11] = [
    BasicConstraints::OID,
    KeyUsage::OID,
    ExtendedKeyUsage::OID,
    SubjectAltName::OID,
    NameConstraints::OID,
    CertificatePolicies::OID,
    PolicyMappings::OID,
    PolicyConstraints::OID,
    InhibitAnyPolicy::OID,
    NETSCAPE_CERT_TYPE,
    CRL_DISTRIBUTION_POINTS,
];

/// cRLDistributionPoints (RFC 5280 section 4.2.1.13), which revocation
/// checking reads; OpenSSL handles it critical too.
const CRL_DISTRIBUTION_POINTS: ObjectIdentifier = ObjectIdentifier::from_dotted("2.5.29.31");

/// Netscape's certificate type, which OpenSSL's purposes read.
const NETSCAPE_CERT_TYPE: ObjectIdentifier = ObjectIdentifier::from_dotted("2.16.840.1.113730.1.1");

/// What validation needs from a certificate, decoded once.
#[derive(Debug)]
pub(crate) struct Facts<'a> {
    pub(crate) certificate: &'a Certificate,
    pub(crate) subject: Vec<u8>,
    pub(crate) issuer: Vec<u8>,
    pub(crate) trusted: bool,
    pub(crate) basic_constraints: Option<BasicConstraints>,
    pub(crate) key_usage: Option<KeyUsage>,
    pub(crate) key_usage_critical: bool,
    pub(crate) extended_key_usage: Option<ExtendedKeyUsage>,
    pub(crate) extended_key_usage_critical: bool,
    pub(crate) subject_alt_name: Option<SubjectAltName>,
    pub(crate) name_constraints: Option<NameConstraints>,
    pub(crate) policies: Option<CertificatePolicies>,
    pub(crate) policy_mappings: Option<PolicyMappings>,
    pub(crate) policy_constraints: Option<PolicyConstraints>,
    pub(crate) inhibit_any_policy: Option<InhibitAnyPolicy>,
    pub(crate) subject_key_id: Option<Vec<u8>>,
    pub(crate) authority_key_id: Option<AuthorityKeyIdentifier>,
    /// The first known extension that does not decode, as the error kind to
    /// report.
    pub(crate) invalid: Option<VerifyErrorKind>,
    pub(crate) unhandled_critical: bool,
    /// The first octet of a Netscape certificate type extension, whose bits
    /// from the top are SSL client, SSL server, S/MIME, object signing, a
    /// reserved bit, SSL CA, S/MIME CA, and object-signing CA.
    pub(crate) netscape_cert_type: Option<u8>,
    key: OnceCell<Result<PublicKey, Error>>,
}

impl<'a> Facts<'a> {
    pub(crate) fn new(certificate: &'a Certificate, trusted: bool, subject: Vec<u8>) -> Self {
        let extensions = certificate.extensions();
        let mut invalid = None;
        let plain = VerifyErrorKind::InvalidExtension;
        let policy = VerifyErrorKind::InvalidPolicyExtension;
        let basic_constraints = decoded(extensions, plain, &mut invalid);
        let key_usage = decoded(extensions, plain, &mut invalid);
        let extended_key_usage = decoded(extensions, plain, &mut invalid);
        let subject_alt_name = decoded(extensions, plain, &mut invalid);
        let name_constraints = match extensions.find::<NameConstraints>() {
            Ok(value) => value,
            Err(Error::SubtreeDistance) => {
                invalid.get_or_insert(VerifyErrorKind::SubtreeMinMax);
                None
            }
            Err(_) => {
                invalid.get_or_insert(plain);
                None
            }
        };
        let subject_key_id: Option<SubjectKeyIdentifier> = decoded(extensions, plain, &mut invalid);
        let authority_key_id = decoded(extensions, plain, &mut invalid);
        let policies = decoded(extensions, policy, &mut invalid);
        let policy_mappings = decoded(extensions, policy, &mut invalid);
        let policy_constraints = decoded(extensions, policy, &mut invalid);
        let inhibit_any_policy = decoded(extensions, policy, &mut invalid);
        let critical =
            |oid: &ObjectIdentifier| extensions.get(oid).is_some_and(Extension::critical);
        let unhandled_critical = extensions
            .iter()
            .any(|extension| extension.critical() && !HANDLED.contains(extension.oid()));
        if let Some(usage) = key_usage
            && !key_usage_fits_key(usage, certificate.subject_public_key_info())
        {
            invalid.get_or_insert(VerifyErrorKind::InvalidExtension);
        }
        Self {
            certificate,
            issuer: names::canonical(certificate.issuer()),
            subject,
            trusted,
            basic_constraints,
            key_usage,
            key_usage_critical: critical(&KeyUsage::OID),
            extended_key_usage,
            extended_key_usage_critical: critical(&ExtendedKeyUsage::OID),
            subject_alt_name,
            name_constraints,
            policies,
            policy_mappings,
            policy_constraints,
            inhibit_any_policy,
            subject_key_id: subject_key_id.map(|skid| skid.0),
            authority_key_id,
            invalid,
            unhandled_critical,
            netscape_cert_type: netscape_cert_type(extensions, &mut invalid),
            key: OnceCell::new(),
        }
    }

    /// Subject and issuer names match (RFC 5280 section 6.1).
    pub(crate) fn self_issued(&self) -> bool {
        self.subject == self.issuer
    }

    /// Self-issued, and the authority key identifier, where present, names
    /// this certificate: openssl-verification-options(1)'s "apparently
    /// self-signed", checked without the signature.
    pub(crate) fn apparently_self_signed(&self) -> bool {
        self.self_issued() && self.authority_key_id_names(self)
    }

    /// Whether this certificate's authority key identifier allows `issuer`:
    /// each field present in both agrees with the issuer's subject key
    /// identifier, serial number, and issuer name.
    pub(crate) fn authority_key_id_names(&self, issuer: &Facts<'_>) -> bool {
        let Some(akid) = &self.authority_key_id else {
            return true;
        };
        if let (Some(key_id), Some(skid)) = (&akid.key_identifier, &issuer.subject_key_id)
            && key_id != skid
        {
            return false;
        }
        if let Some(serial) = &akid.authority_cert_serial_number
            && serial != issuer.certificate.serial_number()
        {
            return false;
        }
        if let Some(names) = &akid.authority_cert_issuer
            && let Some(GeneralName::DirectoryName(name)) = names
                .iter()
                .find(|name| matches!(name, GeneralName::DirectoryName(_)))
            && names::canonical(name) != issuer.issuer
        {
            return false;
        }
        true
    }

    /// The subject's public key, decoded on first use.
    pub(crate) fn public_key(&self) -> Result<&PublicKey, Error> {
        self.key
            .get_or_init(|| self.certificate.public_key())
            .as_ref()
            .map_err(|err| *err)
    }

    /// Whether `time` is inside the validity period.
    pub(crate) fn valid_at(&self, time: DateTime) -> bool {
        let validity = self.certificate.validity();
        validity.not_before.date_time() <= time && time <= validity.not_after.date_time()
    }
}

/// The extension of kind `T`, or `None`, noting `kind` in `invalid` when it
/// does not decode.
fn decoded<T: ExtensionValue>(
    extensions: &Extensions,
    kind: VerifyErrorKind,
    invalid: &mut Option<VerifyErrorKind>,
) -> Option<T> {
    extensions.find().unwrap_or_else(|_| {
        invalid.get_or_insert(kind);
        None
    })
}

/// The first octet of the Netscape certificate type BIT STRING, if the
/// certificate has one, noting an extension that does not decode.
fn netscape_cert_type(
    extensions: &Extensions,
    invalid: &mut Option<VerifyErrorKind>,
) -> Option<u8> {
    let extension = extensions.get(&NETSCAPE_CERT_TYPE)?;
    let mut reader = oxi_ssl_asn1::Reader::new(extension.value());
    let bits = reader
        .read::<oxi_ssl_asn1::BitString<'_>>()
        .ok()
        .filter(|_| reader.is_empty());
    match bits {
        Some(bits) => Some(bits.as_bytes().first().copied().unwrap_or(0)),
        None => {
            invalid.get_or_insert(VerifyErrorKind::InvalidExtension);
            None
        }
    }
}

/// Whether a keyUsage suits the subject's key: an ML-DSA or SLH-DSA key
/// only signs, so its keyUsage holds a signing bit and no encipherment or
/// agreement bit (RFC 9881 section 5, RFC 9909 section 6), and an ML-KEM
/// key only encapsulates, so keyEncipherment is its only bit (RFC 9935
/// section 5). Both oracles accept these certificates.
fn key_usage_fits_key(usage: KeyUsage, spki: &[u8]) -> bool {
    let Some(algorithm) = oxi_ssl_pkcs::SubjectPublicKeyInfo::from_der(spki)
        .ok()
        .and_then(|info| oxi_ssl_pkcs::KeyAlgorithm::from_oid(info.algorithm.oid()))
    else {
        return true;
    };
    let bits = usage.bits();
    let signing = KeyUsage::DIGITAL_SIGNATURE
        | KeyUsage::CONTENT_COMMITMENT
        | KeyUsage::KEY_CERT_SIGN
        | KeyUsage::CRL_SIGN;
    match algorithm {
        oxi_ssl_pkcs::KeyAlgorithm::MlDsa(_) | oxi_ssl_pkcs::KeyAlgorithm::SlhDsa(_) => {
            bits & signing != 0 && bits & !signing == 0
        }
        oxi_ssl_pkcs::KeyAlgorithm::MlKem(_) => bits == KeyUsage::KEY_ENCIPHERMENT,
        _ => true,
    }
}
