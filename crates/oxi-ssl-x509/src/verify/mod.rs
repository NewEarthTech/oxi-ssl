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
mod work;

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
/// [`VerifyErrorKind::WorkLimitExceeded`] when the verification needed
/// more work than its budget,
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
    run(
        builder::Builder::new(target, intermediates, store, options),
        options,
        revocation,
    )
}

/// Searches and validates until a path verifies, the paths run out, or the
/// budget does.
fn run(
    mut builder: builder::Builder<'_>,
    options: &VerifyOptions,
    revocation: &dyn Revocation,
) -> Result<VerifiedPath, VerifyError> {
    let mut first_failure: Option<VerifyError> = None;
    let mut limit: Option<VerifyError> = None;
    let mut verified: Option<VerifiedPath> = None;
    let dead_end = builder.search(&mut |complete| {
        let (nodes, path) = (complete.nodes, complete.path);
        match validate::validate(complete, options, revocation) {
            Ok(policies) => {
                verified = Some(VerifiedPath {
                    certificates: path
                        .iter()
                        .filter_map(|&node| nodes.get(node))
                        .map(|facts| facts.certificate.clone())
                        .collect(),
                    policies,
                });
                true
            }
            Err(error) => {
                if error.kind() == VerifyErrorKind::WorkLimitExceeded {
                    limit = Some(error);
                }
                first_failure.get_or_insert(error);
                false
            }
        }
    });
    if let Some(path) = verified {
        return Ok(path);
    }
    if builder.ledger.budget.exhausted() {
        return Err(limit.unwrap_or(VerifyError::new(VerifyErrorKind::WorkLimitExceeded, 0)));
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
    /// The trust settings it came with into the store.
    pub(crate) trust: Option<&'a store::TrustSettings>,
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
    /// A known extension other than a policy one whose DER does not
    /// decode. Both oracles then neither chain the certificate to an issuer
    /// nor use it as one, and fail with error 20
    /// (docs/research/x509-oracle.md); path building does the same.
    pub(crate) malformed: bool,
    /// The first known extension that decodes but breaks the profile, as
    /// [`VerifyErrorKind::InvalidExtension`] or
    /// [`VerifyErrorKind::SubtreeMinMax`].
    pub(crate) invalid: Option<VerifyErrorKind>,
    /// A policy extension that does not decode or breaks the profile.
    pub(crate) invalid_policy: bool,
    pub(crate) unhandled_critical: bool,
    /// The first octet of a Netscape certificate type extension, whose bits
    /// from the top are SSL client, SSL server, S/MIME, object signing, a
    /// reserved bit, SSL CA, S/MIME CA, and object-signing CA.
    pub(crate) netscape_cert_type: Option<u8>,
    key: OnceCell<Result<PublicKey, Error>>,
    names: OnceCell<constraints::Names>,
    subtrees: OnceCell<Option<constraints::Subtrees>>,
}

/// How a known extension failed to decode.
#[derive(Default)]
struct Decoding {
    malformed: bool,
    invalid: Option<VerifyErrorKind>,
    invalid_policy: bool,
}

impl Decoding {
    /// The extension of kind `T`, or `None`, noting a failure: DER that
    /// does not decode is malformed, anything else breaks the profile.
    fn extension<T: ExtensionValue>(&mut self, extensions: &Extensions) -> Option<T> {
        extensions.find().unwrap_or_else(|err| {
            match err {
                Error::Der(_) => self.malformed = true,
                Error::SubtreeDistance => {
                    self.invalid.get_or_insert(VerifyErrorKind::SubtreeMinMax);
                }
                _ => {
                    self.invalid
                        .get_or_insert(VerifyErrorKind::InvalidExtension);
                }
            }
            None
        })
    }

    /// A policy extension of kind `T`, or `None`, noting any failure.
    fn policy<T: ExtensionValue>(&mut self, extensions: &Extensions) -> Option<T> {
        extensions.find().unwrap_or_else(|_| {
            self.invalid_policy = true;
            None
        })
    }
}

impl<'a> Facts<'a> {
    pub(crate) fn new(certificate: &'a Certificate, trusted: bool, subject: Vec<u8>) -> Self {
        let extensions = certificate.extensions();
        let mut decoding = Decoding::default();
        let basic_constraints = decoding.extension(extensions);
        let key_usage: Option<KeyUsage> = decoding.extension(extensions);
        let extended_key_usage = decoding.extension(extensions);
        let subject_alt_name = decoding.extension(extensions);
        let name_constraints = decoding.extension(extensions);
        let subject_key_id: Option<SubjectKeyIdentifier> = decoding.extension(extensions);
        let authority_key_id = decoding.extension(extensions);
        let policies = decoding.policy(extensions);
        let policy_mappings = decoding.policy(extensions);
        let policy_constraints = decoding.policy(extensions);
        let inhibit_any_policy = decoding.policy(extensions);
        let netscape_cert_type = netscape_cert_type(extensions, &mut decoding.malformed);
        let critical =
            |oid: &ObjectIdentifier| extensions.get(oid).is_some_and(Extension::critical);
        let unhandled_critical = extensions
            .iter()
            .any(|extension| extension.critical() && !HANDLED.contains(extension.oid()));
        if let Some(usage) = key_usage
            && !key_usage_fits_key(usage, certificate.subject_public_key_info())
        {
            decoding
                .invalid
                .get_or_insert(VerifyErrorKind::InvalidExtension);
        }
        Self {
            certificate,
            issuer: names::canonical(certificate.issuer()),
            subject,
            trusted,
            trust: None,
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
            malformed: decoding.malformed,
            invalid: decoding.invalid,
            invalid_policy: decoding.invalid_policy,
            unhandled_critical,
            netscape_cert_type,
            key: OnceCell::new(),
            names: OnceCell::new(),
            subtrees: OnceCell::new(),
        }
    }

    /// The names name constraints are checked on, prepared once.
    pub(crate) fn constrained_names(&self) -> &constraints::Names {
        self.names.get_or_init(|| {
            constraints::Names::new(self.certificate.subject(), self.subject_alt_name.as_ref())
        })
    }

    /// The name constraints this certificate sets, prepared once.
    pub(crate) fn subtrees(&self) -> Option<&constraints::Subtrees> {
        self.subtrees
            .get_or_init(|| {
                self.name_constraints
                    .as_ref()
                    .map(constraints::Subtrees::new)
            })
            .as_ref()
    }

    /// Whether the public key is decoded already.
    pub(crate) fn key_decoded(&self) -> bool {
        self.key.get().is_some()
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

/// The first octet of the Netscape certificate type BIT STRING, if the
/// certificate has one, noting an extension that does not decode as
/// malformed.
fn netscape_cert_type(extensions: &Extensions, malformed: &mut bool) -> Option<u8> {
    let extension = extensions.get(&NETSCAPE_CERT_TYPE)?;
    let mut reader = oxi_ssl_asn1::Reader::new(extension.value());
    let bits = reader
        .read::<oxi_ssl_asn1::BitString<'_>>()
        .ok()
        .filter(|_| reader.is_empty());
    match bits {
        Some(bits) => Some(bits.as_bytes().first().copied().unwrap_or(0)),
        None => {
            *malformed = true;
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

#[cfg(test)]
mod tests {
    use alloc::vec;

    use oxi_ssl_asn1::DateTime;
    use oxi_ssl_pkcs::PrivateKey;
    use oxi_ssl_pkey::ed25519::SigningKey;

    use super::work::Budget;
    use super::{NoRevocation, Purpose, TrustStore, VerifyErrorKind, VerifyOptions, builder, run};
    use crate::name::attribute;
    use crate::{
        Algorithm, AttributeValue, BasicConstraints, Certificate, CertificateBuilder,
        CertificatePolicies, ExtendedKeyUsage, Extension, Name, PolicyConstraints,
        PolicyInformation, Validity,
    };
    use oxi_ssl_asn1::ObjectIdentifier;

    fn issue(issuer: &str, signer: &PrivateKey, subject: &str, key: &PrivateKey) -> Certificate {
        let name = |text: &str| {
            Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
        };
        let validity = Validity::new(
            DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
            DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
        );
        let ca = BasicConstraints {
            ca: true,
            path_len_constraint: None,
        };
        CertificateBuilder::new(
            1.into(),
            name(issuer),
            validity,
            name(subject),
            &key.public_key(),
        )
        .extension(Extension::from_value(true, &ca))
        .sign_deterministic(
            signer,
            Algorithm::for_key(signer.algorithm(), None).expect("alg"),
        )
        .expect("sign")
    }

    /// RFC 5280 section 6.1.5 (b): the target's own requireExplicitPolicy
    /// of 0 asks for a valid policy at the end of the path.
    #[test]
    fn a_target_requiring_an_explicit_policy_needs_one() {
        let keys: [PrivateKey; 2] =
            [1, 2].map(|seed| PrivateKey::from(SigningKey::from_seed(&[seed; 32])));
        let mut store = TrustStore::new();
        store.add(issue("root", &keys[0], "root", &keys[0]));
        let options = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0).expect("date"));
        let name = |text: &str| {
            Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
        };
        let validity = Validity::new(
            DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
            DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
        );
        let require = PolicyConstraints {
            require_explicit_policy: Some(0),
            inhibit_policy_mapping: None,
        };
        let leaf = |policies: &[ObjectIdentifier]| {
            let mut builder = CertificateBuilder::new(
                2.into(),
                name("root"),
                validity,
                name("leaf"),
                &keys[1].public_key(),
            )
            .extension(Extension::from_value(true, &require));
            if !policies.is_empty() {
                let list = policies
                    .iter()
                    .map(|policy| PolicyInformation {
                        policy: policy.clone(),
                        qualifiers: vec![],
                    })
                    .collect();
                builder =
                    builder.extension(Extension::from_value(false, &CertificatePolicies(list)));
            }
            let algorithm = Algorithm::for_key(keys[0].algorithm(), None).expect("alg");
            builder
                .sign_deterministic(&keys[0], algorithm)
                .expect("sign")
        };
        let none = super::verify(&leaf(&[]), &[], &store, &options).expect_err("no policy");
        assert_eq!(
            (none.kind(), none.depth()),
            (VerifyErrorKind::NoExplicitPolicy, 0)
        );
        let gold = ObjectIdentifier::from_dotted("1.2.3.1");
        let path = super::verify(&leaf(core::slice::from_ref(&gold)), &[], &store, &options)
            .expect("gold");
        assert_eq!(path.policies(), [gold]);
    }

    /// The server-gated-cryptography usages stand in for serverAuth under
    /// `sslserver` and `nssslserver` only.
    #[test]
    fn sgc_usages_serve_only_server_purposes() {
        let keys: [PrivateKey; 2] =
            [1, 2].map(|seed| PrivateKey::from(SigningKey::from_seed(&[seed; 32])));
        let mut store = TrustStore::new();
        store.add(issue("root", &keys[0], "root", &keys[0]));
        let name = |text: &str| {
            Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
        };
        let validity = Validity::new(
            DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
            DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
        );
        let sgc = ExtendedKeyUsage(vec![ObjectIdentifier::from_dotted(
            "1.3.6.1.4.1.311.10.3.3",
        )]);
        let algorithm = Algorithm::for_key(keys[0].algorithm(), None).expect("alg");
        let leaf = CertificateBuilder::new(
            2.into(),
            name("root"),
            validity,
            name("leaf"),
            &keys[1].public_key(),
        )
        .extension(Extension::from_value(false, &sgc))
        .sign_deterministic(&keys[0], algorithm)
        .expect("sign");
        let mut options = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0).expect("date"));
        for (purpose, allowed) in [
            (Purpose::SslServer, true),
            (Purpose::NsSslServer, true),
            (Purpose::SslClient, false),
            (Purpose::SmimeSign, false),
        ] {
            options.purpose = Some(purpose);
            let result = super::verify(&leaf, &[], &store, &options).map(|_| ());
            let expected = if allowed {
                Ok(())
            } else {
                Err(VerifyErrorKind::InvalidPurpose)
            };
            assert_eq!(result.map_err(|err| err.kind()), expected, "{purpose:?}");
        }
    }

    #[test]
    fn a_verification_stops_when_its_budget_runs_out() {
        let keys: [PrivateKey; 3] =
            [1, 2, 3].map(|seed| PrivateKey::from(SigningKey::from_seed(&[seed; 32])));
        let root = issue("root", &keys[0], "root", &keys[0]);
        let pool = vec![issue("root", &keys[0], "int", &keys[1])];
        let leaf = issue("int", &keys[1], "leaf", &keys[2]);
        let mut store = TrustStore::new();
        store.add(root);
        let options = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0).expect("date"));
        let verify_within = |budget: Budget| {
            let mut search = builder::Builder::new(&leaf, &pool, &store, &options);
            search.ledger.budget = budget;
            run(search, &options, &NoRevocation)
        };
        assert!(verify_within(Budget::new()).is_ok());
        let error = verify_within(Budget::with_limit(200_000)).expect_err("two signatures");
        assert_eq!(error.kind(), VerifyErrorKind::WorkLimitExceeded);
        assert_eq!(error.code(), 1);
        // Out of budget before any path is complete: no other failure to
        // report.
        let error = verify_within(Budget::with_limit(10)).expect_err("one lookup");
        assert_eq!(error.kind(), VerifyErrorKind::WorkLimitExceeded);
    }
}
