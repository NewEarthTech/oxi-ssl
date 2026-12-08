//! Verification failures, numbered and worded the way `openssl verify`
//! numbers and words them.

use core::fmt;

use crate::Error;

/// Why a certificate path failed. Each kind carries the verify error number
/// and text of OpenSSL 4.1.1, so a command-line `verify` can print what
/// `openssl verify` prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum VerifyErrorKind {
    /// No issuer was found for a certificate that came from the trust store
    /// but is not a trust anchor itself.
    UnableToGetIssuerCert,
    /// The issuer's public key does not decode into a key oxi-ssl uses, such
    /// as an RSA key until oxi-ssl reads RSA keys.
    UnableToDecodeIssuerPublicKey,
    /// The signature does not verify with the issuer's key.
    CertSignatureFailure,
    /// The validation time is before notBefore.
    CertNotYetValid,
    /// The validation time is after notAfter.
    CertHasExpired,
    /// The target is self-signed and not trusted.
    DepthZeroSelfSignedCert,
    /// The path ends in a self-signed certificate that is not trusted.
    SelfSignedCertInChain,
    /// No issuer was found for the last certificate of the path.
    UnableToGetIssuerCertLocally,
    /// The target alone, not self-signed, and no issuer for it.
    UnableToVerifyLeafSignature,
    /// The path needs more intermediates than the depth limit allows.
    CertChainTooLong,
    /// The trust anchor's trust settings reject the purpose, or name
    /// others and not it (openssl-verification-options(1), "Trust
    /// Anchors").
    CertRejected,
    /// An issuing certificate is not a CA: no cA flag (RFC 5280 section
    /// 6.1.4 (k)), or a keyUsage without keyCertSign.
    InvalidCa,
    /// More intermediates than a pathLenConstraint allows (section 6.1.4
    /// (l)).
    PathLengthExceeded,
    /// A certificate does not suit the purpose asked for.
    InvalidPurpose,
    /// An issuing certificate's keyUsage lacks keyCertSign (section 6.1.4
    /// (n)). `openssl verify` prints it after [`VerifyErrorKind::InvalidCa`]
    /// for the same certificate, so it is never the first failure and
    /// [`verify`](crate::verify) does not return it.
    KeyUsageNoCertSign,
    /// A critical extension oxi-ssl does not process (section 4.2).
    UnhandledCriticalExtension,
    /// A known extension does not decode or breaks the profile.
    InvalidExtension,
    /// A policy extension does not decode, or a mapping names anyPolicy
    /// (section 6.1.4 (a)).
    InvalidPolicyExtension,
    /// An explicit policy is required and none is valid for the path
    /// (sections 6.1.3 (f) and 6.1.5 (g)).
    NoExplicitPolicy,
    /// A name is outside the permitted subtrees.
    PermittedViolation,
    /// A name is inside an excluded subtree.
    ExcludedViolation,
    /// A subtree has a minimum or a maximum, which RFC 5280 profiles away;
    /// the name constraints extension does not decode.
    SubtreeMinMax,
    /// A name constraint of a form oxi-ssl does not process applies to a
    /// name of that form.
    UnsupportedConstraintType,
    /// A name constraint's value is malformed.
    UnsupportedConstraintSyntax,
    /// A name checked against a constraint is malformed.
    UnsupportedNameSyntax,
    /// No DNS-ID matches the reference host name.
    HostnameMismatch,
    /// No email address matches the reference address.
    EmailMismatch,
    /// No IP-ID matches the reference IP address.
    IpAddressMismatch,
    /// The target's key is weaker than the security level.
    EeKeyTooSmall,
    /// A CA's key is weaker than the security level.
    CaKeyTooSmall,
    /// A signature's digest is weaker than the security level.
    CaMdTooWeak,
    /// The verification needs more work than oxi-ssl allows: one name
    /// constraints extension against one certificate past OpenSSL's limit
    /// of 2^20 name-subtree pairs, or the whole call past its budget of
    /// signature checks, key decodes, issuer lookups and comparisons.
    /// OpenSSL reports its limit with this number.
    WorkLimitExceeded,
    /// A certificate's signature algorithm is not one oxi-ssl verifies.
    UnsupportedSignatureAlgorithm,
    /// The issuer's key is of another algorithm than the signature.
    SignatureAlgorithmMismatch,
    /// The signatureAlgorithm field differs from the TBSCertificate's
    /// signature field (RFC 5280 section 4.1.1.2).
    SignatureAlgorithmInconsistency,
    /// With `x509_strict`, the signatureAlgorithm field differs from the
    /// TBSCertificate's signature field (RFC 5280 section 4.1.1.2),
    /// reported with the certificate's own fields, before its signature
    /// fails.
    SignatureFieldsDiffer,
    /// With `x509_strict`, a pathLenConstraint in a certificate whose
    /// basicConstraints does not assert cA (RFC 5280 section 4.2.1.9).
    PathLengthWithoutCa,
    /// With `x509_strict`, a pathLenConstraint without a keyUsage that
    /// asserts keyCertSign (RFC 5280 section 4.2.1.9).
    PathLengthWithoutCertSign,
    /// With `x509_strict`, keyCertSign in a certificate whose
    /// basicConstraints does not assert cA (RFC 5280 section 4.2.1.3).
    CertSignWithoutCa,
    /// With `x509_strict`, an empty issuer name (RFC 5280 section 4.1.2.4).
    EmptyIssuerName,
    /// With `x509_strict`, an empty subject name in a CA, a CRL issuer, or
    /// a certificate without a subjectAltName (RFC 5280 section 4.1.2.6).
    EmptySubjectName,
    /// With `x509_strict`, a version 3 certificate below the top of the
    /// path without an authorityKeyIdentifier, or with an empty one, that
    /// is not apparently self-signed (RFC 5280 section 4.2.1.1).
    MissingAuthorityKeyId,
    /// With `x509_strict`, a version 3 CA without a subjectKeyIdentifier,
    /// or with an empty one (RFC 5280 section 4.2.1.2).
    MissingSubjectKeyId,
    /// With `x509_strict`, a subjectAltName that holds no name (RFC 5280
    /// section 4.2.1.6: `GeneralNames` has at least one).
    EmptySubjectAltName,
    /// With `x509_strict`, a CA without a keyUsage extension (RFC 5280
    /// section 4.2.1.3).
    CaWithoutKeyUsage,
    /// With `x509_strict`, an authorityKeyIdentifier with an issuer and no
    /// serial number, or a serial number and no issuer (X.509 section
    /// 9.2.2.1, which RFC 5280 section 4.2.1.1 follows).
    UnpairedAuthorityKeyId,
    /// Revocation checking found no CRL it could use for the certificate:
    /// none from its issuer, none whose issuer could be found, or none
    /// covering every reason (RFC 5280 section 6.3.3 (k)).
    UnableToGetCrl,
    /// The CRL's signature does not verify with its issuer's key.
    CrlSignatureFailure,
    /// The validation time is before the CRL's thisUpdate.
    CrlNotYetValid,
    /// The validation time is after the CRL's nextUpdate.
    CrlHasExpired,
    /// The CRL lists the certificate (RFC 5280 section 6.3.3 (i)).
    CertRevoked,
    /// The CRL issuer's keyUsage lacks cRLSign (section 6.3.3 (f)).
    KeyUsageNoCrlSign,
    /// The CRL, or one of its entries, carries a critical extension oxi-ssl
    /// does not process (section 5.2).
    UnhandledCriticalCrlExtension,
    /// With `extended_crl`, the CRL's issuer is off the path, and its own
    /// path does not validate to the same trust anchor (RFC 5280 section
    /// 6.3.3 (f)).
    CrlPathValidationError,
    /// The only CRL found does not cover the certificate: its issuing
    /// distribution point limits it to other kinds of certificate or other
    /// distribution points (section 6.3.3 (b)).
    DifferentCrlScope,
}

impl VerifyErrorKind {
    /// The number and text of OpenSSL 4.1.1's verify error.
    fn row(self) -> (u32, &'static str) {
        match self {
            Self::UnableToGetIssuerCert => (2, "unable to get issuer certificate"),
            Self::UnableToDecodeIssuerPublicKey => (6, "unable to decode issuer public key"),
            Self::CertSignatureFailure
            | Self::UnsupportedSignatureAlgorithm
            | Self::SignatureAlgorithmMismatch
            | Self::SignatureAlgorithmInconsistency => (7, "certificate signature failure"),
            Self::CertNotYetValid => (
                9,
                "certificate is not yet valid or the system clock is incorrect",
            ),
            Self::CertHasExpired => (10, "certificate has expired"),
            Self::DepthZeroSelfSignedCert => (18, "self-signed certificate"),
            Self::SelfSignedCertInChain => (19, "self-signed certificate in certificate chain"),
            Self::UnableToGetIssuerCertLocally => (20, "unable to get local issuer certificate"),
            Self::UnableToVerifyLeafSignature => (21, "unable to verify the first certificate"),
            Self::CertChainTooLong => (22, "certificate chain too long"),
            Self::CertRejected => (28, "certificate rejected"),
            Self::InvalidCa => (79, "invalid CA certificate"),
            Self::PathLengthExceeded => (25, "path length constraint exceeded"),
            Self::InvalidPurpose => (26, "unsuitable certificate purpose"),
            Self::KeyUsageNoCertSign => (32, "key usage does not include certificate signing"),
            Self::UnhandledCriticalExtension => (34, "unhandled critical extension"),
            Self::InvalidExtension => (41, "invalid or inconsistent certificate extension"),
            Self::InvalidPolicyExtension => {
                (42, "invalid or inconsistent certificate policy extension")
            }
            Self::NoExplicitPolicy => (43, "no explicit policy"),
            Self::PermittedViolation => (47, "permitted subtree violation"),
            Self::ExcludedViolation => (48, "excluded subtree violation"),
            Self::SubtreeMinMax => (49, "name constraints minimum and maximum not supported"),
            Self::UnsupportedConstraintType => (51, "unsupported name constraint type"),
            Self::UnsupportedConstraintSyntax => {
                (52, "unsupported or invalid name constraint syntax")
            }
            Self::UnsupportedNameSyntax => (53, "unsupported or invalid name syntax"),
            Self::HostnameMismatch => (62, "hostname mismatch"),
            Self::EmailMismatch => (63, "email address mismatch"),
            Self::IpAddressMismatch => (64, "IP address mismatch"),
            Self::SignatureFieldsDiffer => {
                (78, "cert info signature and signature algorithm mismatch")
            }
            Self::PathLengthWithoutCa => (80, "Path length invalid for non-CA cert"),
            Self::PathLengthWithoutCertSign => {
                (81, "Path length given without key usage keyCertSign")
            }
            Self::CertSignWithoutCa => (82, "Key usage keyCertSign invalid for non-CA cert"),
            Self::EmptyIssuerName => (83, "Issuer name empty"),
            Self::EmptySubjectName => (84, "Subject name empty"),
            Self::MissingAuthorityKeyId => (85, "Missing Authority Key Identifier"),
            Self::MissingSubjectKeyId => (86, "Missing Subject Key Identifier"),
            Self::EmptySubjectAltName => (87, "Empty Subject Alternative Name extension"),
            Self::CaWithoutKeyUsage => (92, "CA cert does not include key usage extension"),
            Self::UnpairedAuthorityKeyId => (
                103,
                "Authority Key Identifier issuer and serial number must be paired",
            ),
            Self::EeKeyTooSmall => (66, "EE certificate key too weak"),
            Self::CaKeyTooSmall => (67, "CA certificate key too weak"),
            Self::CaMdTooWeak => (68, "CA signature digest algorithm too weak"),
            Self::WorkLimitExceeded => (1, "unspecified certificate verification error"),
            Self::UnableToGetCrl => (3, "unable to get certificate CRL"),
            Self::CrlSignatureFailure => (8, "CRL signature failure"),
            Self::CrlNotYetValid => (11, "CRL is not yet valid"),
            Self::CrlHasExpired => (12, "CRL has expired"),
            Self::CertRevoked => (23, "certificate revoked"),
            Self::KeyUsageNoCrlSign => (35, "key usage does not include CRL signing"),
            Self::UnhandledCriticalCrlExtension => (36, "unhandled critical CRL extension"),
            Self::DifferentCrlScope => (44, "different CRL scope"),
            Self::CrlPathValidationError => (54, "CRL path validation error"),
        }
    }

    /// The number `openssl verify` prints for this failure.
    pub fn code(self) -> u32 {
        self.row().0
    }

    /// The text `openssl verify` prints after the number.
    pub fn text(self) -> &'static str {
        self.row().1
    }
}

/// A failed verification: what failed, at which certificate, and the
/// certificate-level error underneath when there is one.
///
/// The depth counts from the target, which is depth 0, toward the trust
/// anchor, as `openssl verify` counts it.
///
/// ```
/// use oxi_ssl_x509::{VerifyError, VerifyErrorKind};
///
/// let error = VerifyError::new(VerifyErrorKind::CertHasExpired, 1);
/// assert_eq!(error.to_string(), "error 10 at 1 depth lookup: certificate has expired");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyError {
    kind: VerifyErrorKind,
    depth: usize,
    cause: Option<Error>,
}

impl VerifyError {
    /// A failure of `kind` at `depth`.
    pub const fn new(kind: VerifyErrorKind, depth: usize) -> Self {
        Self {
            kind,
            depth,
            cause: None,
        }
    }

    pub(crate) const fn caused_by(kind: VerifyErrorKind, depth: usize, cause: Error) -> Self {
        Self {
            kind,
            depth,
            cause: Some(cause),
        }
    }

    /// What failed.
    pub fn kind(&self) -> VerifyErrorKind {
        self.kind
    }

    /// The depth of the certificate that failed: 0 for the target.
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// The `openssl verify` error number.
    pub fn code(&self) -> u32 {
        self.kind.code()
    }

    /// The `openssl verify` error text.
    pub fn text(&self) -> &'static str {
        self.kind.text()
    }

    /// The certificate-level error underneath, such as
    /// [`Error::UnsupportedKey`] for an RSA issuer.
    pub fn cause(&self) -> Option<Error> {
        self.cause
    }
}

impl fmt::Display for VerifyError {
    /// `error N at D depth lookup: TEXT`, the line `openssl verify` prints.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "error {} at {} depth lookup: {}",
            self.code(),
            self.depth,
            self.text()
        )
    }
}

impl core::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        self.cause
            .as_ref()
            .map(|cause| cause as &(dyn core::error::Error + 'static))
    }
}
