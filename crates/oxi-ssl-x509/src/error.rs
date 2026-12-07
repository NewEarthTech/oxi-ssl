use core::fmt;

/// A way a certificate can fail to parse, verify, or build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The DER breaks a rule of X.690 or does not have the structure RFC
    /// 5280 gives the certificate or one of its fields.
    Der(oxi_ssl_asn1::Error),
    /// The PEM text does not decode.
    Pem(oxi_ssl_pem::Error),
    /// The text holds no PEM block with a certificate label.
    MissingPemBlock,
    /// The subjectPublicKeyInfo does not decode into a key oxi-ssl uses,
    /// with the key-file layer's reason.
    PublicKey(oxi_ssl_pkcs::Error),
    /// The version is above v3 (RFC 5280 section 4.1.2.1).
    UnsupportedVersion,
    /// A field appears in a version that does not allow it: unique
    /// identifiers in v1, extensions in v1 or v2 (RFC 5280 sections
    /// 4.1.2.8 and 4.1.2.9).
    FieldNotInVersion,
    /// A field is written out with its DEFAULT value, which DER leaves out
    /// (X.690 11.5): version v1, critical FALSE, cA FALSE, a subtree
    /// minimum of 0, or an RSASSA-PSS parameter at its default.
    ExplicitDefault,
    /// An extension appears twice (RFC 5280 section 4.2).
    DuplicateExtension,
    /// An AlgorithmIdentifier of a known algorithm carries parameters its
    /// specification does not allow, such as NULL for ML-DSA (RFC 9881),
    /// SLH-DSA (RFC 9909), or Ed25519 (RFC 8410), or RSASSA-PSS parameters
    /// outside RFC 4055.
    InvalidAlgorithmParameters,
    /// A value breaks the profile's own rules: an empty RDN or list, a path
    /// length without the cA flag, a policy listed twice, an IP address of
    /// the wrong length, an empty issuer to sign, or a GeneralName or string
    /// that its type does not allow.
    InvalidValue,
    /// A name constraint's subtree has a minimum other than 0 or a maximum,
    /// which RFC 5280 section 4.2.1.10 profiles away.
    SubtreeDistance,
    /// The signatureAlgorithm field differs from the signature field inside
    /// the TBSCertificate (RFC 5280 section 4.1.1.2).
    SignatureAlgorithmMismatch,
    /// The signature algorithm is not in the registry.
    UnsupportedAlgorithm,
    /// oxi-ssl has no key type for the algorithm yet, or the key cannot
    /// sign. RSA keys come with the next key-file unit.
    UnsupportedKey,
    /// The key does not belong to the signature algorithm: another family,
    /// parameter set, or curve.
    KeyMismatch,
    /// The signature does not verify, or is not the length or form the
    /// algorithm gives a signature.
    InvalidSignature,
    /// A certificate being built has a serial number that is not positive
    /// or is longer than 20 octets (RFC 5280 section 4.1.2.2).
    InvalidSerialNumber,
    /// Signing failed inside the algorithm, such as a random generator that
    /// gave no output.
    Signing,
    /// An extension list holds more extensions than its reader takes.
    TooManyExtensions,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Der(err) => write!(f, "certificate DER is not valid: {err}"),
            Self::Pem(err) => write!(f, "certificate PEM is not valid: {err}"),
            Self::MissingPemBlock => f.write_str("no PEM block with a certificate label"),
            Self::PublicKey(err) => write!(f, "certificate public key: {err}"),
            Self::UnsupportedVersion => f.write_str("unsupported certificate version"),
            Self::FieldNotInVersion => f.write_str("field not allowed in the certificate version"),
            Self::ExplicitDefault => f.write_str("DER value written out at its DEFAULT"),
            Self::DuplicateExtension => f.write_str("extension appears more than once"),
            Self::InvalidAlgorithmParameters => f.write_str("invalid algorithm parameters"),
            Self::InvalidValue => f.write_str("value not allowed by RFC 5280"),
            Self::SubtreeDistance => {
                f.write_str("name constraint subtree with a minimum or a maximum")
            }
            Self::SignatureAlgorithmMismatch => {
                f.write_str("signatureAlgorithm differs from the TBSCertificate signature field")
            }
            Self::UnsupportedAlgorithm => f.write_str("unsupported signature algorithm"),
            Self::UnsupportedKey => f.write_str("unsupported key for this signature algorithm"),
            Self::KeyMismatch => f.write_str("key does not match the signature algorithm"),
            Self::InvalidSignature => f.write_str("certificate signature does not verify"),
            Self::InvalidSerialNumber => {
                f.write_str("serial number must be positive and at most 20 octets")
            }
            Self::Signing => f.write_str("signing failed"),
            Self::TooManyExtensions => f.write_str("more extensions than the reader takes"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(err) => Some(err),
            Self::Pem(err) => Some(err),
            Self::PublicKey(err) => Some(err),
            _ => None,
        }
    }
}

impl From<oxi_ssl_asn1::Error> for Error {
    fn from(err: oxi_ssl_asn1::Error) -> Self {
        Self::Der(err)
    }
}

impl From<oxi_ssl_pem::Error> for Error {
    fn from(err: oxi_ssl_pem::Error) -> Self {
        Self::Pem(err)
    }
}
