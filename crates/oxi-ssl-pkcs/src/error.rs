use core::fmt;

/// A way a key file can fail to decode or a key can fail to encode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The DER breaks a rule of X.690 or does not have the structure of a
    /// SubjectPublicKeyInfo, a PrivateKeyInfo, or the private key inside one.
    Der(oxi_ssl_asn1::Error),
    /// The PEM text does not decode.
    Pem(oxi_ssl_pem::Error),
    /// The PEM text holds no block with the label the key type needs:
    /// `PRIVATE KEY` for a private key, `PUBLIC KEY` for a public key.
    MissingPemBlock,
    /// The PrivateKeyInfo version is not 0 (v1) or 1 (v2), or it is v1 and
    /// carries a public key (RFC 5958, section 2).
    UnsupportedVersion,
    /// The algorithm identifier names an algorithm oxi-ssl does not read.
    UnknownAlgorithm,
    /// The algorithm identifier carries parameters the algorithm does not
    /// allow, or lacks parameters it needs.
    InvalidParameters,
    /// The EC parameters spell out a curve instead of naming one. RFC 5480
    /// and RFC 5915 allow only named curves.
    ExplicitParameters,
    /// The EC parameters name a curve oxi-ssl does not implement.
    UnsupportedCurve,
    /// The public key does not have the length or form its algorithm needs,
    /// or is not a point on its curve.
    InvalidPublicKey,
    /// The private key does not have the length or form its algorithm
    /// needs, or is out of range.
    InvalidPrivateKey,
    /// The private key file holds two descriptions of the key that disagree:
    /// a seed and an expanded key, or an EC private key and its public key.
    KeyMismatch,
    /// The private key is in a form that the decode options leave out.
    FormatDisabled,
    /// None of the requested output forms can be written for this key.
    NoOutputFormat,
    /// The random generator failed while drawing the message of an ML-KEM
    /// key's pairwise test.
    Rng(oxi_ssl_rand::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Der(err) => write!(f, "key DER is not valid: {err}"),
            Self::Pem(err) => write!(f, "key PEM is not valid: {err}"),
            Self::MissingPemBlock => f.write_str("no PEM block with the key's label"),
            Self::UnsupportedVersion => f.write_str("unsupported PrivateKeyInfo version"),
            Self::UnknownAlgorithm => f.write_str("unknown key algorithm"),
            Self::InvalidParameters => f.write_str("invalid algorithm parameters"),
            Self::ExplicitParameters => f.write_str("explicit EC parameters are not supported"),
            Self::UnsupportedCurve => f.write_str("unsupported elliptic curve"),
            Self::InvalidPublicKey => f.write_str("invalid public key"),
            Self::InvalidPrivateKey => f.write_str("invalid private key"),
            Self::KeyMismatch => f.write_str("the parts of the private key do not match"),
            Self::FormatDisabled => f.write_str("private key form is not enabled for input"),
            Self::NoOutputFormat => f.write_str("no enabled private key output form fits the key"),
            Self::Rng(err) => write!(f, "random generator failed: {err}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(err) => Some(err),
            Self::Pem(err) => Some(err),
            Self::Rng(err) => Some(err),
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
