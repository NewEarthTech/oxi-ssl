use core::fmt;

use oxi_ssl_x509::VerifyError;

/// A way a message can fail to parse, build, or verify.
///
/// The verification failures name the signer they concern, by its place
/// among the SignerInfos as read, and [`Error::reason`] gives the reason
/// OpenSSL 4.1.1 reports for the same failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input is not the BER or DER the structure needs.
    Der(oxi_ssl_asn1::Error),
    /// A certificate, CRL, or name inside the message failed.
    X509(oxi_ssl_x509::Error),
    /// A key failed to decode or encode.
    Key(oxi_ssl_pkcs::Error),
    /// The PEM text failed.
    Pem(oxi_ssl_pem::Error),
    /// The input is longer than [`Limits::max_len`](crate::Limits).
    TooLarge,
    /// More SignerInfos or digest algorithms than
    /// [`Limits::max_signers`](crate::Limits).
    TooManySigners,
    /// More attributes, or attribute values, than
    /// [`Limits::max_attributes`](crate::Limits).
    TooManyAttributes,
    /// More certificates, or CRLs, than
    /// [`Limits::max_certificates`](crate::Limits).
    TooManyCertificates,
    /// The message is not of the content type the operation needs.
    WrongContentType,
    /// A digest or signature algorithm oxi-ssl does not sign or verify
    /// with in CMS.
    UnsupportedAlgorithm,
    /// The operation needs randomness or a key this API was not given, as
    /// RSA does to sign deterministically.
    UnsupportedKey,
    /// An RSA-PSS key's signature labeled rsaEncryption, which OpenSSL
    /// writes and refuses ("illegal or unsupported padding mode").
    UnsupportedPadding,
    /// The key does not fit the algorithm or the certificate.
    KeyMismatch,
    /// A signer asked to be named by subject key identifier has a
    /// certificate without one.
    NoSubjectKeyIdentifier,
    /// The random generator failed while signing.
    Signing,
    /// A signature did not verify.
    InvalidSignature,
    /// Neither the message nor the caller holds the signed content.
    NoContent,
    /// The SignedData has no SignerInfo, so no one signed it.
    NoSigners,
    /// No certificate matches a signer's identifier.
    SignerCertificateNotFound {
        /// The signer.
        signer: usize,
    },
    /// The signer's certificate failed path validation.
    CertificateVerify {
        /// The signer.
        signer: usize,
        /// Why, as `openssl verify` says it.
        error: VerifyError,
    },
    /// The signed attributes break RFC 5652 section 11's rules: a
    /// content-type or message-digest attribute missing, repeated, or
    /// with other than one value, a signing time repeated or with other
    /// than one value, or a countersignature among them; or a content type
    /// other than the eContentType, or a CMS algorithm protection attribute
    /// that does not name the SignerInfo's algorithms (RFC 6211), which
    /// OpenSSL does not check.
    AttributeError {
        /// The signer.
        signer: usize,
    },
    /// `-cades` asked for an ESS signing-certificate attribute the signer
    /// lacks.
    MissingSigningCertificate {
        /// The signer.
        signer: usize,
    },
    /// The signer's ESS signing-certificate attribute does not name its
    /// certificate.
    EssCertIdNotFound {
        /// The signer.
        signer: usize,
    },
    /// The signature over the signed attributes did not verify.
    SignatureFailure {
        /// The signer.
        signer: usize,
    },
    /// The content did not verify against the signer.
    ContentVerify {
        /// The signer.
        signer: usize,
        /// How.
        cause: ContentFailure,
    },
    /// A DigestedData's digest does not match its content.
    DigestMismatch,
    /// An algorithm's parameters are missing or not what it takes: an IV
    /// of the wrong length, a tag length RFC 5084 does not allow, a key
    /// length a KDF's output cannot give.
    InvalidParameters,
    /// A key is not the length its algorithm takes.
    InvalidKeyLength,
    /// A symmetric cipher refused its input while encrypting.
    Symm(oxi_ssl_symm::Error),
    /// The random generator failed.
    Random,
    /// The content did not decrypt: its padding or its tag did not check,
    /// whatever key was used ("bad decrypt").
    BadDecrypt,
    /// No recipient matches the certificate, key identifier, or key given.
    NoMatchingRecipient,
    /// A key agreement or KEM recipient's AES key wrap did not unwrap
    /// ("cipher operation failed").
    KeyUnwrap,
    /// A KEK recipient's key did not unwrap the content-encryption key
    /// ("decrypt error").
    KekUnwrap,
    /// A password recipient's key did not unwrap ("unwrap failure").
    PasswordUnwrap,
    /// With `-debug_decrypt`: a key transport recipient's RSA decryption
    /// gave a key of the wrong length ("invalid key length").
    KeyTransportLength,
    /// With `-debug_decrypt`: a key transport recipient's RSA decryption
    /// failed: an OAEP decoding error, or a ciphertext the key's modulus
    /// cannot hold ("EVP lib").
    KeyTransportDecrypt,
    /// The content cipher is not one oxi-ssl decrypts ("unknown cipher").
    UnknownCipher,
    /// An AuthEnvelopedData's mac is not as long as its aes-ICVlen says, or
    /// the length is one RFC 5084 does not allow ("cipher aead set tag
    /// error").
    TagLength,
    /// The recipient's key failed: a key agreement whose public key does
    /// not decode or is on another curve, a KEM ciphertext of the wrong
    /// length.
    KeyAgreement,
    /// The message is not EnvelopedData or AuthEnvelopedData.
    NotEnveloped,
    /// No SignerInfo of the message signed attributes with the digest a
    /// signer added by `-resign` uses, so there is no message digest to
    /// copy.
    NoMatchingDigest,
    /// A signer without attributes cannot sign a digest given in place of
    /// the content (`-digest`).
    OperationUnsupported,
    /// The SignerInfo a receipt answers carries no receipt request.
    NoReceiptRequest,
    /// A signed receipt's content is not a Receipt.
    NotReceipt,
    /// A signed receipt's Receipt does not parse.
    ReceiptDecode,
    /// No SignerInfo of the original message has the signature a receipt
    /// names.
    NoMatchingSignature,
    /// A receipt's content identifier is not the request's.
    ContentIdentifierMismatch,
    /// A signed receipt's signer carries no msgSigDigest attribute.
    NoMsgSigDigest,
    /// A signed receipt's msgSigDigest is not the digest of the original
    /// signer's signed attributes.
    MsgSigDigestMismatch,
    /// A signed receipt's content types do not match: its signer's content
    /// type is not a receipt's, or its Receipt names another content type
    /// than the original's.
    ReceiptContentTypeMismatch,
}

/// How a content check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContentFailure {
    /// The message-digest attribute is missing or not an OCTET STRING.
    MessageDigestUnreadable,
    /// The message-digest attribute is not the digest's length.
    MessageDigestWrongLength,
    /// The digest or the signature over the content does not match.
    Mismatch,
}

impl Error {
    /// The reason OpenSSL 4.1.1 reports for this failure, the last error
    /// line `openssl cms -verify` prints.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Der(_) | Self::X509(_) | Self::Key(_) | Self::Pem(_) => "nested asn1 error",
            Self::TooLarge => "too large",
            Self::TooManySigners | Self::TooManyAttributes | Self::TooManyCertificates => {
                "too many elements"
            }
            Self::WrongContentType => "content type not signed data",
            Self::UnsupportedAlgorithm => "unknown digest algorithm",
            Self::UnsupportedKey => "unsupported key type",
            Self::UnsupportedPadding => "illegal or unsupported padding mode",
            Self::KeyMismatch => "private key does not match certificate",
            Self::NoSubjectKeyIdentifier => "certificate has no keyid",
            Self::Signing => "signing failure",
            Self::InvalidSignature | Self::SignatureFailure { .. } => "verification failure",
            Self::NoContent => "no content",
            Self::NoSigners => "no signers",
            Self::SignerCertificateNotFound { .. } => "signer certificate not found",
            Self::CertificateVerify { .. } => "certificate verify error",
            Self::AttributeError { .. } => "attribute error",
            Self::MissingSigningCertificate { .. } => "missing signing certificate attribute",
            Self::EssCertIdNotFound { .. } => "ess cert id not found",
            Self::ContentVerify { .. } => "content verify error",
            Self::DigestMismatch => "verification failure",
            Self::InvalidParameters => "cipher parameter initialisation error",
            Self::InvalidKeyLength | Self::KeyTransportLength => "invalid key length",
            Self::Symm(_) => "cipher operation failed",
            Self::Random => "random generator failure",
            Self::BadDecrypt => "bad decrypt",
            Self::NoMatchingRecipient => "no matching recipient",
            Self::KeyUnwrap => "cipher operation failed",
            Self::KekUnwrap => "decrypt error",
            Self::PasswordUnwrap => "unwrap failure",
            Self::KeyTransportDecrypt => "EVP lib",
            Self::UnknownCipher => "unknown cipher",
            Self::TagLength => "cipher aead set tag error",
            Self::KeyAgreement => "peer key error",
            Self::NotEnveloped => "content type not enveloped data",
            Self::NoMatchingDigest => "no matching digest",
            Self::OperationUnsupported => "operation unsupported",
            Self::NoReceiptRequest => "no receipt request",
            Self::NotReceipt => "content type not receipt",
            Self::ReceiptDecode => "receipt decode error",
            Self::NoMatchingSignature => "no matching signature",
            Self::ContentIdentifierMismatch => "contentidentifier mismatch",
            Self::NoMsgSigDigest => "no msgsigdigest",
            Self::MsgSigDigestMismatch => "msgsigdigest verification failure",
            Self::ReceiptContentTypeMismatch => "contenttype mismatch",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Der(error) => write!(f, "malformed message: {error}"),
            Self::X509(error) => write!(f, "certificate or CRL in the message: {error}"),
            Self::Key(error) => write!(f, "key: {error}"),
            Self::Pem(error) => write!(f, "PEM: {error}"),
            Self::CertificateVerify { signer, error } => write!(
                f,
                "signer {signer}: certificate verify error: Verify error: {}",
                error.text()
            ),
            Self::ContentVerify { signer, cause } => {
                let detail = match cause {
                    ContentFailure::MessageDigestUnreadable => {
                        "error reading messagedigest attribute"
                    }
                    ContentFailure::MessageDigestWrongLength => {
                        "messagedigest attribute wrong length"
                    }
                    ContentFailure::Mismatch => "verification failure",
                };
                write!(f, "signer {signer}: {detail}: content verify error")
            }
            Self::Symm(error) => write!(f, "cipher operation failed: {error}"),
            Self::KeyTransportDecrypt => f.write_str("key transport decryption failed: EVP lib"),
            Self::SignerCertificateNotFound { signer }
            | Self::AttributeError { signer }
            | Self::MissingSigningCertificate { signer }
            | Self::EssCertIdNotFound { signer }
            | Self::SignatureFailure { signer } => {
                write!(f, "signer {signer}: {}", self.reason())
            }
            _ => f.write_str(self.reason()),
        }
    }
}

impl core::error::Error for Error {}

impl From<oxi_ssl_asn1::Error> for Error {
    fn from(error: oxi_ssl_asn1::Error) -> Self {
        Self::Der(error)
    }
}

impl From<oxi_ssl_x509::Error> for Error {
    fn from(error: oxi_ssl_x509::Error) -> Self {
        Self::X509(error)
    }
}

impl From<oxi_ssl_pkcs::Error> for Error {
    fn from(error: oxi_ssl_pkcs::Error) -> Self {
        Self::Key(error)
    }
}

impl From<oxi_ssl_pem::Error> for Error {
    fn from(error: oxi_ssl_pem::Error) -> Self {
        Self::Pem(error)
    }
}
