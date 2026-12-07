use core::fmt;

use oxi_ssl_x509::VerifyError;

use crate::ResponseStatus;

/// A way a request or response can fail to parse, build, verify, or give a
/// status.
///
/// [`Error::reason`] gives the reason OpenSSL 4.1.1 reports for the same
/// failure, where it reports one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input is not the BER or DER the structure needs.
    Der(oxi_ssl_asn1::Error),
    /// A certificate, name, or algorithm inside the message failed.
    X509(oxi_ssl_x509::Error),
    /// A key failed to decode or encode.
    Key(oxi_ssl_pkcs::Error),
    /// The PEM text failed.
    Pem(oxi_ssl_pem::Error),
    /// The input is longer than [`Limits::max_len`](crate::Limits).
    TooLarge,
    /// More single requests or SingleResponses than
    /// [`Limits::max_responses`](crate::Limits).
    TooManyResponses,
    /// More certificates than [`Limits::max_certificates`](crate::Limits).
    TooManyCertificates,
    /// More extensions in one list than
    /// [`Limits::max_extensions`](crate::Limits).
    TooManyExtensions,
    /// A value breaks RFC 6960's structure where the DER itself is sound: a
    /// response status outside the ENUMERATED's values, an empty extension
    /// list, or a version other than v1.
    InvalidValue,
    /// A CertID's hash algorithm is one oxi-ssl cannot compute.
    UnsupportedDigest,
    /// A signature algorithm oxi-ssl does not sign or verify with.
    UnsupportedAlgorithm,
    /// The operation needs randomness this API was not given, as RSA does
    /// to sign.
    UnsupportedKey,
    /// The key does not fit the algorithm or the certificate.
    KeyMismatch,
    /// The random generator failed while signing.
    Signing,
    /// The response is not `successful`, so it carries no response bytes.
    NotSuccessful(ResponseStatus),
    /// A `successful` response without response bytes ("no response
    /// data").
    NoResponseData,
    /// The response bytes are not a BasicOCSPResponse ("not basic
    /// response").
    NotBasicResponse,
    /// No certificate matches the responder ID ("signer certificate not
    /// found").
    SignerNotFound,
    /// The response's signature does not verify with the responder's key.
    SignatureFailure,
    /// The responder's certificate failed path validation ("certificate
    /// verify error").
    CertificateVerify(VerifyError),
    /// The response holds no SingleResponse ("response contains no
    /// revocation data").
    NoRevocationData,
    /// The responder is neither the CA the CertIDs name nor a responder
    /// that CA delegated to with id-kp-OCSPSigning, and its root is not
    /// trusted for OCSP signing ("root ca not trusted").
    RootCaNotTrusted,
    /// The request and the response carry different nonces ("Nonce Verify
    /// error").
    NonceMismatch,
    /// The response gives no status for the CertID ("No Status found").
    StatusNotFound,
    /// thisUpdate is later than the time plus the validity period ("status
    /// not yet valid").
    StatusNotYetValid,
    /// nextUpdate is earlier than the time less the validity period
    /// ("status expired").
    StatusExpired,
    /// With no nextUpdate, thisUpdate is older than the maximum age
    /// ("status too old").
    StatusTooOld,
    /// nextUpdate is earlier than thisUpdate ("nextupdate before
    /// thisupdate").
    NextUpdateBeforeThisUpdate,
}

impl Error {
    /// The reason OpenSSL 4.1.1 reports for this failure, as its error
    /// line prints it, or the line `openssl ocsp` prints itself.
    pub fn reason(self) -> &'static str {
        match self {
            Self::SignerNotFound => "signer certificate not found",
            Self::SignatureFailure => "signature failure",
            Self::CertificateVerify(_) => "certificate verify error",
            Self::NoRevocationData => "response contains no revocation data",
            Self::RootCaNotTrusted => "root ca not trusted",
            Self::NonceMismatch => "Nonce Verify error",
            Self::StatusNotFound => "No Status found",
            Self::StatusNotYetValid => "status not yet valid",
            Self::StatusExpired => "status expired",
            Self::StatusTooOld => "status too old",
            Self::NextUpdateBeforeThisUpdate => "nextupdate before thisupdate",
            Self::NoResponseData => "no response data",
            Self::NotBasicResponse => "not basic response",
            _ => "",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Der(error) => write!(f, "OCSP DER: {error}"),
            Self::X509(error) => write!(f, "OCSP: {error}"),
            Self::Key(error) => write!(f, "OCSP key: {error}"),
            Self::Pem(error) => write!(f, "OCSP PEM: {error}"),
            Self::TooLarge => f.write_str("OCSP message longer than the limit"),
            Self::TooManyResponses => {
                f.write_str("OCSP message lists more statuses than the limit")
            }
            Self::TooManyCertificates => {
                f.write_str("OCSP message carries more certificates than the limit")
            }
            Self::TooManyExtensions => f.write_str("OCSP extension list longer than the limit"),
            Self::InvalidValue => f.write_str("OCSP value outside RFC 6960's structure"),
            Self::UnsupportedDigest => f.write_str("CertID hash algorithm not supported"),
            Self::UnsupportedAlgorithm => f.write_str("signature algorithm not supported"),
            Self::UnsupportedKey => f.write_str("key cannot sign this way"),
            Self::KeyMismatch => f.write_str("key does not fit the algorithm or certificate"),
            Self::Signing => f.write_str("signing failed"),
            Self::NotSuccessful(status) => {
                write!(f, "responder error: {} ({})", status.name(), status.code())
            }
            Self::CertificateVerify(error) => {
                write!(f, "certificate verify error: Verify error: {error}")
            }
            other => f.write_str(other.reason()),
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
        match error {
            oxi_ssl_x509::Error::Der(error) => Self::Der(error),
            oxi_ssl_x509::Error::TooManyExtensions => Self::TooManyExtensions,
            error => Self::X509(error),
        }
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
