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
    /// The PEM text holds no block with the label the reader needs, such as
    /// `PRIVATE KEY`, `PUBLIC KEY`, `ENCRYPTED PRIVATE KEY`, `EC PRIVATE
    /// KEY`, `RSA PRIVATE KEY`, `RSA PUBLIC KEY`, `DH PARAMETERS`, or `X9.42
    /// DH PARAMETERS`.
    MissingPemBlock,
    /// The PrivateKeyInfo version is not 0 (v1) or 1 (v2), or it is v1 and
    /// carries a public key (RFC 5958, section 2); an ECPrivateKey version
    /// is not 1 (RFC 5915); or an RSAPrivateKey version is not 0 for two
    /// primes (RFC 8017, appendix A.1.2).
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
    /// None of the requested output forms can be written for this key: no
    /// ML-KEM or ML-DSA form the options enable, SEC1 for a key that is not
    /// EC, or PKCS#1 for a key that is not RSA.
    NoOutputFormat,
    /// The random generator failed while drawing the message of an ML-KEM
    /// key's pairwise test, or the salt and IV of an encrypted key.
    Rng(oxi_ssl_rand::Error),
    /// The encrypted key uses an encryption scheme, key derivation function,
    /// pseudorandom function, or cipher oxi-ssl does not implement. oxi-ssl
    /// reads PBES2 with PBKDF2 (HMAC over MD5, SHA-1, SHA-2, or SHA-3) or
    /// scrypt and a cipher [`Pbes2Cipher`](crate::Pbes2Cipher) has, and the
    /// PKCS #12 schemes over Triple DES; PBES1, the schemes over RC2, RC4, and DES,
    /// which OpenSSL 4.1 leaves to its legacy provider, and the rest are
    /// refused with this error. So is a traditional PEM encryption cipher
    /// [`PemCipher`](crate::PemCipher) does not name.
    UnsupportedEncryption,
    /// The encrypted key does not decrypt under the passphrase. A wrong
    /// passphrase, padding that does not check, and decrypted bytes that are
    /// not a PrivateKeyInfo all give this one error, as they do in OpenSSL,
    /// so the reason a passphrase failed is not told apart.
    DecryptionFailed,
    /// The encrypted key asks for more PBKDF2 iterations, or of scrypt's
    /// N r p, than
    /// [`DecodeOptions::max_iterations`](crate::DecodeOptions::max_iterations)
    /// allows, or for scrypt's memory or work past the limits of a
    /// password-based scheme
    /// ([`ScryptParameters::limits`](crate::ScryptParameters::limits)): 32
    /// MiB, as OpenSSL allows. It is refused before any key is
    /// derived, since the cost, which the file sets, decides how long
    /// reading it takes.
    TooManyIterations,
    /// The RSA module refused the key's parts: a modulus or exponent it does
    /// not take, or a private key whose parts it cannot hold.
    Rsa(oxi_ssl_pkey::rsa::Error),
    /// The DH module refused the key's parameters or value: `p` even, too
    /// short or too long, `g` or `q` out of range or not fitting together,
    /// or a public key that fails validation.
    Dh(oxi_ssl_pkey::dh::Error),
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
            Self::UnsupportedEncryption => f.write_str("unsupported key encryption algorithm"),
            Self::DecryptionFailed => f.write_str("the encrypted key does not decrypt"),
            Self::TooManyIterations => {
                f.write_str("the encrypted key asks for more PBKDF2 iterations than allowed")
            }
            Self::Rsa(err) => write!(f, "invalid RSA key: {err}"),
            Self::Dh(err) => write!(f, "invalid DH key or parameters: {err}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(err) => Some(err),
            Self::Pem(err) => Some(err),
            Self::Rng(err) => Some(err),
            Self::Rsa(err) => Some(err),
            Self::Dh(err) => Some(err),
            _ => None,
        }
    }
}

impl From<oxi_ssl_asn1::Error> for Error {
    fn from(err: oxi_ssl_asn1::Error) -> Self {
        Self::Der(err)
    }
}

/// A scheme's failure as a key file's: what the PKCS #12 schemes and their
/// parameters can give, the legacy schemes as unsupported, and the file
/// limits of a PKCS #12 reader, which a key file never meets, as invalid.
impl From<crate::pkcs12::Error> for Error {
    fn from(err: crate::pkcs12::Error) -> Self {
        use crate::pkcs12::Error as Pkcs12;
        match err {
            Pkcs12::Der(err) => Self::Der(err),
            Pkcs12::Key(err) => err,
            Pkcs12::UnsupportedEncryption | Pkcs12::LegacyAlgorithm(_) => {
                Self::UnsupportedEncryption
            }
            Pkcs12::DecryptionFailed => Self::DecryptionFailed,
            Pkcs12::TooManyIterations | Pkcs12::WorkLimit => Self::TooManyIterations,
            Pkcs12::Rng(err) => Self::Rng(err),
            Pkcs12::InvalidParameters
            | Pkcs12::UnsupportedContentType
            | Pkcs12::UnsupportedMac
            | Pkcs12::MacMismatch
            | Pkcs12::MissingMac
            | Pkcs12::TooLarge
            | Pkcs12::TooManyBags
            | Pkcs12::NestingTooDeep
            | Pkcs12::InvalidName => Self::InvalidParameters,
        }
    }
}

impl From<oxi_ssl_pem::Error> for Error {
    fn from(err: oxi_ssl_pem::Error) -> Self {
        Self::Pem(err)
    }
}
