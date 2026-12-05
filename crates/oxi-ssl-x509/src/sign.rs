//! Checking a certificate's signature, and building and signing new
//! certificates. The registry row says which key and digest an algorithm
//! needs and how its signature bytes are laid out; the two functions here
//! are the only places that turn a row into calls on oxi-ssl-pkey.

use alloc::vec::Vec;

use oxi_ssl_asn1::{BitString, Reader, Writer};
use oxi_ssl_hash::{Algorithm as Digest, Hasher};
use oxi_ssl_pkcs::{KeyAlgorithm, PrivateKey, PublicKey};
use oxi_ssl_pkey::ec;
use oxi_ssl_pkey::rsa::{PssParams, SaltLength};
use oxi_ssl_rand::Rng;

use crate::{
    Algorithm, Certificate, Error, Extension, Extensions, Name, RsaPssParameters, SerialNumber,
    SignatureAlgorithm, SignatureLayout, Validity,
};

impl Certificate {
    /// Checks the signature with the issuer's public key, over the
    /// TBSCertificate as read.
    ///
    /// # Errors
    ///
    /// [`Error::SignatureAlgorithmMismatch`] when the signatureAlgorithm
    /// field differs from the TBSCertificate's signature field (RFC 5280
    /// section 4.1.1.2), [`Error::UnsupportedAlgorithm`] for an algorithm
    /// outside the registry, [`Error::KeyMismatch`] for a key of another
    /// algorithm or parameter set, or an RSASSA-PSS key whose parameters
    /// the signature's break, and [`Error::InvalidSignature`].
    pub fn verify_signature(&self, issuer_key: &PublicKey) -> Result<(), Error> {
        if self.signature_algorithm_der() != self.tbs_signature_der() {
            return Err(Error::SignatureAlgorithmMismatch);
        }
        if self.signature_has_unused_bits() {
            return Err(Error::InvalidSignature);
        }
        verify(
            self.signature_algorithm(),
            issuer_key,
            self.tbs_der(),
            self.signature_value(),
        )
    }

    /// Checks the signature with the public key of `issuer`, which may be
    /// this certificate when it is self-signed.
    ///
    /// # Errors
    ///
    /// The errors of [`Certificate::verify_signature`], and
    /// [`Error::PublicKey`] when the issuer's key does not decode.
    pub fn verify_issued_by(&self, issuer: &Self) -> Result<(), Error> {
        self.verify_signature(&issuer.public_key()?)
    }
}

/// Whether `key` is a key `algorithm` verifies or signs with. An ECDSA row
/// takes a key on any curve.
fn key_fits(algorithm: Algorithm, key: KeyAlgorithm) -> Result<(), Error> {
    if algorithm.accepts_key(key) {
        Ok(())
    } else {
        Err(Error::KeyMismatch)
    }
}

/// The PSS parameters a signature is verified under: the signature's own,
/// which an RSASSA-PSS key with parameters restricts to its digests and at
/// least its salt length (RFC 4055 section 3.3). The salt length is exact.
fn pss_parameters(
    signature: &RsaPssParameters,
    key: Option<&oxi_ssl_pkcs::RsaPssParameters>,
) -> Result<PssParams, Error> {
    if let Some(key) = key
        && (key.digest() != signature.digest
            || key.mgf1_digest() != signature.mgf1_digest
            || key.salt_length() > signature.salt_length)
    {
        return Err(Error::KeyMismatch);
    }
    let salt = usize::try_from(signature.salt_length).map_err(|_| Error::InvalidSignature)?;
    Ok(PssParams {
        digest: signature.digest,
        mgf1_digest: signature.mgf1_digest,
        salt_length: SaltLength::Exact(salt),
    })
}

/// The digest of `message`; a registry row never names an extendable-output
/// function, which `finalize_into` refuses.
fn digest(algorithm: Digest, message: &[u8]) -> Result<Vec<u8>, Error> {
    let mut hasher = Hasher::new(algorithm);
    hasher.update(message);
    let mut out = alloc::vec![0; algorithm.output_len()];
    hasher
        .finalize_into(&mut out)
        .map_err(|_| Error::UnsupportedAlgorithm)?;
    Ok(out)
}

fn verify(
    signature_algorithm: &SignatureAlgorithm,
    key: &PublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let algorithm = signature_algorithm
        .algorithm()
        .ok_or(Error::UnsupportedAlgorithm)?;
    key_fits(algorithm, key.algorithm())?;
    let valid = match (algorithm.layout(), key) {
        (SignatureLayout::Raw, PublicKey::MlDsa(key)) => {
            key.verify(message, &[], signature).is_ok()
        }
        (SignatureLayout::Raw, PublicKey::SlhDsa(key)) => {
            key.verify(message, &[], signature).is_ok()
        }
        (SignatureLayout::Raw, PublicKey::Ed25519(key)) => signature
            .try_into()
            .is_ok_and(|signature| key.verify(message, signature).is_ok()),
        (SignatureLayout::Raw, PublicKey::Ed448(key)) => signature
            .try_into()
            .is_ok_and(|signature| key.verify(message, signature).is_ok()),
        (SignatureLayout::EcdsaDer, PublicKey::Ec { key, .. }) => {
            let hash = algorithm.digest().ok_or(Error::UnsupportedAlgorithm)?;
            let digest = digest(hash, message)?;
            ec::Signature::from_der(key.curve(), signature)
                .and_then(|signature| key.verify_digest(&digest, &signature))
                .is_ok()
        }
        (SignatureLayout::RsaPkcs1v15, PublicKey::Rsa(key)) => {
            let hash = algorithm.digest().ok_or(Error::UnsupportedAlgorithm)?;
            let digest = digest(hash, message)?;
            key.verify_pkcs1v15(hash, &digest, signature).is_ok()
        }
        (SignatureLayout::RsaPss, PublicKey::Rsa(_) | PublicKey::RsaPss { .. }) => {
            let SignatureAlgorithm::RsaPss(parameters) = signature_algorithm else {
                return Err(Error::InvalidAlgorithmParameters);
            };
            let (rsa, restriction) = match key {
                PublicKey::RsaPss { key, parameters } => (key, parameters.as_ref()),
                PublicKey::Rsa(key) => (key, None),
                _ => return Err(Error::KeyMismatch),
            };
            let parameters = pss_parameters(parameters, restriction)?;
            let digest = digest(parameters.digest, message)?;
            rsa.verify_pss(&parameters, &digest, signature).is_ok()
        }
        _ => return Err(Error::KeyMismatch),
    };
    valid.then_some(()).ok_or(Error::InvalidSignature)
}

/// How a signature's randomness is chosen.
enum Randomness<'r> {
    /// Hedged ML-DSA and SLH-DSA, and an ECDSA nonce drawn at random.
    Drawn(&'r mut dyn Rng),
    /// ML-DSA's deterministic variant, SLH-DSA's (PK.seed as opt_rand), and
    /// the RFC 6979 ECDSA nonce, as OpenSSL's `-sigopt deterministic:1` and
    /// `-sigopt nonce-type:1` choose.
    Deterministic,
}

fn sign(
    algorithm: Algorithm,
    key: &PrivateKey,
    message: &[u8],
    randomness: Randomness<'_>,
) -> Result<Vec<u8>, Error> {
    key_fits(algorithm, key.algorithm())?;
    let signed = match (algorithm.layout(), key, randomness) {
        (SignatureLayout::Raw, PrivateKey::MlDsa(key), Randomness::Drawn(mut rng)) => {
            key.sign(message, &[], &mut rng).ok()
        }
        (SignatureLayout::Raw, PrivateKey::MlDsa(key), Randomness::Deterministic) => {
            key.sign_deterministic(message, &[]).ok()
        }
        (SignatureLayout::Raw, PrivateKey::SlhDsa(key), Randomness::Drawn(mut rng)) => {
            key.sign(message, &[], &mut rng).ok()
        }
        (SignatureLayout::Raw, PrivateKey::SlhDsa(key), Randomness::Deterministic) => {
            key.sign_deterministic(message, &[]).ok()
        }
        (SignatureLayout::Raw, PrivateKey::Ed25519(key), _) => Some(key.sign(message).to_vec()),
        (SignatureLayout::Raw, PrivateKey::Ed448(key), _) => Some(key.sign(message).to_vec()),
        (SignatureLayout::EcdsaDer, PrivateKey::Ec { key, .. }, randomness) => {
            let hash = algorithm.digest().ok_or(Error::UnsupportedAlgorithm)?;
            let digest = digest(hash, message)?;
            match randomness {
                Randomness::Drawn(mut rng) => key.sign_digest(&digest, &mut rng),
                Randomness::Deterministic => key.sign_digest_deterministic(&digest, hash),
            }
            .ok()
            .map(|signature| signature.to_der())
        }
        _ => return Err(Error::KeyMismatch),
    };
    signed.ok_or(Error::Signing)
}

/// Builds the TBSCertificate of a version 3 certificate and signs it with
/// the issuer's private key through oxi-ssl-pkey.
///
/// The builder holds no secret: the key is lent to [`sign`] or
/// [`sign_deterministic`] for the one call, and only its own signing
/// functions read it.
///
/// [`sign`]: CertificateBuilder::sign
/// [`sign_deterministic`]: CertificateBuilder::sign_deterministic
#[derive(Clone, Debug)]
pub struct CertificateBuilder {
    serial_number: SerialNumber,
    issuer: Name,
    validity: Validity,
    subject: Name,
    subject_public_key_info: Vec<u8>,
    extensions: Vec<Extension>,
}

impl CertificateBuilder {
    /// A certificate for `subject_public_key` with no extensions. Pass the
    /// subject's name as `issuer` for a self-signed certificate.
    pub fn new(
        serial_number: SerialNumber,
        issuer: Name,
        validity: Validity,
        subject: Name,
        subject_public_key: &PublicKey,
    ) -> Self {
        Self {
            serial_number,
            issuer,
            validity,
            subject,
            subject_public_key_info: subject_public_key.to_der(),
            extensions: Vec::new(),
        }
    }

    /// Adds an extension after the ones added before.
    pub fn extension(mut self, extension: Extension) -> Self {
        self.extensions.push(extension);
        self
    }

    /// The TBSCertificate DER that would be signed under `algorithm`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSerialNumber`] for a serial number that is not
    /// positive or is over 20 octets, [`Error::InvalidValue`] for an empty
    /// issuer (RFC 5280 section 4.1.2.4), [`Error::DuplicateExtension`] when
    /// two extensions share an identifier, and the error of the extension's
    /// view when the value of a known extension is one its reader refuses.
    /// Each validity date is written as RFC 5280 section 4.1.2.5 requires:
    /// UTCTime through 2049 and GeneralizedTime from 2050, whatever type the
    /// [`Validity`] holds.
    pub fn tbs_der(&self, algorithm: &SignatureAlgorithm) -> Result<Vec<u8>, Error> {
        if self.issuer.is_empty() {
            return Err(Error::InvalidValue);
        }
        let extensions = Extensions::new(self.extensions.clone())?;
        for extension in &extensions {
            crate::views::check_known(extension)?;
        }
        let validity = Validity::new(
            self.validity.not_before.date_time(),
            self.validity.not_after.date_time(),
        );
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.explicit(0, |w| w.write(&2u64));
            self.serial_number.encode(w)?;
            algorithm.encode(w);
            self.issuer.encode(w);
            validity.encode(w);
            self.subject.encode(w);
            let mut spki = Reader::new(&self.subject_public_key_info);
            let element = spki.read_element()?;
            w.element(element.tag(), element.contents());
            if !extensions.is_empty() {
                w.explicit(3, |w| extensions.encode(w));
            }
            Ok::<(), Error>(())
        })?;
        Ok(writer.into_vec())
    }

    /// Signs with fresh randomness from `rng`: hedged ML-DSA and SLH-DSA, and
    /// an ECDSA nonce drawn at random. Ed25519 and Ed448 are deterministic.
    ///
    /// # Errors
    ///
    /// The errors of [`CertificateBuilder::tbs_der`],
    /// [`Error::UnsupportedKey`] for an algorithm oxi-ssl has no key for,
    /// [`Error::KeyMismatch`] when `issuer_key` is not a key of `algorithm`,
    /// and [`Error::Signing`] when `rng` fails.
    pub fn sign(
        &self,
        issuer_key: &PrivateKey,
        algorithm: Algorithm,
        rng: &mut dyn Rng,
    ) -> Result<Certificate, Error> {
        self.sign_with(issuer_key, algorithm, Randomness::Drawn(rng))
    }

    /// Signs deterministically: ML-DSA's and SLH-DSA's deterministic
    /// variants and RFC 6979 ECDSA, the signatures `openssl req` makes with
    /// `-sigopt deterministic:1` and `-sigopt nonce-type:1`.
    ///
    /// # Errors
    ///
    /// The errors of [`CertificateBuilder::sign`] other than the generator's.
    pub fn sign_deterministic(
        &self,
        issuer_key: &PrivateKey,
        algorithm: Algorithm,
    ) -> Result<Certificate, Error> {
        self.sign_with(issuer_key, algorithm, Randomness::Deterministic)
    }

    fn sign_with(
        &self,
        issuer_key: &PrivateKey,
        algorithm: Algorithm,
        randomness: Randomness<'_>,
    ) -> Result<Certificate, Error> {
        key_fits(algorithm, issuer_key.algorithm())?;
        let signature_algorithm = SignatureAlgorithm::Known(algorithm);
        let tbs = self.tbs_der(&signature_algorithm)?;
        let signature = sign(algorithm, issuer_key, &tbs, randomness)?;
        let bits = BitString::new(0, &signature)?;
        let mut writer = Writer::new();
        writer.sequence(|w| {
            let mut reader = Reader::new(&tbs);
            let element = reader.read_element()?;
            w.element(element.tag(), element.contents());
            signature_algorithm.encode(w);
            w.write(&bits);
            Ok::<(), Error>(())
        })?;
        Certificate::parse(writer.into_vec())
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use oxi_ssl_asn1::{DateTime, GeneralizedTime, Integer, Reader};
    use oxi_ssl_pkcs::PrivateKey;
    use oxi_ssl_pkey::ed25519::SigningKey;

    use crate::name::attribute;
    use crate::{
        Algorithm, AttributeValue, Certificate, CertificateBuilder, Error, ExtendedKeyUsage,
        Extension, GeneralName, Name, SerialNumber, SubjectAltName, Time, Validity,
    };

    fn name(text: &str) -> Name {
        Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
    }

    fn date(year: u16) -> DateTime {
        DateTime::new(year, 1, 1, 0, 0, 0).expect("date")
    }

    fn validity() -> Validity {
        Validity::new(date(2026), date(2036))
    }

    fn key(seed: u8) -> PrivateKey {
        PrivateKey::from(SigningKey::from_seed(&[seed; 32]))
    }

    fn sign(builder: &CertificateBuilder, key: &PrivateKey) -> Result<Certificate, Error> {
        let algorithm = Algorithm::for_key(key.algorithm(), None).expect("Ed25519");
        builder.sign_deterministic(key, algorithm)
    }

    fn builder(serial: SerialNumber) -> CertificateBuilder {
        CertificateBuilder::new(
            serial,
            name("ca"),
            validity(),
            name("leaf"),
            &key(2).public_key(),
        )
    }

    fn read_serial(der: &[u8]) -> SerialNumber {
        let mut reader = Reader::new(der);
        SerialNumber::from_integer(reader.read::<Integer>().expect("INTEGER"))
    }

    #[test]
    fn the_builder_refuses_serials_a_ca_may_not_issue() {
        let mut long = vec![0x02, 21];
        long.extend([0x01; 21]);
        for serial in [
            SerialNumber::from(0),
            read_serial(&[0x02, 0x02, 0x80, 0x01]),
            read_serial(&long),
        ] {
            assert_eq!(
                sign(&builder(serial.clone()), &key(1)).map(|_| ()),
                Err(Error::InvalidSerialNumber),
                "{serial:?}"
            );
        }
        assert!(sign(&builder(SerialNumber::from(1)), &key(1)).is_ok());
    }

    #[test]
    fn the_builder_refuses_an_empty_issuer() {
        let builder = CertificateBuilder::new(
            1.into(),
            Name::default(),
            validity(),
            name("leaf"),
            &key(2).public_key(),
        );
        assert_eq!(
            sign(&builder, &key(1)).map(|_| ()),
            Err(Error::InvalidValue)
        );
    }

    #[test]
    fn the_builder_writes_the_time_type_rfc_5280_requires() {
        let mut builder = builder(1.into());
        builder.validity = Validity {
            not_before: Time::Generalized(GeneralizedTime::new(date(2030))),
            not_after: Time::Generalized(GeneralizedTime::new(date(2049))),
        };
        let certificate = sign(&builder, &key(1)).expect("sign");
        assert!(matches!(certificate.validity().not_before, Time::Utc(_)));
        assert!(matches!(certificate.validity().not_after, Time::Utc(_)));
        builder.validity = Validity {
            not_before: Time::new(date(2030)),
            not_after: Time::new(date(2050)),
        };
        let certificate = sign(&builder, &key(1)).expect("sign");
        assert!(matches!(
            certificate.validity().not_after,
            Time::Generalized(_)
        ));
    }

    #[test]
    fn the_builder_refuses_values_its_views_refuse() {
        let empty_san =
            builder(1.into()).extension(Extension::from_value(false, &SubjectAltName(Vec::new())));
        assert_eq!(
            sign(&empty_san, &key(1)).map(|_| ()),
            Err(Error::InvalidValue)
        );
        let empty_eku = builder(1.into())
            .extension(Extension::from_value(false, &ExtendedKeyUsage(Vec::new())));
        assert_eq!(
            sign(&empty_eku, &key(1)).map(|_| ()),
            Err(Error::InvalidValue)
        );
        let non_ascii = SubjectAltName(vec![GeneralName::DnsName("é.example".into())]);
        let bad_dns = builder(1.into()).extension(Extension::from_value(false, &non_ascii));
        assert_eq!(
            sign(&bad_dns, &key(1)).map(|_| ()),
            Err(Error::Der(oxi_ssl_asn1::Error::InvalidString))
        );
    }

    /// A valid Ed25519 signature whose last octet is even, rewritten with one
    /// unused bit: still DER, since the unused bit is zero, and refused by
    /// verification, since no algorithm here makes a partial octet.
    #[test]
    fn a_signature_with_unused_bits_does_not_verify() {
        let issuer = key(1);
        let certificate = (1u64..)
            .map(|serial| sign(&builder(serial.into()), &issuer).expect("sign"))
            .find(|certificate| certificate.to_der().last().is_some_and(|b| b % 2 == 0))
            .expect("an even last octet");
        let mut der = certificate.to_der().to_vec();
        let at = der.len() - 65;
        assert_eq!(der.get(at - 2..at + 1), Some(&[0x03, 0x41, 0x00][..]));
        der[at] = 1;
        let changed = Certificate::from_der(&der).expect("still DER");
        assert_eq!(
            changed.verify_signature(&issuer.public_key()),
            Err(Error::InvalidSignature)
        );
        assert_eq!(certificate.verify_signature(&issuer.public_key()), Ok(()));
    }
}
