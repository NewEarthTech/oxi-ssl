//! Building SignedData: one [`Signer`] per signer, and a
//! [`SignedDataBuilder`] that signs the content with each and writes the
//! message the way `openssl cms -sign` 4.1.1 writes it.

use alloc::boxed::Box;
use alloc::vec::Vec;

use oxi_ssl_asn1::{DateTime, ObjectIdentifier, Writer};
use oxi_ssl_hash::Algorithm as Digest;
use oxi_ssl_pkcs::{KeyAlgorithm, PrivateKey};
use oxi_ssl_rand::Rng;
use oxi_ssl_x509::{Certificate, CertificateRevocationList};

use crate::algorithm::{self, AlgorithmIdentifier, RsaPadding};
use crate::attribute::{self, AlgorithmProtection, Attribute, Attributes, SigningCertificate};
use crate::signed_data::{
    CertificateChoice, CertificateIdentifier, EncapsulatedContentInfo, RevocationInfoChoice,
    SignerInfo,
};
use crate::{ContentInfo, Error, SignedData, oid};
use oxi_ssl_x509::Randomness;

/// One signer: a certificate, its private key, and the options
/// `openssl cms -sign` gives a signer.
///
/// By default the signer signs attributes (content type, message digest,
/// and the S/MIME capabilities 4.1.1 lists), names its certificate by
/// issuer and serial number, and uses its key's default digest. A signing
/// time is added only when given: nothing here reads a clock.
#[derive(Clone, Debug)]
pub struct Signer<'a> {
    certificate: &'a Certificate,
    key: &'a PrivateKey,
    digest: Option<Digest>,
    by_key_id: bool,
    attributes: bool,
    signing_time: Option<DateTime>,
    smime_capabilities: bool,
    signing_certificate: bool,
    algorithm_protection: bool,
    padding: RsaPadding,
    signed: Vec<Attribute>,
    unsigned: Vec<Attribute>,
}

impl<'a> Signer<'a> {
    /// A signer with `certificate` and its private `key`.
    ///
    /// # Errors
    ///
    /// [`Error::KeyMismatch`] when the key is not the certificate's, and
    /// [`Error::X509`] when the certificate's key does not decode.
    pub fn new(certificate: &'a Certificate, key: &'a PrivateKey) -> Result<Self, Error> {
        if certificate.public_key()? != key.public_key() {
            return Err(Error::KeyMismatch);
        }
        Ok(Self {
            certificate,
            key,
            digest: None,
            by_key_id: false,
            attributes: true,
            signing_time: None,
            smime_capabilities: true,
            signing_certificate: false,
            algorithm_protection: false,
            padding: RsaPadding::Pkcs1v15,
            signed: Vec::new(),
            unsigned: Vec::new(),
        })
    }

    /// Signs with `digest` (`-md`).
    #[must_use]
    pub fn digest(mut self, digest: Digest) -> Self {
        self.digest = Some(digest);
        self
    }

    /// Names the certificate by its subject key identifier (`-keyid`).
    #[must_use]
    pub fn subject_key_identifier(mut self) -> Self {
        self.by_key_id = true;
        self
    }

    /// Signs the content alone, with no attributes (`-noattr`).
    #[must_use]
    pub fn no_attributes(mut self) -> Self {
        self.attributes = false;
        self
    }

    /// Adds a signing-time attribute of `time`, which `openssl cms -sign`
    /// takes from the clock unless `-no_signing_time` is given.
    #[must_use]
    pub fn signing_time(mut self, time: DateTime) -> Self {
        self.signing_time = Some(time);
        self
    }

    /// Leaves out the S/MIME capabilities (`-nosmimecap`).
    #[must_use]
    pub fn no_smime_capabilities(mut self) -> Self {
        self.smime_capabilities = false;
        self
    }

    /// Adds an ESS signing-certificate attribute (`-cades`): version 2 over
    /// the signer's digest, or version 1 for SHA-1.
    #[must_use]
    pub fn signing_certificate(mut self) -> Self {
        self.signing_certificate = true;
        self
    }

    /// Adds a CMS algorithm protection attribute (RFC 6211), which OpenSSL
    /// does not write.
    #[must_use]
    pub fn algorithm_protection(mut self) -> Self {
        self.algorithm_protection = true;
        self
    }

    /// Signs with RSASSA-PSS rather than PKCS #1 v1.5, for an RSA key
    /// (`-keyopt rsa_padding_mode:pss`). An RSA-PSS key always signs PSS.
    #[must_use]
    pub fn rsa_pss(mut self) -> Self {
        self.padding = RsaPadding::Pss;
        self
    }

    /// Adds a signed attribute of the caller's.
    #[must_use]
    pub fn signed_attribute(mut self, attribute: Attribute) -> Self {
        self.signed.push(attribute);
        self
    }

    /// Adds an unsigned attribute.
    #[must_use]
    pub fn unsigned_attribute(mut self, attribute: Attribute) -> Self {
        self.unsigned.push(attribute);
        self
    }

    /// The digest the signer uses: `-md`, or the key's default. EdDSA
    /// takes the digest its scheme names whatever `-md` says, with
    /// attributes or without, as 4.1.1 does (openssl-cms(1), `-md`, says
    /// so of signing without attributes).
    fn chosen_digest(&self) -> Result<Digest, Error> {
        let key = self.key.algorithm();
        let fixed = matches!(key, KeyAlgorithm::Ed25519 | KeyAlgorithm::Ed448);
        let digest = if fixed { None } else { self.digest };
        digest
            .or_else(|| algorithm::default_digest(key, self.attributes))
            .ok_or(Error::UnsupportedAlgorithm)
    }

    /// The SignerInfo over `content` of type `content_type`.
    fn sign(
        &self,
        content_type: &ObjectIdentifier,
        content: &[u8],
        pkcs7: bool,
        randomness: Randomness<'_>,
    ) -> Result<SignerInfo, Error> {
        let digest = self.chosen_digest()?;
        let mut digest_algorithm =
            AlgorithmIdentifier::for_digest(digest).ok_or(Error::UnsupportedAlgorithm)?;
        if pkcs7 {
            digest_algorithm = AlgorithmIdentifier::with_parameters(
                digest_algorithm.oid().clone(),
                alloc::vec![0x05, 0x00],
            );
        }
        let signature_algorithm = algorithm::signature_algorithm(self.key, digest, self.padding)?;
        let sid = CertificateIdentifier::for_certificate(self.certificate, self.by_key_id)?;
        let signed = if self.attributes {
            Some(self.signed_attributes(
                content_type,
                content,
                digest,
                &digest_algorithm,
                &signature_algorithm,
            )?)
        } else {
            None
        };
        let message = match &signed {
            Some(attributes) => attributes.to_der(),
            None => content.to_vec(),
        };
        let signature =
            algorithm::sign(self.key, &signature_algorithm, digest, &message, randomness)?;
        let unsigned = (!self.unsigned.is_empty()).then(|| Attributes::new(self.unsigned.clone()));
        Ok(SignerInfo::new(
            sid,
            digest_algorithm,
            signed,
            signature_algorithm,
            signature,
            unsigned,
        ))
    }

    fn signed_attributes(
        &self,
        content_type: &ObjectIdentifier,
        content: &[u8],
        digest: Digest,
        digest_algorithm: &AlgorithmIdentifier,
        signature_algorithm: &AlgorithmIdentifier,
    ) -> Result<Attributes, Error> {
        let mut attributes = Attributes::new(Vec::new());
        attributes.push(Attribute::single(
            oid::CONTENT_TYPE,
            attribute::content_type_value(content_type),
        ));
        if let Some(time) = self.signing_time {
            attributes.push(Attribute::single(
                oid::SIGNING_TIME,
                attribute::signing_time_value(time),
            ));
        }
        if self.smime_capabilities {
            attributes.push(Attribute::single(
                oid::SMIME_CAPABILITIES,
                attribute::smime_capabilities_value(),
            ));
        }
        attributes.push(Attribute::single(
            oid::MESSAGE_DIGEST,
            attribute::message_digest_value(&algorithm::digest(digest, content)),
        ));
        if self.signing_certificate {
            let (oid, value) = SigningCertificate::value_for(self.certificate, digest)?;
            attributes.push(Attribute::single(oid, value));
        }
        if self.algorithm_protection {
            let protection = AlgorithmProtection {
                digest_algorithm: digest_algorithm.clone(),
                signature_algorithm: Some(signature_algorithm.clone()),
                mac_algorithm: None,
            };
            attributes.push(Attribute::single(
                oid::CMS_ALGORITHM_PROTECTION,
                protection.to_der(),
            ));
        }
        for extra in &self.signed {
            attributes.push(extra.clone());
        }
        Ok(attributes)
    }
}

/// Builds a SignedData message: the content, its signers, and the
/// certificates and CRLs that go with it.
///
/// The message is DER, with every SET OF sorted, as `openssl cms -sign`
/// writes without `-stream`. With the same inputs, a signing time given
/// through [`Signer::signing_time`], and a deterministic signature (EdDSA,
/// RSASSA-PKCS1-v1_5, or ECDSA through [`SignedDataBuilder::sign_deterministic`]
/// against `-keyopt nonce-type:1`), its bytes are OpenSSL 4.1.1's.
///
/// ```
/// use oxi_ssl_asn1::DateTime;
/// use oxi_ssl_cms::{SignedDataBuilder, Signer, VerifyOptions};
/// use oxi_ssl_pkcs::PrivateKey;
/// use oxi_ssl_pkey::ed25519::SigningKey;
/// use oxi_ssl_x509::{
///     Algorithm, AttributeValue, CertificateBuilder, Name, SerialNumber, TrustStore, Validity,
///     name::attribute,
/// };
///
/// let key = PrivateKey::from(SigningKey::from_seed(&[7; 32]));
/// let name = Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8("signer".into()))]);
/// let validity = Validity::new(DateTime::new(2026, 1, 1, 0, 0, 0)?, DateTime::new(2036, 1, 1, 0, 0, 0)?);
/// let serial = SerialNumber::from_unsigned(&[1])?;
/// let certificate = CertificateBuilder::new(serial, name.clone(), validity, name, &key.public_key())
///     .sign_deterministic(&key, Algorithm::for_key(key.algorithm(), None).expect("Ed25519"))?;
///
/// let signer = Signer::new(&certificate, &key)?.signing_time(DateTime::new(2026, 12, 6, 12, 0, 0)?);
/// let message = SignedDataBuilder::new(b"hello\n").attached().signer(signer).sign_deterministic()?;
///
/// let mut store = TrustStore::new();
/// store.add(certificate);
/// let options = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0)?);
/// let signed = message.signed_data().expect("SignedData");
/// assert_eq!(signed.verify(&store, &options)?.content(), b"hello\n");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct SignedDataBuilder<'a> {
    content_type: ObjectIdentifier,
    content: &'a [u8],
    detached: bool,
    signers: Vec<Signer<'a>>,
    certificates: Vec<Certificate>,
    crls: Vec<CertificateRevocationList>,
    signer_certificates: bool,
    pkcs7: bool,
}

impl<'a> SignedDataBuilder<'a> {
    /// A message over `content`, of type `data`, detached as
    /// `openssl cms -sign` makes it by default.
    pub fn new(content: &'a [u8]) -> Self {
        Self {
            content_type: oid::DATA,
            content,
            detached: true,
            signers: Vec::new(),
            certificates: Vec::new(),
            crls: Vec::new(),
            signer_certificates: true,
            pkcs7: false,
        }
    }

    /// Writes the PKCS #7 v1.5 form `openssl smime -sign` writes, which
    /// gives each digest algorithm identifier NULL parameters (RFC 2315
    /// section 9.1; RFC 3370 section 2.1 lets a reader take either).
    #[must_use]
    pub fn pkcs7(mut self) -> Self {
        self.pkcs7 = true;
        self
    }

    /// Declares the content of type `content_type` (`-econtent_type`).
    #[must_use]
    pub fn content_type(mut self, content_type: ObjectIdentifier) -> Self {
        self.content_type = content_type;
        self
    }

    /// Carries the content in the message (`-nodetach`).
    #[must_use]
    pub fn attached(mut self) -> Self {
        self.detached = false;
        self
    }

    /// Adds a signer.
    #[must_use]
    pub fn signer(mut self, signer: Signer<'a>) -> Self {
        self.signers.push(signer);
        self
    }

    /// Adds a certificate to carry (`-certfile`).
    #[must_use]
    pub fn certificate(mut self, certificate: Certificate) -> Self {
        self.certificates.push(certificate);
        self
    }

    /// Adds a CRL to carry.
    #[must_use]
    pub fn crl(mut self, crl: CertificateRevocationList) -> Self {
        self.crls.push(crl);
        self
    }

    /// Leaves the signers' certificates out (`-nocerts`).
    #[must_use]
    pub fn no_signer_certificates(mut self) -> Self {
        self.signer_certificates = false;
        self
    }

    /// Signs, drawing randomness from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedAlgorithm`] for a digest or key CMS does not
    /// sign with here, [`Error::NoSubjectKeyIdentifier`] for a `-keyid`
    /// signer whose certificate has none, [`Error::KeyMismatch`] when a key
    /// cannot sign under its algorithm, and [`Error::Signing`] when `rng`
    /// fails.
    pub fn sign(&self, rng: &mut dyn Rng) -> Result<ContentInfo, Error> {
        let mut signer_infos = Vec::with_capacity(self.signers.len());
        for signer in &self.signers {
            signer_infos.push(signer.sign(
                &self.content_type,
                self.content,
                self.pkcs7,
                Randomness::Drawn(&mut *rng),
            )?);
        }
        self.assemble(signer_infos)
    }

    /// Signs deterministically: ML-DSA's and SLH-DSA's deterministic
    /// variants and the RFC 6979 ECDSA nonce (`-keyopt nonce-type:1`).
    ///
    /// # Errors
    ///
    /// The errors of [`SignedDataBuilder::sign`] other than the
    /// generator's, and [`Error::UnsupportedKey`] for an RSA signer, whose
    /// private operation needs a generator for blinding.
    pub fn sign_deterministic(&self) -> Result<ContentInfo, Error> {
        let signer_infos = self
            .signers
            .iter()
            .map(|signer| {
                signer.sign(
                    &self.content_type,
                    self.content,
                    self.pkcs7,
                    Randomness::Deterministic,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.assemble(signer_infos)
    }

    fn assemble(&self, signer_infos: Vec<SignerInfo>) -> Result<ContentInfo, Error> {
        let mut certificates: Vec<Certificate> = Vec::new();
        let signer_certificates = self
            .signers
            .iter()
            .filter(|_| self.signer_certificates)
            .map(|signer| signer.certificate);
        for certificate in signer_certificates.chain(&self.certificates) {
            if !certificates.contains(certificate) {
                certificates.push(certificate.clone());
            }
        }
        let digest_algorithms = signer_infos
            .iter()
            .map(|signer| signer.digest_algorithm().clone())
            .collect();
        let content = (!self.detached).then(|| self.content.to_vec());
        let signed = SignedData::assemble(
            digest_algorithms,
            EncapsulatedContentInfo::new(self.content_type.clone(), content),
            choices(certificates),
            crl_choices(self.crls.clone()),
            signer_infos,
        );
        finish(&signed)
    }
}

/// The certificates field: absent when there are none, as OpenSSL writes.
fn choices(certificates: Vec<Certificate>) -> Option<Vec<CertificateChoice>> {
    (!certificates.is_empty()).then(|| {
        certificates
            .into_iter()
            .map(|certificate| CertificateChoice::Certificate(Box::new(certificate)))
            .collect()
    })
}

fn crl_choices(crls: Vec<CertificateRevocationList>) -> Option<Vec<RevocationInfoChoice>> {
    (!crls.is_empty()).then(|| {
        crls.into_iter()
            .map(|crl| RevocationInfoChoice::Crl(Box::new(crl)))
            .collect()
    })
}

/// Writes `signed` in a ContentInfo and reads it back, so the message
/// built and the message read are one value.
fn finish(signed: &SignedData) -> Result<ContentInfo, Error> {
    let mut writer = Writer::new();
    writer.sequence(|w| {
        w.write(&oid::SIGNED_DATA);
        w.explicit(0, |w| signed.encode(w));
    });
    ContentInfo::from_built(writer.into_vec())
}

impl ContentInfo {
    /// A SignedData message that only carries certificates and CRLs, with
    /// no content and no signer: the "certs-only" form of
    /// `openssl crl2pkcs7` and `openssl cms -sign` with no signer (RFC
    /// 5652 section 5.2 note, RFC 8551 section 3.6).
    ///
    /// # Errors
    ///
    /// [`Error::Der`] only if a certificate or CRL cannot be written,
    /// which one that parsed never makes happen.
    pub fn certificates_only(
        certificates: &[Certificate],
        crls: &[CertificateRevocationList],
    ) -> Result<Self, Error> {
        let signed = SignedData::assemble(
            Vec::new(),
            EncapsulatedContentInfo::new(oid::DATA, None),
            choices(certificates.to_vec()),
            crl_choices(crls.to_vec()),
            Vec::new(),
        );
        finish(&signed)
    }
}
