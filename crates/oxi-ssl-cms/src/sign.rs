//! Building SignedData: one [`Signer`] per signer, and a
//! [`SignedDataBuilder`] that signs the content with each and writes the
//! message the way `openssl cms -sign` 4.1.1 writes it.

use alloc::boxed::Box;
use alloc::vec::Vec;

use oxi_ssl_asn1::{DateTime, ObjectIdentifier, Writer};
use oxi_ssl_hash::{Algorithm as Digest, Hasher};
use oxi_ssl_pkcs::{KeyAlgorithm, PrivateKey};
use oxi_ssl_rand::Rng;
use oxi_ssl_x509::{Certificate, CertificateRevocationList};

use crate::algorithm::{self, AlgorithmIdentifier, PssSalt, PssSettings, RsaPadding};
use crate::attribute::{self, AlgorithmProtection, Attribute, Attributes, SigningCertificate};
use crate::error::ContentFailure;
use crate::signed_data::{
    CertificateChoice, CertificateIdentifier, EncapsulatedContentInfo, RevocationInfoChoice,
    SignerInfo,
};
use crate::{ContentInfo, Error, SignedData, oid, verify};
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
    pss: PssSettings,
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
            pss: PssSettings::default(),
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

    /// Signs RSASSA-PSS with a salt of `salt` (`-keyopt rsa_pss_saltlen`)
    /// rather than one as long as the digest. A salt of 0 makes the
    /// signature deterministic.
    #[must_use]
    pub fn pss_salt_length(mut self, salt: PssSalt) -> Self {
        self.pss.salt = Some(salt);
        self
    }

    /// Signs RSASSA-PSS with MGF1 over `digest` (`-keyopt rsa_mgf1_md`)
    /// rather than the signer's digest.
    #[must_use]
    pub fn mgf1_digest(mut self, digest: Digest) -> Self {
        self.pss.mgf1 = Some(digest);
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

    /// The digest algorithm identifier the signer writes: with NULL
    /// parameters in PKCS #7.
    fn digest_algorithm(&self, pkcs7: bool) -> Result<AlgorithmIdentifier, Error> {
        let digest = self.chosen_digest()?;
        let identifier =
            AlgorithmIdentifier::for_digest(digest).ok_or(Error::UnsupportedAlgorithm)?;
        Ok(if pkcs7 {
            AlgorithmIdentifier::with_parameters(identifier.oid().clone(), alloc::vec![0x05, 0x00])
        } else {
            identifier
        })
    }

    /// The SignerInfo over the content `source` gives, of type
    /// `content_type`.
    fn sign(
        &self,
        content_type: &ObjectIdentifier,
        source: Source<'_>,
        pkcs7: bool,
        randomness: Randomness<'_>,
    ) -> Result<SignerInfo, Error> {
        let digest = self.chosen_digest()?;
        let digest_algorithm = self.digest_algorithm(pkcs7)?;
        let signature_algorithm =
            algorithm::signature_algorithm(self.key, digest, self.padding, self.pss)?;
        let sid = CertificateIdentifier::for_certificate(self.certificate, self.by_key_id)?;
        let signed = if self.attributes {
            Some(self.signed_attributes(
                content_type,
                &source.digest(digest)?,
                digest,
                &digest_algorithm,
                &signature_algorithm,
            )?)
        } else {
            None
        };
        let der;
        let message = match &signed {
            Some(attributes) => {
                der = attributes.to_der();
                der.as_slice()
            }
            None => source.content()?,
        };
        let signature =
            algorithm::sign(self.key, &signature_algorithm, digest, message, randomness)?;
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
        message_digest: &[u8],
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
            attribute::message_digest_value(message_digest),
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

/// The content a signer signs: the content itself, or, for content that
/// came in pieces, its digests and, when a signer signs without attributes,
/// the pieces kept; or a digest given in place of the content, which every
/// signer takes as its message digest whatever its digest algorithm.
#[derive(Clone, Copy)]
enum Source<'c> {
    Content(&'c [u8]),
    Streamed {
        digests: &'c [(Digest, Vec<u8>)],
        content: Option<&'c [u8]>,
    },
    Given(&'c [u8]),
}

impl Source<'_> {
    /// The content's digest under `digest`.
    fn digest(self, digest: Digest) -> Result<Vec<u8>, Error> {
        match self {
            Self::Content(content) => Ok(algorithm::digest(digest, content)),
            Self::Streamed { digests, .. } => digests
                .iter()
                .find(|(algorithm, _)| *algorithm == digest)
                .map(|(_, value)| value.clone())
                .ok_or(Error::UnsupportedAlgorithm),
            Self::Given(value) => Ok(value.to_vec()),
        }
    }

    /// The content itself, which a signature without attributes covers.
    fn content(&self) -> Result<&[u8], Error> {
        match self {
            Self::Content(content) => Ok(content),
            Self::Streamed { content, .. } => content.ok_or(Error::NoContent),
            Self::Given(_) => Err(Error::OperationUnsupported),
        }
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
#[derive(Clone)]
pub struct SignedDataBuilder<'a> {
    content_type: ObjectIdentifier,
    content: &'a [u8],
    detached: bool,
    signers: Vec<Signer<'a>>,
    certificates: Vec<Certificate>,
    crls: Vec<CertificateRevocationList>,
    signer_certificates: bool,
    pkcs7: bool,
    given_digest: Option<&'a [u8]>,
}

/// The content is left out, as a builder that encrypts leaves it out.
impl core::fmt::Debug for SignedDataBuilder<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignedDataBuilder")
            .field("content_type", &self.content_type)
            .field("content", &crate::decrypt::Redacted)
            .field("detached", &self.detached)
            .field("signers", &self.signers)
            .field("certificates", &self.certificates)
            .field("crls", &self.crls)
            .field("signer_certificates", &self.signer_certificates)
            .field("pkcs7", &self.pkcs7)
            .field("given_digest", &self.given_digest)
            .finish()
    }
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
            given_digest: None,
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

    /// Signs `digest` in place of the content, as `openssl cms -sign
    /// -digest` does: each signer's message-digest attribute holds it as
    /// given, whatever its length and the signer's digest algorithm, and
    /// the message is detached, since there is no content to carry. A
    /// signer without attributes signs the content itself, so it fails
    /// with [`Error::OperationUnsupported`].
    #[must_use]
    pub fn message_digest(mut self, digest: &'a [u8]) -> Self {
        self.given_digest = Some(digest);
        self.detached = true;
        self
    }

    /// The content the signers sign: the builder's, or the digest given.
    fn source(&self) -> Source<'a> {
        match self.given_digest {
            Some(digest) => Source::Given(digest),
            None => Source::Content(self.content),
        }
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
        let signer_infos = self.signer_infos(self.source(), Some(rng))?;
        self.assemble(signer_infos, (!self.detached).then_some(self.content))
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
        let signer_infos = self.signer_infos(self.source(), None)?;
        self.assemble(signer_infos, (!self.detached).then_some(self.content))
    }

    /// Starts signing content that comes in pieces, as `openssl cms -sign
    /// -stream` reads it: [`SignedDataStream::update`] digests each piece
    /// as it arrives, so the content is never held whole, and the message
    /// is made without it, for the caller to write the content into. The
    /// builder's own content and [`SignedDataBuilder::attached`] are not
    /// used.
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
    /// let builder = SignedDataBuilder::new(&[]).signer(Signer::new(&certificate, &key)?);
    /// let mut stream = builder.stream()?;
    /// stream.update(b"hello, ");
    /// stream.update(b"world\n");
    /// let message = stream.sign_deterministic()?;
    ///
    /// let mut store = TrustStore::new();
    /// store.add(certificate);
    /// let mut options = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0)?);
    /// options.content = Some(b"hello, world\n");
    /// let signed = message.signed_data().expect("SignedData");
    /// assert!(signed.verify(&store, &options).is_ok());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedAlgorithm`] for a digest or key CMS does not
    /// sign with here, and [`Error::NoSubjectKeyIdentifier`] for a `-keyid`
    /// signer whose certificate has none: what would stop a signer is
    /// found before the content comes.
    pub fn stream(&self) -> Result<SignedDataStream<'_, 'a>, Error> {
        let mut digests: Vec<(Digest, Hasher)> = Vec::new();
        for signer in &self.signers {
            let digest = signer.chosen_digest()?;
            // What can stop a signer is found now, before any content goes
            // past: its identifier and its signature algorithm.
            CertificateIdentifier::for_certificate(signer.certificate, signer.by_key_id)?;
            algorithm::signature_algorithm(signer.key, digest, signer.padding, signer.pss)?;
            if !digests.iter().any(|(algorithm, _)| *algorithm == digest) {
                digests.push((digest, Hasher::new(digest)));
            }
        }
        let whole = self.signers.iter().any(|signer| !signer.attributes);
        Ok(SignedDataStream {
            builder: self,
            digests,
            content: whole.then(Vec::new),
        })
    }

    /// Each signer's SignerInfo over the content `source` gives, drawing
    /// from `rng`, or deterministically without one.
    fn signer_infos(
        &self,
        source: Source<'_>,
        mut rng: Option<&mut dyn Rng>,
    ) -> Result<Vec<SignerInfo>, Error> {
        let mut signer_infos = Vec::with_capacity(self.signers.len());
        for signer in &self.signers {
            let randomness = match rng.as_mut() {
                Some(rng) => Randomness::Drawn(&mut **rng),
                None => Randomness::Deterministic,
            };
            signer_infos.push(signer.sign(&self.content_type, source, self.pkcs7, randomness)?);
        }
        Ok(signer_infos)
    }

    /// The certificates the message carries: the signers', unless
    /// `-nocerts`, then the others, each once.
    fn carried_certificates(&self) -> Vec<Certificate> {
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
        certificates
    }

    /// The message of `signer_infos`, carrying `content` if any.
    fn assemble(
        &self,
        signer_infos: Vec<SignerInfo>,
        content: Option<&[u8]>,
    ) -> Result<ContentInfo, Error> {
        let digest_algorithms = signer_infos
            .iter()
            .map(|signer| signer.digest_algorithm().clone())
            .collect();
        let signed = SignedData::assemble(
            digest_algorithms,
            EncapsulatedContentInfo::new(self.content_type.clone(), content.map(<[u8]>::to_vec)),
            choices(self.carried_certificates()),
            crl_choices(self.crls.clone()),
            signer_infos,
            false,
        );
        finish(&signed)
    }
}

/// A [`SignedDataBuilder`]'s signature over content that comes in pieces
/// ([`SignedDataBuilder::stream`]).
///
/// A signer without attributes signs the content itself rather than a
/// digest of it (RFC 5652 section 5.4), so with one among the signers the
/// pieces are kept until it signs.
pub struct SignedDataStream<'b, 'a> {
    builder: &'b SignedDataBuilder<'a>,
    digests: Vec<(Digest, Hasher)>,
    content: Option<Vec<u8>>,
}

impl SignedDataStream<'_, '_> {
    /// Digests the next piece of the content.
    pub fn update(&mut self, piece: &[u8]) {
        for (_, hasher) in &mut self.digests {
            hasher.update(piece);
        }
        if let Some(content) = &mut self.content {
            content.extend_from_slice(piece);
        }
    }

    /// The message as it is before anyone signs: no content and no
    /// SignerInfo, but the version and digest algorithms the signers give
    /// it, so everything the signed message holds before its content. A
    /// writer that streams the content writes that part from this message.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedAlgorithm`] for a digest CMS does not sign with
    /// here.
    pub fn unsigned(&self) -> Result<ContentInfo, Error> {
        let builder = self.builder;
        let digest_algorithms = builder
            .signers
            .iter()
            .map(|signer| signer.digest_algorithm(builder.pkcs7))
            .collect::<Result<Vec<_>, _>>()?;
        let signed = SignedData::assemble(
            digest_algorithms,
            EncapsulatedContentInfo::new(builder.content_type.clone(), None),
            choices(builder.carried_certificates()),
            crl_choices(builder.crls.clone()),
            Vec::new(),
            builder.signers.iter().any(|signer| signer.by_key_id),
        );
        finish(&signed)
    }

    /// Signs the content the pieces made, drawing from `rng`, and writes
    /// the message without it.
    ///
    /// # Errors
    ///
    /// Those of [`SignedDataBuilder::sign`].
    pub fn sign(self, rng: &mut dyn Rng) -> Result<ContentInfo, Error> {
        self.sign_with(Some(rng))
    }

    /// Signs deterministically, as [`SignedDataBuilder::sign_deterministic`]
    /// does, and writes the message without the content.
    ///
    /// # Errors
    ///
    /// Those of [`SignedDataBuilder::sign_deterministic`].
    pub fn sign_deterministic(self) -> Result<ContentInfo, Error> {
        self.sign_with(None)
    }

    fn sign_with(self, rng: Option<&mut dyn Rng>) -> Result<ContentInfo, Error> {
        let digests: Vec<(Digest, Vec<u8>)> = self
            .digests
            .into_iter()
            .map(|(algorithm, mut hasher)| (algorithm, algorithm::finish(algorithm, &mut hasher)))
            .collect();
        let source = Source::Streamed {
            digests: &digests,
            content: self.content.as_deref(),
        };
        let signer_infos = self.builder.signer_infos(source, rng)?;
        self.builder.assemble(signer_infos, None)
    }
}

impl core::fmt::Debug for SignedDataStream<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignedDataStream")
            .field("builder", self.builder)
            .field(
                "digests",
                &self
                    .digests
                    .iter()
                    .map(|(digest, _)| *digest)
                    .collect::<Vec<_>>(),
            )
            .field("content", &self.content.as_ref().map(Vec::len))
            .finish()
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
            false,
        );
        finish(&signed)
    }
}

impl SignedData {
    /// The message with `signer` added, as `openssl cms -resign` adds one:
    /// the SignerInfos already there are kept as they are, and the new one
    /// copies the message digest of the first of them that signed
    /// attributes under the same digest, so the content itself is not
    /// needed. Its certificate is added unless `certificate` is unset
    /// (`-nocerts`). A signer without attributes gets OpenSSL's empty
    /// signature, which no verifier accepts.
    ///
    /// Unlike OpenSSL, which copies the digest unchecked, the new signer
    /// vouches only for a digest a valid signer signed: the SignerInfo it
    /// copies from must verify over its signed attributes under its own
    /// certificate, found among `certificates`, then the message's own,
    /// and when the content is at hand, `content` or else the message's
    /// own, the digest must be the content's.
    ///
    /// # Errors
    ///
    /// [`Error::NoMatchingDigest`] when no SignerInfo signed attributes
    /// under the signer's digest; for the SignerInfo copied from,
    /// [`Error::SignerCertificateNotFound`] when its certificate is
    /// missing, the errors of a signature check that fails
    /// ([`Error::SignatureFailure`], [`Error::AttributeError`],
    /// [`Error::UnsupportedAlgorithm`] and the like), and
    /// [`Error::ContentVerify`] when its digest is not the content's; and
    /// those of [`SignedDataBuilder::sign`].
    pub fn resign(
        &self,
        signer: &Signer<'_>,
        certificate: bool,
        content: Option<&[u8]>,
        certificates: &[Certificate],
        rng: &mut dyn Rng,
    ) -> Result<ContentInfo, Error> {
        self.resign_with(
            signer,
            certificate,
            content,
            certificates,
            Randomness::Drawn(rng),
        )
    }

    /// [`SignedData::resign`] with a deterministic signature, as
    /// [`SignedDataBuilder::sign_deterministic`] signs.
    ///
    /// # Errors
    ///
    /// Those of [`SignedData::resign`], and [`Error::UnsupportedKey`] for
    /// an RSA signer.
    pub fn resign_deterministic(
        &self,
        signer: &Signer<'_>,
        certificate: bool,
        content: Option<&[u8]>,
        certificates: &[Certificate],
    ) -> Result<ContentInfo, Error> {
        self.resign_with(
            signer,
            certificate,
            content,
            certificates,
            Randomness::Deterministic,
        )
    }

    fn resign_with(
        &self,
        signer: &Signer<'_>,
        certificate: bool,
        content: Option<&[u8]>,
        certificates: &[Certificate],
        randomness: Randomness<'_>,
    ) -> Result<ContentInfo, Error> {
        let content_type = self.encapsulated_content().content_type().clone();
        let info = if signer.attributes {
            let digest = signer.chosen_digest()?;
            let copied = self.vouched_digest(digest, content, certificates)?;
            signer.sign(&content_type, Source::Given(copied), false, randomness)?
        } else {
            SignerInfo::new(
                CertificateIdentifier::for_certificate(signer.certificate, signer.by_key_id)?,
                signer.digest_algorithm(false)?,
                None,
                algorithm::signature_algorithm(
                    signer.key,
                    signer.chosen_digest()?,
                    signer.padding,
                    signer.pss,
                )?,
                Vec::new(),
                None,
            )
        };
        let mut digest_algorithms = self.digest_algorithms().to_vec();
        digest_algorithms.push(info.digest_algorithm().clone());
        let mut certificates = self.certificate_choices().map(<[_]>::to_vec);
        if certificate && !self.certificates().any(|held| held == signer.certificate) {
            certificates
                .get_or_insert_with(Vec::new)
                .push(CertificateChoice::Certificate(Box::new(
                    signer.certificate.clone(),
                )));
        }
        let mut signer_infos = self.signer_infos().to_vec();
        signer_infos.push(info);
        let signed = SignedData::assemble(
            digest_algorithms,
            self.encapsulated_content().clone(),
            certificates,
            self.crl_choices().map(<[_]>::to_vec),
            signer_infos,
            false,
        );
        finish(&signed)
    }

    /// The message digest `-resign` copies: the first SignerInfo's under
    /// `digest`, once that SignerInfo's signature over its signed
    /// attributes verifies under its own certificate, found among
    /// `certificates` and then the message's own, and, when the content is
    /// at hand (`content`, or else the message's own), once the digest is
    /// the content's.
    fn vouched_digest(
        &self,
        digest: Digest,
        content: Option<&[u8]>,
        certificates: &[Certificate],
    ) -> Result<&[u8], Error> {
        let (index, source, copied) = self
            .signer_infos()
            .iter()
            .enumerate()
            .filter(|(_, existing)| existing.digest_algorithm().digest() == Some(digest))
            .find_map(|(index, existing)| {
                Some((
                    index,
                    existing,
                    existing.signed_attributes()?.message_digest()?,
                ))
            })
            .ok_or(Error::NoMatchingDigest)?;
        let certificate = certificates
            .iter()
            .chain(self.certificates())
            .find(|certificate| source.sid().matches(certificate))
            .ok_or(Error::SignerCertificateNotFound { signer: index })?;
        verify::check_attributes(
            source,
            certificate,
            self.encapsulated_content().content_type(),
        )
        .map_err(|error| verify::with_signer(error, index))?;
        if let Some(content) = content.or(self.encapsulated_content().content())
            && algorithm::digest(digest, content).as_slice() != copied
        {
            return Err(Error::ContentVerify {
                signer: index,
                cause: ContentFailure::Mismatch,
            });
        }
        Ok(copied)
    }
}

#[cfg(test)]
mod tests {
    use oxi_ssl_asn1::DateTime;
    use oxi_ssl_pkcs::PrivateKey;
    use oxi_ssl_pkey::ed25519::SigningKey;
    use oxi_ssl_x509::{
        Algorithm, AttributeValue, Certificate, CertificateBuilder, Name, SerialNumber, TrustStore,
        Validity, name::attribute,
    };

    use crate::{SignedDataBuilder, Signer, VerifyOptions};

    fn signer_parts() -> (Certificate, PrivateKey) {
        let key = PrivateKey::from(SigningKey::from_seed(&[7; 32]));
        let name = Name::from_attributes([(
            attribute::COMMON_NAME,
            AttributeValue::Utf8("signer".into()),
        )]);
        let validity = Validity::new(
            DateTime::new(2026, 1, 1, 0, 0, 0).expect("time"),
            DateTime::new(2036, 1, 1, 0, 0, 0).expect("time"),
        );
        let serial = SerialNumber::from_unsigned(&[1]).expect("serial");
        let certificate =
            CertificateBuilder::new(serial, name.clone(), validity, name, &key.public_key())
                .sign_deterministic(
                    &key,
                    Algorithm::for_key(key.algorithm(), None).expect("Ed25519"),
                )
                .expect("certificate");
        (certificate, key)
    }

    #[test]
    fn content_signed_in_pieces_is_the_content_signed_whole() {
        let (certificate, key) = signer_parts();
        let content: Vec<u8> = (0..10_000u32).map(|at| (at * 31) as u8).collect();
        let time = DateTime::new(2026, 12, 6, 12, 0, 0).expect("time");
        let with_attributes = Signer::new(&certificate, &key)
            .expect("signer")
            .signing_time(time);
        let without = Signer::new(&certificate, &key)
            .expect("signer")
            .no_attributes();
        let by_key_id =
            SignedDataBuilder::new(&content).signer(without.clone().subject_key_identifier());
        assert_eq!(
            by_key_id.stream().err(),
            Some(crate::Error::NoSubjectKeyIdentifier),
            "found before the content comes"
        );
        for signers in [
            vec![with_attributes.clone()],
            vec![without.clone()],
            vec![with_attributes, without],
        ] {
            let builder = signers
                .iter()
                .fold(SignedDataBuilder::new(&content), |builder, signer| {
                    builder.signer(signer.clone())
                });
            let whole = builder.sign_deterministic().expect("signs whole");
            let mut stream = builder.stream().expect("starts");
            let unsigned = stream.unsigned().expect("the message before signing");
            for piece in content.chunks(4093) {
                stream.update(piece);
            }
            let streamed = stream.sign_deterministic().expect("signs");
            assert_eq!(streamed.to_ber(), whole.to_ber());
            let (unsigned, whole) = (
                unsigned.signed_data().expect("SignedData"),
                whole.signed_data().expect("SignedData"),
            );
            assert_eq!(unsigned.version(), whole.version());
            assert_eq!(unsigned.digest_algorithms(), whole.digest_algorithms());
            let mut store = TrustStore::new();
            store.add(certificate.clone());
            let mut options = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0).expect("time"));
            options.content = Some(&content);
            assert!(whole.verify(&store, &options).is_ok());
        }
    }
}
