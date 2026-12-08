//! Verifying SignedData as `openssl cms -verify` does: find each signer's
//! certificate, validate its path, check the signed attributes and their
//! signature, then check the content against every signer.

use alloc::vec::Vec;

use oxi_ssl_asn1::{DateTime, ObjectIdentifier};
use oxi_ssl_x509::{Certificate, Purpose, TrustStore};

use crate::algorithm;
use crate::error::ContentFailure;
use crate::{Attributes, Error, SignedData, SignerInfo};

/// The options of `openssl cms -verify`.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct VerifyOptions<'a> {
    /// The detached content (`-content`). It takes the place of any
    /// content the message carries, as OpenSSL's does.
    pub content: Option<&'a [u8]>,
    /// More certificates (`-certfile`): searched first for the signers,
    /// and used as untrusted intermediates.
    pub certificates: &'a [Certificate],
    /// Whether the message's own certificates are left out of the search
    /// for signers (`-nointern`); they still serve as intermediates.
    pub no_intern: bool,
    /// Whether the message's own certificates are left out of the
    /// intermediates path validation may use (`-nochain`); they are still
    /// searched for signers.
    pub no_chain: bool,
    /// Whether the signers' certificate paths go unchecked (`-noverify`).
    pub no_verify: bool,
    /// Whether no signature is checked (`-nosigs`): neither the attributes
    /// nor the content.
    pub no_signatures: bool,
    /// Whether the signed attributes and their signature go unchecked
    /// (`-no_attr_verify`).
    pub no_attribute_verify: bool,
    /// Whether the content goes unchecked (`-no_content_verify`).
    pub no_content_verify: bool,
    /// Whether each signer must carry an ESS signing-certificate attribute
    /// that names its certificate (`-cades`).
    pub signing_certificate: bool,
    /// Path validation: the time, the purpose (S/MIME signing unless
    /// changed), `-partial_chain`, and the rest of the verification
    /// options.
    pub path: oxi_ssl_x509::VerifyOptions,
}

impl<'a> VerifyOptions<'a> {
    /// The defaults of `openssl cms -verify` at `time`: every check on,
    /// and paths validated for the `smimesign` purpose.
    pub fn new(time: DateTime) -> Self {
        let mut path = oxi_ssl_x509::VerifyOptions::new(time);
        path.purpose = Some(Purpose::SmimeSign);
        Self {
            content: None,
            certificates: &[],
            no_intern: false,
            no_chain: false,
            no_verify: false,
            no_signatures: false,
            no_attribute_verify: false,
            no_content_verify: false,
            signing_certificate: false,
            path,
        }
    }
}

/// A message that verified.
#[derive(Clone, Debug)]
pub struct Verified<'a> {
    content: &'a [u8],
    signers: Vec<Certificate>,
}

impl<'a> Verified<'a> {
    /// The signed content.
    pub fn content(&self) -> &'a [u8] {
        self.content
    }

    /// Each signer's certificate, in the order of the SignerInfos
    /// (`-signer` writes them).
    pub fn signers(&self) -> &[Certificate] {
        &self.signers
    }
}

impl SignedData {
    /// Verifies the message against `store` as `openssl cms -verify` 4.1.1
    /// does, in its order: the content must be present; the message must
    /// have a signer, whatever checks `options` turn off; every signer's
    /// certificate must be found, first among `options.certificates`, then
    /// among the message's own; each signer's path is validated; each
    /// signer's attributes are checked and their signature verified; then
    /// the content is checked against each signer.
    ///
    /// # Errors
    ///
    /// The first failure, with the signer it concerns:
    /// [`Error::NoContent`], [`Error::NoSigners`],
    /// [`Error::SignerCertificateNotFound`],
    /// [`Error::CertificateVerify`], [`Error::AttributeError`],
    /// [`Error::SignatureFailure`], [`Error::UnsupportedPadding`],
    /// [`Error::ContentVerify`], and [`Error::UnsupportedAlgorithm`] for a
    /// digest or signature algorithm oxi-ssl does not verify.
    pub fn verify<'a>(
        &'a self,
        store: &TrustStore,
        options: &VerifyOptions<'a>,
    ) -> Result<Verified<'a>, Error> {
        let content = options
            .content
            .or(self.encapsulated_content().content())
            .ok_or(Error::NoContent)?;
        if self.signer_infos().is_empty() {
            return Err(Error::NoSigners);
        }
        let signers = self
            .signer_infos()
            .iter()
            .enumerate()
            .map(|(index, signer)| {
                self.signer_certificate(signer, options)
                    .cloned()
                    .ok_or(Error::SignerCertificateNotFound { signer: index })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if !options.no_verify {
            let untrusted = self.untrusted(options);
            for (index, certificate) in signers.iter().enumerate() {
                oxi_ssl_x509::verify(certificate, &untrusted, store, &options.path).map_err(
                    |error| Error::CertificateVerify {
                        signer: index,
                        error,
                    },
                )?;
            }
        }
        if options.signing_certificate {
            for (index, (signer, certificate)) in
                self.signer_infos().iter().zip(&signers).enumerate()
            {
                check_signing_certificate(signer, certificate, index)?;
            }
        }
        if !options.no_signatures {
            if !options.no_attribute_verify {
                for (index, (signer, certificate)) in
                    self.signer_infos().iter().zip(&signers).enumerate()
                {
                    check_attributes(
                        signer,
                        certificate,
                        self.encapsulated_content().content_type(),
                    )
                    .map_err(|error| with_signer(error, index))?;
                }
            }
            if !options.no_content_verify {
                for (index, (signer, certificate)) in
                    self.signer_infos().iter().zip(&signers).enumerate()
                {
                    check_content(signer, certificate, content).map_err(|cause| match cause {
                        Failure::Content(cause) => Error::ContentVerify {
                            signer: index,
                            cause,
                        },
                        Failure::Other(error) => with_signer(error, index),
                    })?;
                }
            }
        }
        Ok(Verified { content, signers })
    }

    /// The untrusted certificates path validation may use: `-certfile`'s,
    /// then, unless `-nochain`, the message's own.
    pub(crate) fn untrusted(&self, options: &VerifyOptions<'_>) -> Vec<Certificate> {
        let mut untrusted: Vec<Certificate> = options.certificates.to_vec();
        if !options.no_chain {
            untrusted.extend(self.certificates().cloned());
        }
        untrusted
    }

    /// Verifies each signer on its own, as `openssl cms -verify
    /// -verify_partial` 4.1.1 does: the content must be present, the
    /// message must have a signer, and every signer's certificate must be
    /// found, as for [`SignedData::verify`]; then each signer's path is
    /// validated, its attributes checked, and the content checked against
    /// it, each step skipped once one has failed for that signer or when
    /// `options` turn it off. The message verifies when one signer passes
    /// (see [`SignerVerification::passed`]); the first failure, in the
    /// order [`SignedData::verify`] checks, is reported with the others.
    ///
    /// # Errors
    ///
    /// [`Error::NoContent`], [`Error::NoSigners`] and
    /// [`Error::SignerCertificateNotFound`], which end the check for every
    /// signer.
    pub fn verify_each<'a>(
        &'a self,
        store: &TrustStore,
        options: &VerifyOptions<'a>,
    ) -> Result<PartialVerification<'a>, Error> {
        let content = options
            .content
            .or(self.encapsulated_content().content())
            .ok_or(Error::NoContent)?;
        if self.signer_infos().is_empty() {
            return Err(Error::NoSigners);
        }
        let mut signers = self
            .signer_infos()
            .iter()
            .enumerate()
            .map(|(index, signer)| {
                self.signer_certificate(signer, options)
                    .cloned()
                    .map(|certificate| SignerVerification {
                        certificate,
                        path: Step::Skipped,
                        attributes: Step::Skipped,
                        content: Step::Skipped,
                    })
                    .ok_or(Error::SignerCertificateNotFound { signer: index })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if !options.no_verify {
            let untrusted = self.untrusted(options);
            for (index, outcome) in signers.iter_mut().enumerate() {
                outcome.path = match oxi_ssl_x509::verify(
                    &outcome.certificate,
                    &untrusted,
                    store,
                    &options.path,
                ) {
                    Ok(_) => Step::Passed,
                    Err(error) => Step::Failed(Error::CertificateVerify {
                        signer: index,
                        error,
                    }),
                };
            }
        }
        let infos = self.signer_infos();
        if options.signing_certificate {
            for (index, (signer, outcome)) in infos.iter().zip(signers.iter_mut()).enumerate() {
                if !outcome.failed()
                    && let Err(error) =
                        check_signing_certificate(signer, &outcome.certificate, index)
                {
                    outcome.attributes = Step::Failed(error);
                }
            }
        }
        if !options.no_signatures {
            let content_type = self.encapsulated_content().content_type();
            for (index, (signer, outcome)) in infos.iter().zip(signers.iter_mut()).enumerate() {
                if options.no_attribute_verify || outcome.failed() {
                    continue;
                }
                outcome.attributes =
                    match check_attributes(signer, &outcome.certificate, content_type) {
                        Ok(()) => Step::Passed,
                        Err(error) => Step::Failed(with_signer(error, index)),
                    };
            }
            for (index, (signer, outcome)) in infos.iter().zip(signers.iter_mut()).enumerate() {
                if options.no_content_verify || outcome.failed() {
                    continue;
                }
                outcome.content = match check_content(signer, &outcome.certificate, content) {
                    Ok(()) => Step::Passed,
                    Err(Failure::Content(cause)) => Step::Failed(Error::ContentVerify {
                        signer: index,
                        cause,
                    }),
                    Err(Failure::Other(error)) => Step::Failed(with_signer(error, index)),
                };
            }
        }
        Ok(PartialVerification { content, signers })
    }

    /// The certificate `signer` names: from `options.certificates` first,
    /// then, unless `-nointern`, the message's own.
    fn signer_certificate<'c>(
        &'c self,
        signer: &SignerInfo,
        options: &VerifyOptions<'c>,
    ) -> Option<&'c Certificate> {
        let own = self.certificates().filter(|_| !options.no_intern);
        options
            .certificates
            .iter()
            .chain(own)
            .find(|certificate| signer.sid().matches(certificate))
    }
}

/// How one step of a signer's check came out.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Step {
    /// The step ran and passed.
    Passed,
    /// The step ran and failed.
    Failed(Error),
    /// The step did not run: the options turned it off, or a step before
    /// it failed.
    Skipped,
}

impl Step {
    /// Whether the step ran and passed.
    pub fn passed(&self) -> bool {
        *self == Self::Passed
    }
}

/// One signer's outcome under [`SignedData::verify_each`].
#[derive(Clone, Debug)]
pub struct SignerVerification {
    certificate: Certificate,
    path: Step,
    attributes: Step,
    content: Step,
}

impl SignerVerification {
    /// The signer's certificate.
    pub fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    /// Path validation.
    pub fn path(&self) -> &Step {
        &self.path
    }

    /// The signed attributes and their signature (with `-cades`, the
    /// signing-certificate attribute first).
    pub fn attributes(&self) -> &Step {
        &self.attributes
    }

    /// The content against the signer.
    pub fn content(&self) -> &Step {
        &self.content
    }

    /// Whether no step failed: steps the options turned off count as
    /// passed, as OpenSSL counts them.
    pub fn passed(&self) -> bool {
        !self.failed()
    }

    fn failed(&self) -> bool {
        [&self.path, &self.attributes, &self.content]
            .into_iter()
            .any(|step| matches!(step, Step::Failed(_)))
    }

    /// The first failure, in the order the steps run.
    pub fn error(&self) -> Option<&Error> {
        [&self.path, &self.attributes, &self.content]
            .into_iter()
            .find_map(|step| match step {
                Step::Failed(error) => Some(error),
                _ => None,
            })
    }
}

/// What [`SignedData::verify_each`] found.
#[derive(Clone, Debug)]
pub struct PartialVerification<'a> {
    content: &'a [u8],
    signers: Vec<SignerVerification>,
}

impl<'a> PartialVerification<'a> {
    /// The signed content.
    pub fn content(&self) -> &'a [u8] {
        self.content
    }

    /// Each signer's outcome, in the order of the SignerInfos.
    pub fn signers(&self) -> &[SignerVerification] {
        &self.signers
    }

    /// Whether one signer passed, which makes the message verify.
    pub fn verified(&self) -> bool {
        self.signers.iter().any(SignerVerification::passed)
    }

    /// The first failure, in the order [`SignedData::verify`] checks:
    /// every signer's path, then every signer's attributes, then every
    /// signer's content.
    pub fn first_error(&self) -> Option<&Error> {
        let steps: [fn(&SignerVerification) -> &Step; 3] = [
            SignerVerification::path,
            SignerVerification::attributes,
            SignerVerification::content,
        ];
        steps.iter().find_map(|step| {
            self.signers.iter().find_map(|signer| match step(signer) {
                Step::Failed(error) => Some(error),
                _ => None,
            })
        })
    }
}

/// Gives a signer-less failure its signer.
pub(crate) fn with_signer(error: Error, signer: usize) -> Error {
    match error {
        Error::InvalidSignature => Error::SignatureFailure { signer },
        Error::AttributeError { .. } => Error::AttributeError { signer },
        other => other,
    }
}

/// The `-cades` check (openssl-cms(1), CAdES-BES): an ESS
/// signing-certificate attribute whose first ESSCertID names the signer's
/// certificate.
fn check_signing_certificate(
    signer: &SignerInfo,
    certificate: &Certificate,
    index: usize,
) -> Result<(), Error> {
    let value = signer
        .signed_attributes()
        .map(Attributes::signing_certificate)
        .transpose()
        .ok()
        .flatten()
        .flatten()
        .ok_or(Error::MissingSigningCertificate { signer: index })?;
    if value
        .certs
        .first()
        .is_some_and(|id| id.matches(certificate))
    {
        Ok(())
    } else {
        Err(Error::EssCertIdNotFound { signer: index })
    }
}

/// The attribute step for one signer: RFC 5652 section 11's rules, the
/// content type against `content_type`, the eContentType (section 11.1),
/// an algorithm protection attribute against the SignerInfo's algorithms
/// (RFC 6211 section 3.1), and the signature over the attributes. A
/// signer without attributes passes it.
///
/// OpenSSL checks neither the content type's value nor algorithm
/// protection; both RFCs make a mismatch fail, an honest signer never
/// writes one, and oxi-ssl refuses it with OpenSSL's reason for the
/// attribute rules it does check.
pub(crate) fn check_attributes(
    signer: &SignerInfo,
    certificate: &Certificate,
    content_type: &ObjectIdentifier,
) -> Result<(), Error> {
    let Some(attributes) = signer.signed_attributes() else {
        return Ok(());
    };
    let unsigned_ok = signer
        .unsigned_attributes()
        .is_none_or(|unsigned| unsigned.follows_rules(false));
    let protected = match attributes.algorithm_protection() {
        Ok(None) => true,
        Ok(Some(protection)) => {
            protection.protects(signer.digest_algorithm(), signer.signature_algorithm())
        }
        Err(_) => false,
    };
    if !attributes.follows_rules(true)
        || !unsigned_ok
        || attributes.content_type().as_ref() != Some(content_type)
        || !protected
    {
        return Err(Error::AttributeError { signer: 0 });
    }
    let key = certificate.public_key()?;
    let digest = signer
        .digest_algorithm()
        .digest()
        .ok_or(Error::UnsupportedAlgorithm)?;
    algorithm::verify(
        &key,
        signer.signature_algorithm(),
        digest,
        &attributes.to_der(),
        signer.signature(),
    )
}

/// How the content step failed.
enum Failure {
    Content(ContentFailure),
    Other(Error),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Other(error)
    }
}

/// The content step for one signer: the message digest against the
/// content's, or the signature over the content when there are no signed
/// attributes.
fn check_content(
    signer: &SignerInfo,
    certificate: &Certificate,
    content: &[u8],
) -> Result<(), Failure> {
    let digest = signer
        .digest_algorithm()
        .digest()
        .ok_or(Error::UnsupportedAlgorithm)?;
    match signer.signed_attributes() {
        Some(attributes) => {
            let sent = attributes
                .message_digest()
                .ok_or(Failure::Content(ContentFailure::MessageDigestUnreadable))?;
            let computed = algorithm::digest(digest, content);
            if sent.len() != computed.len() {
                return Err(Failure::Content(ContentFailure::MessageDigestWrongLength));
            }
            if sent == computed.as_slice() {
                Ok(())
            } else {
                Err(Failure::Content(ContentFailure::Mismatch))
            }
        }
        None => {
            let key = certificate.public_key().map_err(Error::from)?;
            match algorithm::verify(
                &key,
                signer.signature_algorithm(),
                digest,
                content,
                signer.signature(),
            ) {
                Ok(()) => Ok(()),
                Err(Error::InvalidSignature) => Err(Failure::Content(ContentFailure::Mismatch)),
                Err(other) => Err(Failure::Other(other)),
            }
        }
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

    use crate::{Error, SignedDataBuilder, Signer, VerifyOptions};

    fn name(common_name: &str) -> Name {
        Name::from_attributes([(
            attribute::COMMON_NAME,
            AttributeValue::Utf8(common_name.into()),
        )])
    }

    /// A certificate for the key of `seed`, issued by `issuer` with serial
    /// number 77.
    fn issued(seed: u8, issuer: &PrivateKey, subject: &str) -> (Certificate, PrivateKey) {
        let key = PrivateKey::from(SigningKey::from_seed(&[seed; 32]));
        let validity = Validity::new(
            DateTime::new(2026, 1, 1, 0, 0, 0).expect("time"),
            DateTime::new(2036, 1, 1, 0, 0, 0).expect("time"),
        );
        let certificate = CertificateBuilder::new(
            SerialNumber::from_unsigned(&[77]).expect("serial"),
            name("ca"),
            validity,
            name(subject),
            &key.public_key(),
        )
        .sign_deterministic(
            issuer,
            Algorithm::for_key(issuer.algorithm(), None).expect("Ed25519"),
        )
        .expect("certificate");
        (certificate, key)
    }

    /// Two certificates from one issuer with one serial number: a signer
    /// is looked for among `-certfile`'s certificates before the message's,
    /// so `-certfile` with the other one makes the signature fail, as it
    /// does for both oracles, and without it the message verifies.
    #[test]
    fn certfile_certificates_are_searched_before_the_message_s_own() {
        let ca = PrivateKey::from(SigningKey::from_seed(&[1; 32]));
        let (signer, key) = issued(2, &ca, "sa");
        let (other, _) = issued(3, &ca, "sb");
        let message = SignedDataBuilder::new(b"hello\n")
            .attached()
            .signer(Signer::new(&signer, &key).expect("signer"))
            .sign_deterministic()
            .expect("signs");
        let signed = message.signed_data().expect("SignedData");
        let store = TrustStore::new();
        let mut options = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0).expect("time"));
        options.no_verify = true;
        assert!(signed.verify(&store, &options).is_ok());
        let certificates = [other];
        options.certificates = &certificates;
        assert_eq!(
            signed.verify(&store, &options).err(),
            Some(Error::SignatureFailure { signer: 0 })
        );
    }

    #[test]
    fn a_message_no_one_signed_never_verifies() {
        let message = SignedDataBuilder::new(b"hello\n")
            .attached()
            .sign_deterministic()
            .expect("a message with no signers");
        let signed = message.signed_data().expect("SignedData");
        assert!(signed.signer_infos().is_empty());
        let store = TrustStore::new();
        let mut options = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0).expect("time"));
        assert_eq!(
            signed.verify(&store, &options).err(),
            Some(Error::NoSigners)
        );
        options.no_verify = true;
        options.no_signatures = true;
        assert_eq!(
            signed.verify(&store, &options).err(),
            Some(Error::NoSigners)
        );
        assert_eq!(Error::NoSigners.reason(), "no signers");
    }

    #[test]
    fn missing_content_is_reported_before_missing_signers() {
        let message = SignedDataBuilder::new(b"hello\n")
            .sign_deterministic()
            .expect("a detached message with no signers");
        let signed = message.signed_data().expect("SignedData");
        let options = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0).expect("time"));
        assert_eq!(
            signed.verify(&TrustStore::new(), &options).err(),
            Some(Error::NoContent)
        );
    }
}
