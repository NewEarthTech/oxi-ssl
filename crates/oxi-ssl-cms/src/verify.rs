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
            let mut untrusted: Vec<Certificate> = options.certificates.to_vec();
            untrusted.extend(self.certificates().cloned());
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

/// Gives a signer-less failure its signer.
fn with_signer(error: Error, signer: usize) -> Error {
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
fn check_attributes(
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
