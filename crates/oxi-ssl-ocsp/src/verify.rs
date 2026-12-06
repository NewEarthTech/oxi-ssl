//! Verifying a response as `openssl ocsp -verify_other -CAfile` 4.1.1
//! does, and the typed status a verified response gives.

use alloc::vec::Vec;

use oxi_ssl_asn1::{DateTime, ObjectIdentifier, Reader};
use oxi_ssl_x509::{Certificate, CrlCheck, ExtendedKeyUsage, Purpose, TrustStore, VerifiedPath};

use crate::{
    BasicResponse, CertId, CertStatus, Error, OcspRequest, RevocationReason, SingleResponse, oid,
    time,
};

/// How a response is verified: the options of `openssl ocsp` that bear on
/// it.
///
/// The path options are those of `openssl verify` (`-attime`,
/// `-partial_chain`, `-crl_check`, `-purpose`, and the rest), with the
/// `ocsphelper` purpose unless the caller sets another.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct VerifyOptions<'a> {
    /// How the responder's certificate path is validated.
    pub path: oxi_ssl_x509::VerifyOptions,
    /// Certificates to look for the responder among, before the
    /// response's own (`-verify_other`).
    pub other_certificates: &'a [Certificate],
    /// Trust anchors trusted for OCSP signing, as `x509 -addtrust
    /// OCSPSigning` marks them ([`ocsp_signing_anchors`]): a responder
    /// whose path ends in one is authorized for any CA.
    pub ocsp_signing_anchors: &'a [Certificate],
    /// Takes a responder found among `other_certificates` as trusted, with
    /// no path validation and no authorization check (`-trust_other`).
    pub trust_other: bool,
    /// Ignores the response's certificates when looking for the responder
    /// (`-no_intern`).
    pub no_intern: bool,
    /// Skips the signature check (`-no_signature_verify`).
    pub no_signature_verify: bool,
    /// Skips the responder's path validation and the authorization check
    /// (`-no_cert_verify`).
    pub no_cert_verify: bool,
    /// Validates the responder's path with no intermediates: neither the
    /// response's certificates nor `other_certificates` (`-no_chain`).
    pub no_chain: bool,
    /// Skips the authorization check (`-no_cert_checks`).
    pub no_cert_checks: bool,
    /// Does not authorize a responder by its root's trust for OCSP
    /// signing (`-no_explicit`).
    pub no_explicit: bool,
}

impl VerifyOptions<'_> {
    /// The defaults of `openssl ocsp` at `time`.
    pub fn new(time: DateTime) -> Self {
        let mut path = oxi_ssl_x509::VerifyOptions::new(time);
        path.purpose = Some(Purpose::OcspHelper);
        Self {
            path,
            other_certificates: &[],
            ocsp_signing_anchors: &[],
            trust_other: false,
            no_intern: false,
            no_signature_verify: false,
            no_cert_verify: false,
            no_chain: false,
            no_cert_checks: false,
            no_explicit: false,
        }
    }
}

/// A response whose signature and responder checked out: the only way to
/// a [`Status`].
#[derive(Clone, Debug)]
pub struct Verified<'a> {
    response: &'a BasicResponse,
    signer: Certificate,
    path: Option<VerifiedPath>,
}

/// A certificate's status in a verified response, at a time inside the
/// response's validity window.
///
/// Matching on it names `unknown` apart from `good`: nothing here turns
/// an unknown, missing, or stale status into a good one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Not revoked, as far as the responder knows.
    Good,
    /// Revoked at `time`, for `reason` when the responder gave one.
    Revoked {
        /// revocationTime.
        time: DateTime,
        /// revocationReason.
        reason: Option<RevocationReason>,
    },
    /// The responder knows nothing of the certificate.
    Unknown,
}

/// The validity window a status must fall in (`-validity_period`,
/// `-status_age`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StatusCheck {
    /// The time the status must be valid at. The caller supplies it:
    /// `openssl ocsp` takes the clock, not `-attime`.
    pub time: DateTime,
    /// How far, in seconds, the clocks may disagree: thisUpdate may be
    /// this far ahead and nextUpdate this far behind (`-validity_period`,
    /// 300 by default).
    pub validity_period: u64,
    /// How old, in seconds, thisUpdate may be (`-status_age`); `None`
    /// checks no age.
    pub max_age: Option<u64>,
}

impl StatusCheck {
    /// The defaults of `openssl ocsp` at `time`: five minutes either way
    /// and no age limit.
    pub fn new(time: DateTime) -> Self {
        Self {
            time,
            validity_period: 300,
            max_age: None,
        }
    }
}

/// How a request's nonce and a response's compare (RFC 8954), as `openssl
/// ocsp` sorts them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceCheck {
    /// Both carry the same nonce.
    Matched,
    /// Neither carries one.
    BothAbsent,
    /// Only the response carries one, which is not an error.
    ResponseOnly,
    /// Only the request carries one: `openssl ocsp` warns "no nonce in
    /// response" and goes on.
    RequestOnly,
}

/// Compares the nonces of `request` and `response`: the nonce
/// extensions' values, whole.
///
/// # Errors
///
/// [`Error::NonceMismatch`] when both carry one and they differ.
pub fn check_nonce(request: &OcspRequest, response: &BasicResponse) -> Result<NonceCheck, Error> {
    match (request.nonce(), response.nonce()) {
        (Some(asked), Some(answered)) if asked == answered => Ok(NonceCheck::Matched),
        (Some(_), Some(_)) => Err(Error::NonceMismatch),
        (None, None) => Ok(NonceCheck::BothAbsent),
        (None, Some(_)) => Ok(NonceCheck::ResponseOnly),
        (Some(_), None) => Ok(NonceCheck::RequestOnly),
    }
}

impl SingleResponse {
    /// Checks thisUpdate and nextUpdate against `check`, in the order
    /// OpenSSL 4.1.1 checks them, and fails with the first that breaks.
    ///
    /// # Errors
    ///
    /// [`Error::StatusNotYetValid`], [`Error::StatusTooOld`],
    /// [`Error::StatusExpired`], or [`Error::NextUpdateBeforeThisUpdate`].
    pub fn check_validity(&self, check: &StatusCheck) -> Result<(), Error> {
        let now = i128::from(time::unix(check.time));
        let period = i128::from(check.validity_period);
        let this_update = i128::from(time::unix(self.this_update()));
        if this_update > now + period {
            return Err(Error::StatusNotYetValid);
        }
        if let Some(age) = check.max_age
            && this_update < now - i128::from(age)
        {
            return Err(Error::StatusTooOld);
        }
        if let Some(next_update) = self.next_update() {
            let next_update = i128::from(time::unix(next_update));
            if next_update < now - period {
                return Err(Error::StatusExpired);
            }
            if next_update < this_update {
                return Err(Error::NextUpdateBeforeThisUpdate);
            }
        }
        Ok(())
    }
}

/// Whether a certificate lists id-kp-OCSPSigning in its extended key
/// usage; anyExtendedKeyUsage does not count.
fn has_ocsp_signing(certificate: &Certificate) -> bool {
    certificate
        .extensions()
        .find::<ExtendedKeyUsage>()
        .ok()
        .flatten()
        .is_some_and(|usage| usage.0.contains(&oid::OCSP_SIGNING))
}

/// Whether a certificate carries id-pkix-ocsp-nocheck.
fn has_no_check(certificate: &Certificate) -> bool {
    certificate.extensions().get(&oid::NO_CHECK).is_some()
}

impl BasicResponse {
    /// Verifies the response as `openssl ocsp` 4.1.1 does: finds the
    /// responder's certificate by the responder ID, among
    /// `options.other_certificates` and then the response's own; checks
    /// the signature with its key; validates its path to `store`, with the
    /// response's certificates and `other_certificates` as intermediates;
    /// and checks that it may answer for the CertIDs (RFC 6960 section
    /// 4.2.2.2): it is the CA that issued them, or the CA issued it with
    /// id-kp-OCSPSigning, or its root is trusted for OCSP signing.
    ///
    /// A responder with id-pkix-ocsp-nocheck has its path validated with
    /// no CRL checks, as both oracles validate it (RFC 6960 section
    /// 4.2.2.2.1 exempts the responder's own certificate).
    ///
    /// # Errors
    ///
    /// The first failure, in that order: [`Error::SignerNotFound`],
    /// [`Error::SignatureFailure`] (or the key's error),
    /// [`Error::CertificateVerify`], [`Error::NoRevocationData`], or
    /// [`Error::RootCaNotTrusted`].
    pub fn verify(
        &self,
        store: &TrustStore,
        options: &VerifyOptions<'_>,
    ) -> Result<Verified<'_>, Error> {
        let in_others = options
            .other_certificates
            .iter()
            .find(|certificate| self.responder_id().names(certificate));
        let signer = in_others
            .or_else(|| {
                if options.no_intern {
                    None
                } else {
                    self.certificates()
                        .iter()
                        .find(|certificate| self.responder_id().names(certificate))
                }
            })
            .ok_or(Error::SignerNotFound)?;
        if !options.no_signature_verify {
            self.verify_signature(&signer.public_key()?)
                .map_err(|_| Error::SignatureFailure)?;
        }
        let mut path = None;
        if !options.no_cert_verify && !(options.trust_other && in_others.is_some()) {
            let mut untrusted: Vec<Certificate> = Vec::new();
            if !options.no_chain {
                untrusted.extend(self.certificates().iter().cloned());
                untrusted.extend(options.other_certificates.iter().cloned());
            }
            let verified = verify_path(signer, &untrusted, store, &options.path)?;
            if !options.no_cert_checks {
                self.check_authorization(signer, &verified, options)?;
            }
            path = Some(verified);
        }
        Ok(Verified {
            response: self,
            signer: signer.clone(),
            path,
        })
    }

    /// RFC 6960 section 4.2.2.2, as 4.1.1 applies it.
    fn check_authorization(
        &self,
        signer: &Certificate,
        path: &VerifiedPath,
        options: &VerifyOptions<'_>,
    ) -> Result<(), Error> {
        let first = self
            .responses()
            .first()
            .ok_or(Error::NoRevocationData)?
            .cert_id();
        let one_issuer = self
            .responses()
            .iter()
            .all(|single| single.cert_id().same_issuer(first));
        if one_issuer {
            if first.is_issued_by(signer)? {
                return Ok(());
            }
            if let Some(issuer) = path.certificates().get(1)
                && first.is_issued_by(issuer)?
                && has_ocsp_signing(signer)
            {
                return Ok(());
            }
        }
        if !options.no_explicit
            && let Some(root) = path.certificates().last()
            && options.ocsp_signing_anchors.contains(root)
        {
            return Ok(());
        }
        Err(Error::RootCaNotTrusted)
    }
}

/// Validates the responder's path. For a responder with
/// id-pkix-ocsp-nocheck, both oracles check no CRL anywhere on the path,
/// under `crl_check` and `crl_check_all` alike (docs/research/ocsp-oracle.md),
/// where RFC 6960 section 4.2.2.2.1 exempts the responder's own
/// certificate; oxi-ssl does as the oracles do.
fn verify_path(
    signer: &Certificate,
    untrusted: &[Certificate],
    store: &TrustStore,
    options: &oxi_ssl_x509::VerifyOptions,
) -> Result<VerifiedPath, Error> {
    let result = if has_no_check(signer) {
        let mut without = options.clone();
        without.crl_check = CrlCheck::Off;
        oxi_ssl_x509::verify(signer, untrusted, store, &without)
    } else {
        oxi_ssl_x509::verify(signer, untrusted, store, options)
    };
    result.map_err(Error::CertificateVerify)
}

impl<'a> Verified<'a> {
    /// The verified response.
    pub fn response(&self) -> &'a BasicResponse {
        self.response
    }

    /// The responder's certificate.
    pub fn signer(&self) -> &Certificate {
        &self.signer
    }

    /// The responder's validated path, or `None` when the options skipped
    /// path validation.
    pub fn path(&self) -> Option<&VerifiedPath> {
        self.path.as_ref()
    }

    /// The status the response gives the certificate `id` names, checked
    /// against the validity window.
    ///
    /// # Errors
    ///
    /// [`Error::StatusNotFound`] when no SingleResponse matches `id`, and
    /// the errors of [`SingleResponse::check_validity`].
    pub fn status(&self, id: &CertId, check: &StatusCheck) -> Result<Status, Error> {
        let single = self.response.find(id).ok_or(Error::StatusNotFound)?;
        single.check_validity(check)?;
        Ok(match single.cert_status() {
            CertStatus::Good => Status::Good,
            CertStatus::Revoked { time, reason } => Status::Revoked {
                time: *time,
                reason: *reason,
            },
            CertStatus::Unknown => Status::Unknown,
        })
    }
}

/// The certificates of PEM text whose `TRUSTED CERTIFICATE` trust
/// settings trust them for OCSP signing and do not reject it, as `x509
/// -addtrust OCSPSigning` writes them: the anchors
/// [`VerifyOptions::ocsp_signing_anchors`] takes. Other blocks are
/// skipped; anyExtendedKeyUsage does not count, as in both oracles.
///
/// # Errors
///
/// [`Error::Pem`] when the text does not decode, and the certificate's
/// errors for a trusted block whose certificate does not read.
pub fn ocsp_signing_anchors(text: &[u8]) -> Result<Vec<Certificate>, Error> {
    let mut anchors = Vec::new();
    for block in oxi_ssl_pem::decode_all(text)? {
        if block.label() != "TRUSTED CERTIFICATE" {
            continue;
        }
        let mut reader = Reader::new(block.contents());
        let certificate = reader.read_element()?;
        let certificate = Certificate::from_der(&crate::cert_id::encode_element(&certificate))?;
        if reader.is_empty() {
            continue;
        }
        let mut aux = reader.read_sequence()?;
        let mut trusted = Vec::new();
        let mut rejected = Vec::new();
        if aux.peek_tag()? == Some(oxi_ssl_asn1::Tag::SEQUENCE) {
            let mut list = aux.read_sequence()?;
            while !list.is_empty() {
                trusted.push(list.read::<ObjectIdentifier>()?);
            }
        }
        if let Some(mut list) =
            aux.read_optional_constructed(oxi_ssl_asn1::Tag::context_constructed(0))?
        {
            while !list.is_empty() {
                rejected.push(list.read::<ObjectIdentifier>()?);
            }
        }
        if trusted.contains(&oid::OCSP_SIGNING) && !rejected.contains(&oid::OCSP_SIGNING) {
            anchors.push(certificate);
        }
    }
    Ok(anchors)
}
