//! The certificate check of `s_client` and `s_server`: RFC 5280 path
//! validation under the validation options, which reports every step as
//! the oracles' verify callback prints it, and goes on past a failure
//! unless `-verify_return_error` says not to or the failure is deeper in
//! the chain than `-verify`'s depth. Under `-ocsp_check_leaf` or
//! `-ocsp_check_all` it first requires a good stapled OCSP status for each
//! certificate those name, as 4.1.1 does, reporting each one missing as
//! error 74 before the path's own steps. Under `-crl_download` it fetches
//! the CRLs a check needs as `verify -crl_download` does, and names each
//! distribution point that gave none just before the failure it causes.

use std::sync::Mutex;

use oxi_ssl::tls::{CertificateVerifier, Error, UnixTime};
use oxi_ssl::x509::name::NameFlags;
use oxi_ssl::x509::{
    Certificate, Continuation, NameContext, NoRevocation, Purpose, Revocation, TrustStore,
    VerifyErrorKind, VerifyEvent, verify_report_with,
};

use super::status::{self, Required};
use super::summary;
use crate::verification::{Download, Validation};

/// OpenSSL's error for a certificate without a good OCSP status.
const OCSP_FAILED: Failure = Failure {
    code: 74,
    text: "OCSP verification failed",
};

/// How much of each check is printed: everything the callback prints,
/// only the failures (`-brief`, `-verify_quiet`), or nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Detail {
    /// `depth=N NAME`, the error, and `verify return:1` for every step.
    Full,
    /// `depth=N NAME` and the error, for failures only.
    Errors,
}

/// A failure the check found, as `Verify return code:` prints it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    /// The X.509 error number.
    pub code: u32,
    /// Its text.
    pub text: &'static str,
}

/// What the last check printed and found.
#[derive(Clone, Debug, Default)]
pub struct Verdict {
    /// The lines the callback printed, for stderr.
    pub lines: Vec<Vec<u8>>,
    /// The last failure, or `None` for a chain that verified.
    pub failure: Option<Failure>,
    /// Whether a check ran at all.
    pub checked: bool,
    /// The chain the peer sent, end-entity first, when the check refused
    /// it and so ended the handshake at the Certificate: the oracle's
    /// summary still prints it.
    pub refused_chain: Vec<Certificate>,
}

/// The check, with what it found last.
pub struct Checker {
    store: TrustStore,
    validation: Validation,
    purpose: Purpose,
    return_error: bool,
    /// `-verify`'s depth: a failure deeper in the chain ends the check as
    /// under `-verify_return_error`.
    depth: Option<usize>,
    detail: Detail,
    names: NameFlags,
    ocsp: Option<Required>,
    /// `-crl_download`.
    crl_download: bool,
    verdict: Mutex<Verdict>,
}

impl Checker {
    /// A check of peers' chains against `store` under `validation`, for
    /// `purpose` unless `-purpose` or `-verify_name` set another.
    pub fn new(
        store: TrustStore,
        validation: Validation,
        purpose: Purpose,
        return_error: bool,
        detail: Detail,
        names: NameFlags,
    ) -> Self {
        Self {
            store,
            validation,
            purpose,
            return_error,
            depth: None,
            detail,
            names,
            ocsp: None,
            crl_download: false,
            verdict: Mutex::new(Verdict::default()),
        }
    }

    /// This check, fetching the CRLs it needs from the certificates' CRL
    /// distribution points in place of the store's, as `-crl_download`
    /// asks.
    pub fn crl_download(mut self, on: bool) -> Self {
        self.crl_download = on;
        self
    }

    /// This check, ending at a failure deeper in the chain than `depth`,
    /// `-verify`'s, which both oracles' callback refuses to pass over with
    /// or without `-verify_return_error` (a client's self-signed root at
    /// depth 2 under `-verify 1` gives error 19 and ends the handshake).
    pub fn depth(mut self, depth: Option<usize>) -> Self {
        self.depth = depth;
        self
    }

    /// This check, requiring a good stapled OCSP status for the
    /// certificates `required` names.
    pub fn ocsp_check(mut self, required: Option<Required>) -> Self {
        self.ocsp = required;
        self
    }

    /// What the last check printed and found, which it no longer holds.
    pub fn take(&self) -> Verdict {
        self.verdict
            .lock()
            .map(|mut verdict| std::mem::take(&mut *verdict))
            .unwrap_or_default()
    }

    fn subject(&self, certificate: &Certificate) -> Vec<u8> {
        certificate
            .subject()
            .print(self.names, NameContext::Indented(0))
    }
}

impl CertificateVerifier for Checker {
    fn verify(
        &self,
        end_entity: &Certificate,
        intermediates: &[Certificate],
        ocsp_responses: &[Option<Vec<u8>>],
        _server_name: Option<&str>,
        now: UnixTime,
    ) -> Result<(), Error> {
        let mut options = self
            .validation
            .options_at(i64::try_from(now.0).unwrap_or(i64::MAX));
        if options.purpose.is_none() {
            options.purpose = Some(self.purpose);
        }
        if options.security_level.is_none() {
            options.security_level = Some(2);
        }
        let continuation = if self.return_error {
            Continuation::Stop
        } else {
            Continuation::Always
        };
        let download = self.crl_download.then(Download::new);
        let revocation: &dyn Revocation = match &download {
            Some(download) => download,
            None => &NoRevocation,
        };
        let report = verify_report_with(
            end_entity,
            intermediates,
            &self.store,
            &options,
            revocation,
            continuation,
        );
        // Each distribution point that gave no CRL, named as the oracle
        // names it when its download fails: just before the failure that
        // follows for its certificate.
        let mut unloaded = download
            .map(|download| download.take_failed())
            .unwrap_or_default();
        let mut verdict = Verdict {
            checked: true,
            ..Verdict::default()
        };
        if let Some(required) = self.ocsp {
            let path: Vec<Certificate> = report
                .chain()
                .iter()
                .map(|link| link.certificate().clone())
                .collect();
            // Every certificate but the trust anchor, or the end-entity's.
            let checked = match required {
                Required::Leaf => 1,
                Required::All => path.len().saturating_sub(1).max(1),
            };
            for depth in 0..checked {
                let stapled = ocsp_responses.get(depth).and_then(Option::as_deref);
                if status::good_status(&path, depth, stapled, &self.store, options.time) {
                    continue;
                }
                if let Some(certificate) = path.get(depth) {
                    verdict.lines.push(
                        [
                            format!("depth={depth} ").as_bytes(),
                            &self.subject(certificate),
                        ]
                        .concat(),
                    );
                }
                verdict.lines.push(
                    format!("verify error:num={}:{}", OCSP_FAILED.code, OCSP_FAILED.text)
                        .into_bytes(),
                );
                verdict.failure = Some(OCSP_FAILED);
                if self.return_error {
                    verdict.refused_chain = presented(end_entity, intermediates);
                    if let Ok(mut held) = self.verdict.lock() {
                        *held = verdict;
                    }
                    return Err(Error::CertificateUnknown);
                }
                if self.detail == Detail::Full {
                    verdict.lines.push(b"verify return:1".to_vec());
                }
            }
        }
        // The error of the last failure stays the check's error, so the
        // steps after it name its date too, as the oracle's callback does.
        let mut last: Option<VerifyErrorKind> = None;
        let mut ended_at: Option<VerifyErrorKind> = None;
        let first_event = verdict.lines.len();
        for event in report.events() {
            let certificate = report.certificate(event);
            let subject = certificate.map(|c| self.subject(c));
            match event {
                VerifyEvent::Failed(error) => {
                    if let Some(certificate) = certificate {
                        let der = certificate.to_der();
                        unloaded.retain(|(named_by, url)| {
                            let here = named_by == der;
                            if here {
                                verdict.lines.push(unable_to_load(url));
                            }
                            !here
                        });
                    }
                    if let Some(subject) = subject {
                        verdict.lines.push(
                            [format!("depth={} ", error.depth()).as_bytes(), &subject].concat(),
                        );
                    }
                    verdict.lines.push(
                        format!("verify error:num={}:{}", error.code(), error.text()).into_bytes(),
                    );
                    last = Some(error.kind());
                    verdict.lines.extend(date_line(certificate, last));
                    let too_deep = self.depth.is_some_and(|depth| error.depth() > depth);
                    if self.detail == Detail::Full && !self.return_error && !too_deep {
                        verdict.lines.push(b"verify return:1".to_vec());
                    }
                    verdict.failure = Some(Failure {
                        code: error.code(),
                        text: error.text(),
                    });
                    if too_deep {
                        ended_at = Some(error.kind());
                        break;
                    }
                }
                VerifyEvent::Passed(depth) => {
                    if self.detail == Detail::Full
                        && let Some(subject) = subject
                    {
                        verdict
                            .lines
                            .push([format!("depth={depth} ").as_bytes(), &subject].concat());
                    }
                    verdict.lines.extend(date_line(certificate, last));
                    if self.detail == Detail::Full {
                        verdict.lines.push(b"verify return:1".to_vec());
                    }
                }
            }
        }
        // A download whose failure the report names no certificate for.
        verdict.lines.splice(
            first_event..first_event,
            unloaded.iter().map(|(_, url)| unable_to_load(url)),
        );
        let refused = match report.result() {
            Err(error) if self.return_error => Some(alert_for(error.kind())),
            _ => ended_at.map(alert_for),
        };
        if refused.is_some() {
            verdict.refused_chain = presented(end_entity, intermediates);
        }
        if let Ok(mut held) = self.verdict.lock() {
            *held = verdict;
        }
        refused.map_or(Ok(()), Err)
    }
}

/// The oracle's line for a CRL distribution point that gave no CRL.
fn unable_to_load(url: &str) -> Vec<u8> {
    format!("Unable to load CRL via CDP from {url}").into_bytes()
}

/// The chain as the peer sent it, end-entity first.
fn presented(end_entity: &Certificate, intermediates: &[Certificate]) -> Vec<Certificate> {
    core::iter::once(end_entity)
        .chain(intermediates)
        .cloned()
        .collect()
}

/// The line the callback prints for a certificate while the check's
/// error is about its validity dates: `notAfter=DATE` for an expired
/// certificate, `notBefore=DATE` for one not yet valid.
fn date_line(certificate: Option<&Certificate>, error: Option<VerifyErrorKind>) -> Option<Vec<u8>> {
    let validity = certificate?.validity();
    match error? {
        VerifyErrorKind::CertHasExpired => {
            Some(format!("notAfter={}", summary::time(&validity.not_after)).into_bytes())
        }
        VerifyErrorKind::CertNotYetValid => {
            Some(format!("notBefore={}", summary::time(&validity.not_before)).into_bytes())
        }
        _ => None,
    }
}

/// The error, and so the alert, a refused chain ends the handshake with,
/// as `PathVerifier` sends it (docs/research/tls13-oracle.md).
fn alert_for(kind: VerifyErrorKind) -> Error {
    match kind {
        VerifyErrorKind::CertHasExpired | VerifyErrorKind::CertNotYetValid => {
            Error::CertificateExpired
        }
        VerifyErrorKind::UnableToGetIssuerCert
        | VerifyErrorKind::UnableToGetIssuerCertLocally
        | VerifyErrorKind::UnableToVerifyLeafSignature
        | VerifyErrorKind::DepthZeroSelfSignedCert
        | VerifyErrorKind::SelfSignedCertInChain => Error::UnknownCa,
        VerifyErrorKind::InvalidPurpose
        | VerifyErrorKind::UnableToDecodeIssuerPublicKey
        | VerifyErrorKind::UnsupportedSignatureAlgorithm => Error::UnsupportedCertificate,
        _ => Error::BadCertificate,
    }
}
