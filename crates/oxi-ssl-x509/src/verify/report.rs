//! Every failure of a chain, and every certificate that passed, in the
//! order OpenSSL 4.1.1's verify callback sees them: what `openssl verify`
//! prints for each error it continues past, and what `s_client` prints for
//! each callback (docs/research/x509-oracle.md, "Reporting").

use alloc::vec::Vec;

use oxi_ssl_asn1::ObjectIdentifier;

use crate::verify::VerifiedPath;
use crate::verify::error::{VerifyError, VerifyErrorKind};
use crate::{Certificate, PolicyQualifier};

/// One call of OpenSSL's verify callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyEvent {
    /// A failure, at the certificate of its depth (none for
    /// [`VerifyErrorKind::NoExplicitPolicy`], which is about the whole
    /// path). `openssl verify` prints the certificate's subject, then
    /// `error N at D depth lookup: TEXT`; `s_client -verify` prints
    /// `depth=D SUBJECT`, `verify error:num=N:TEXT` and `verify return:1`.
    Failed(VerifyError),
    /// The certificate at this depth passed its signature and validity
    /// checks, from the top of the path down. `s_client -verify` prints
    /// `depth=D SUBJECT` and `verify return:1`; `openssl verify` prints
    /// nothing.
    Passed(usize),
}

/// Whether verification goes on past a failure, as each command's verify
/// callback decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Continuation {
    /// Stop at the first failure: [`verify`](crate::verify), TLS, and
    /// `s_client` or `s_server` with `-verify_return_error`.
    Stop,
    /// `openssl verify`: go on past an expired certificate (10), a CRL
    /// not yet valid or expired (11, 12), a self-signed target (18), a
    /// path length (25), a purpose (26), an unhandled critical extension
    /// (34), a CA mark (79), and every `x509_strict` failure but an
    /// unpaired authorityKeyIdentifier (78, 80 to 87, 92), and stop at any
    /// other failure.
    Verify,
    /// Go on past every failure, as `s_client -verify` and `s_server
    /// -verify` do without `-verify_return_error`.
    Always,
}

impl Continuation {
    /// Whether verification goes on past a failure of this kind.
    pub fn continues_after(self, kind: VerifyErrorKind) -> bool {
        match self {
            Self::Stop => false,
            Self::Always => true,
            Self::Verify => matches!(
                kind,
                VerifyErrorKind::CertHasExpired
                    | VerifyErrorKind::CrlNotYetValid
                    | VerifyErrorKind::CrlHasExpired
                    | VerifyErrorKind::DepthZeroSelfSignedCert
                    | VerifyErrorKind::PathLengthExceeded
                    | VerifyErrorKind::InvalidPurpose
                    | VerifyErrorKind::UnhandledCriticalExtension
                    | VerifyErrorKind::InvalidCa
                    | VerifyErrorKind::SignatureFieldsDiffer
                    | VerifyErrorKind::PathLengthWithoutCa
                    | VerifyErrorKind::PathLengthWithoutCertSign
                    | VerifyErrorKind::CertSignWithoutCa
                    | VerifyErrorKind::EmptyIssuerName
                    | VerifyErrorKind::EmptySubjectName
                    | VerifyErrorKind::MissingAuthorityKeyId
                    | VerifyErrorKind::MissingSubjectKeyId
                    | VerifyErrorKind::EmptySubjectAltName
                    | VerifyErrorKind::CaWithoutKeyUsage
            ),
        }
    }
}

/// Where a certificate of the reported chain came from. `openssl verify
/// -show_chain` marks those of `-untrusted` and the target `(untrusted)`
/// below the first store certificate, which
/// [`ChainCertificate::untrusted`] says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The certificate being verified, when the trust store does not hold
    /// it.
    Target,
    /// The intermediates given with it (`-untrusted`).
    Untrusted,
    /// The trust store (`-CAfile`, `-CApath`).
    TrustStore,
}

/// A certificate of the reported chain, its origin, and whether
/// `openssl verify -show_chain` marks it `(untrusted)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainCertificate {
    pub(crate) certificate: Certificate,
    pub(crate) origin: Origin,
    pub(crate) untrusted: bool,
}

impl ChainCertificate {
    /// The certificate.
    pub fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    /// Where it came from.
    pub fn origin(&self) -> Origin {
        self.origin
    }

    /// Whether `openssl verify -show_chain` marks it `(untrusted)`: it
    /// lies below the first certificate above the target that came from
    /// the trust store, the target included even when the store holds it,
    /// unless the target is the trust anchor (under `partial_chain`), when
    /// no certificate is marked, those built on above it included.
    pub fn untrusted(&self) -> bool {
        self.untrusted
    }
}

/// A policy valid for the path, with what `-policy_print` prints under it:
/// whether the certificatePolicies extension that asserted it is critical,
/// and its qualifiers there (those of anyPolicy for a policy anyPolicy
/// stood for).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidPolicy {
    pub(crate) policy: ObjectIdentifier,
    pub(crate) critical: bool,
    pub(crate) qualifiers: Vec<PolicyQualifier>,
}

impl ValidPolicy {
    /// The policy.
    pub fn policy(&self) -> &ObjectIdentifier {
        &self.policy
    }

    /// Whether the extension that asserted it is critical (`Critical`, or
    /// `Non Critical`).
    pub fn critical(&self) -> bool {
        self.critical
    }

    /// Its qualifiers, empty for none (`No Qualifiers`).
    pub fn qualifiers(&self) -> &[PolicyQualifier] {
        &self.qualifiers
    }
}

/// The policy sets `openssl verify` prints with `-policy_print` and after
/// error 43.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicySets {
    pub(crate) require_explicit: bool,
    pub(crate) authority: Vec<ValidPolicy>,
    pub(crate) user: Vec<ValidPolicy>,
}

impl PolicySets {
    /// Whether the path required an explicit policy where policy
    /// processing ended (`Require explicit Policy: True`).
    pub fn require_explicit(&self) -> bool {
        self.require_explicit
    }

    /// The authority_constrained_policy_set (RFC 9618 section 5.5), empty
    /// when no policy is valid (`Authority Policies:`).
    pub fn authority(&self) -> &[ValidPolicy] {
        &self.authority
    }

    /// The user_constrained_policy_set (`User Policies:`).
    pub fn user(&self) -> &[ValidPolicy] {
        &self.user
    }
}

/// What a verification found, for a command to print: the chain it
/// reports on, every callback in OpenSSL's order under a
/// [`Continuation`], the policy sets, and what [`verify`](crate::verify)
/// returns for the same input.
///
/// The chain is the path `verify` settles on: the one that validated, or
/// the first complete path when none did, or, when no path reached a trust
/// anchor, the first one that stopped short, as far as it went. The first
/// [`VerifyEvent::Failed`] is always `verify`'s error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    pub(crate) chain: Vec<ChainCertificate>,
    pub(crate) events: Vec<VerifyEvent>,
    /// The reports of CRL issuers' own paths that failed, each with the
    /// place in `events` of the event it comes before.
    pub(crate) crl_paths: Vec<(usize, VerifyReport)>,
    pub(crate) policies: Option<PolicySets>,
    pub(crate) result: Result<VerifiedPath, VerifyError>,
}

impl VerifyReport {
    /// The chain reported on, the target first.
    pub fn chain(&self) -> &[ChainCertificate] {
        &self.chain
    }

    /// Every callback, in order.
    pub fn events(&self) -> &[VerifyEvent] {
        &self.events
    }

    /// The failures alone, in order.
    pub fn errors(&self) -> impl Iterator<Item = &VerifyError> {
        self.events.iter().filter_map(|event| match event {
            VerifyEvent::Failed(error) => Some(error),
            VerifyEvent::Passed(_) => None,
        })
    }

    /// The certificate an event is about: the chain's certificate at its
    /// depth, or none for [`VerifyErrorKind::NoExplicitPolicy`].
    pub fn certificate(&self, event: &VerifyEvent) -> Option<&Certificate> {
        let depth = match event {
            VerifyEvent::Failed(error) if error.kind() == VerifyErrorKind::NoExplicitPolicy => {
                return None;
            }
            VerifyEvent::Failed(error) => error.depth(),
            VerifyEvent::Passed(depth) => *depth,
        };
        self.chain.get(depth).map(ChainCertificate::certificate)
    }

    /// The policy sets, when policy processing ran.
    pub fn policies(&self) -> Option<&PolicySets> {
        self.policies.as_ref()
    }

    /// The reports on CRL issuers' own paths that failed, each with the
    /// index in [`VerifyReport::events`] of the event it comes before: the
    /// error 54 its failure gives. OpenSSL validates such a path through
    /// the same verify callback, so `openssl verify` prints that report's
    /// errors, each error line prefixed `[CRL path] `, before the 54. The
    /// report is made under the same [`Continuation`] when it is not
    /// [`Continuation::Stop`], from the options the CRL path is validated
    /// with (`extended_crl`, the purpose and the reference identities
    /// left out).
    pub fn crl_paths(&self) -> &[(usize, VerifyReport)] {
        &self.crl_paths
    }

    /// What [`verify`](crate::verify) returns for the same input.
    pub fn result(&self) -> &Result<VerifiedPath, VerifyError> {
        &self.result
    }
}
