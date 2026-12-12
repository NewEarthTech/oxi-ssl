//! Certificate path validation: building a path from a target certificate
//! to a trust anchor through a pool of untrusted intermediates, and
//! validating it under RFC 5280 section 6.1 with the RFC 9618 policy graph,
//! name constraints, a purpose, RFC 9525 service identity, and a security
//! level.
//!
//! [`verify`] is the entry point. Path building ([`builder`]) tries the
//! issuers each certificate's name and authority key identifier lead to,
//! trusted ones first, and hands each complete path to the validator
//! ([`validate`]), a state machine over the path from the anchor down. The
//! first path that validates wins; when none does, the first complete
//! path's failure is reported, or, with no complete path, why the first
//! descent stopped.

use alloc::vec;
use alloc::vec::Vec;
use core::cell::OnceCell;

use oxi_ssl_asn1::{DateTime, ObjectIdentifier};
use oxi_ssl_pkcs::PublicKey;

use crate::{
    AuthorityKeyIdentifier, BasicConstraints, Certificate, CertificatePolicies, Error,
    ExtendedKeyUsage, Extension, ExtensionValue, Extensions, GeneralName, InhibitAnyPolicy,
    KeyUsage, NameConstraints, PolicyConstraints, PolicyMappings, SubjectAltName,
    SubjectKeyIdentifier,
};

mod builder;
mod constraints;
mod error;
mod identity;
mod level;
mod names;
mod policy;
mod purpose;
mod report;
mod revocation;
mod store;
mod strict;
mod time;
mod validate;
mod work;

pub use error::{VerifyError, VerifyErrorKind};
pub use identity::{IpAddress, ReferenceIdentity};
pub use names::subject_hash;
pub use purpose::{PossibleCa, Purpose, PurposeFit};
pub use report::{
    ChainCertificate, Continuation, Origin, PolicySets, ValidPolicy, VerifyEvent, VerifyReport,
};
pub use revocation::CrlCheck;
#[cfg(feature = "std")]
pub use store::HashedDirectory;
pub use store::{Lookups, TrustSettings, TrustStore};
pub use time::{date_time_from_unix, unix_from_date_time};

/// `openssl verify`'s default limit on intermediates.
pub const DEFAULT_MAX_DEPTH: usize = 100;

/// The inputs of a verification other than the certificates.
///
/// ```
/// use oxi_ssl_asn1::DateTime;
/// use oxi_ssl_x509::{Purpose, ReferenceIdentity, VerifyOptions};
///
/// let mut options = VerifyOptions::new(DateTime::new(2026, 6, 1, 0, 0, 0)?);
/// options.purpose = Some(Purpose::SslServer);
/// options.identities.push(ReferenceIdentity::dns("www.example.com")?);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifyOptions {
    /// The validation time, which validity periods are checked against.
    /// The caller supplies it; nothing here reads a clock.
    pub time: DateTime,
    /// The purpose the target must suit, or `None` for no purpose checks,
    /// as `openssl verify` without `-purpose`.
    pub purpose: Option<Purpose>,
    /// Whether any certificate in the trust store ends a path, not only a
    /// self-signed one (`-partial_chain`).
    pub partial_chain: bool,
    /// The most intermediates a path may have (`-verify_depth`); the
    /// target and the trust anchor do not count.
    pub max_depth: usize,
    /// The user-initial-policy-set (`-policy`); empty means anyPolicy.
    pub initial_policies: Vec<ObjectIdentifier>,
    /// initial-explicit-policy (`-explicit_policy`).
    pub explicit_policy: bool,
    /// initial-policy-mapping-inhibit (`-inhibit_map`).
    pub inhibit_policy_mapping: bool,
    /// initial-any-policy-inhibit (`-inhibit_any`).
    pub inhibit_any_policy: bool,
    /// The identities the target must present, each one
    /// (`-verify_hostname`, `-verify_ip`, `-verify_email`).
    pub identities: Vec<ReferenceIdentity>,
    /// The security level (`-auth_level`), or `None` for no key-size and
    /// digest checks, as `openssl verify` without `-auth_level`.
    pub security_level: Option<u8>,
    /// Whether the trust anchor's own signature is checked when it is
    /// self-signed (`-check_ss_sig`).
    pub check_self_signature: bool,
    /// Whether critical extensions oxi-ssl does not process are let pass
    /// (`-ignore_critical`), against RFC 5280 section 4.2, in CRLs too.
    pub ignore_critical: bool,
    /// Which certificates revocation is checked for with the trust
    /// store's CRLs (`-crl_check`, `-crl_check_all`).
    pub crl_check: CrlCheck,
    /// Whether delta CRLs update complete ones (`-use_deltas`).
    pub use_deltas: bool,
    /// Whether CRLs limited to some reasons are used, together covering
    /// every reason (`-extended_crl`).
    pub extended_crl: bool,
    /// Whether validity periods, of certificates and of CRLs, go unchecked
    /// (`-no_check_time`).
    pub no_check_time: bool,
    /// Whether each certificate of the path is held to the RFC 5280 rules
    /// OpenSSL 4.1.1 checks under `-x509_strict`: its CA marks, key
    /// identifiers, names and signature fields
    /// (docs/research/cli-verify.md, "`-x509_strict`").
    pub x509_strict: bool,
}

impl VerifyOptions {
    /// The defaults of `openssl verify` at `time`: no purpose, no partial
    /// chains, 100 intermediates, anyPolicy with no policy flags, no
    /// identity, no security level, and no revocation checking.
    pub fn new(time: DateTime) -> Self {
        Self {
            time,
            purpose: None,
            partial_chain: false,
            max_depth: DEFAULT_MAX_DEPTH,
            initial_policies: Vec::new(),
            explicit_policy: false,
            inhibit_policy_mapping: false,
            inhibit_any_policy: false,
            identities: Vec::new(),
            security_level: None,
            check_self_signature: false,
            ignore_critical: false,
            crl_check: CrlCheck::Off,
            use_deltas: false,
            extended_crl: false,
            no_check_time: false,
            x509_strict: false,
        }
    }
}

/// A revocation check of another source, such as OCSP, for each
/// certificate of a path below its trust anchor: none when
/// [`VerifyOptions::partial_chain`] makes the target the anchor, whatever
/// is built on above it. It runs in the revocation stage, after the CRL
/// checks [`VerifyOptions::crl_check`] turns on with the trust store's
/// CRLs. The default, [`NoRevocation`], checks nothing.
pub trait Revocation {
    /// Checks the certificate at `depth` of `path` (the target at depth 0,
    /// each certificate's issuer at the next depth, the trust anchor last,
    /// or first when it is the target).
    ///
    /// # Errors
    ///
    /// The verification error to report for the certificate.
    fn check(&self, path: &[&Certificate], depth: usize, time: DateTime)
    -> Result<(), VerifyError>;

    /// CRLs for `certificate` in place of the trust store's, as `openssl
    /// verify -crl_download` fetches them from its CRL distribution points.
    /// Revocation checking asks for them where it would search the store
    /// for the CRLs of the certificate's issuer, and `Some` replaces that
    /// search: the store's CRLs are then not used, whatever it holds, as
    /// both oracles ignore the CRLs of `-CAfile` and `-CApath` under
    /// `-crl_download`. They rank as the store's would, after the CRLs
    /// given to check against. `None`, the default, searches the store.
    fn crls(&self, _certificate: &Certificate) -> Option<Vec<crate::CertificateRevocationList>> {
        None
    }
}

/// No revocation checking.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoRevocation;

impl Revocation for NoRevocation {
    fn check(&self, _: &[&Certificate], _: usize, _: DateTime) -> Result<(), VerifyError> {
        Ok(())
    }
}

/// A path that validated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPath {
    certificates: Vec<Certificate>,
    anchor: usize,
    policies: Vec<ObjectIdentifier>,
}

impl VerifiedPath {
    /// The path, the target first: up to the trust anchor, or, under
    /// [`VerifyOptions::partial_chain`] with a target the store holds,
    /// from that target, the trust anchor, as far as its issuers go.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// The trust anchor: the path's last certificate, or under
    /// [`VerifyOptions::partial_chain`] the target the store holds.
    pub fn anchor(&self) -> Option<&Certificate> {
        self.certificates.get(self.anchor)
    }

    /// The user_constrained_policy_set (RFC 9618 section 5.5): the policies
    /// valid for the path among those the caller asked for, anyPolicy
    /// included when it is one. Empty when no policy is valid, which fails
    /// only under an explicit-policy requirement.
    pub fn policies(&self) -> &[ObjectIdentifier] {
        &self.policies
    }
}

/// Verifies `target`: builds a path to a trust anchor in `store` through
/// `intermediates` and validates it under `options`.
///
/// # Errors
///
/// The [`VerifyError`] of the first complete path tried, or, when no path
/// reaches a trust anchor, why the search stopped:
/// [`VerifyErrorKind::WorkLimitExceeded`] when the verification needed
/// more work than its budget,
/// [`VerifyErrorKind::UnableToGetIssuerCertLocally`],
/// [`VerifyErrorKind::DepthZeroSelfSignedCert`],
/// [`VerifyErrorKind::SelfSignedCertInChain`],
/// [`VerifyErrorKind::UnableToGetIssuerCert`], or
/// [`VerifyErrorKind::CertChainTooLong`].
pub fn verify(
    target: &Certificate,
    intermediates: &[Certificate],
    store: &TrustStore,
    options: &VerifyOptions,
) -> Result<VerifiedPath, VerifyError> {
    verify_with(target, intermediates, store, options, &NoRevocation)
}

/// [`verify`] with a revocation check.
///
/// # Errors
///
/// The errors of [`verify`], and those `revocation` returns.
pub fn verify_with(
    target: &Certificate,
    intermediates: &[Certificate],
    store: &TrustStore,
    options: &VerifyOptions,
    revocation: &dyn Revocation,
) -> Result<VerifiedPath, VerifyError> {
    let mut builder = builder::Builder::new(target, intermediates, store, options);
    let search = Search::run(&mut builder, options, revocation);
    search.result(&builder)
}

/// [`verify`] given `target`'s public key, decoded already by a caller that
/// needs it as well, such as a TLS handshake checking the peer's signature.
/// The validation takes the key rather than decoding it again when it
/// encodes to `target`'s subjectPublicKeyInfo, and decodes the key itself
/// otherwise, so the result is [`verify`]'s whatever key is given.
///
/// # Errors
///
/// The errors of [`verify`].
pub fn verify_with_target_key(
    target: &Certificate,
    target_key: &PublicKey,
    intermediates: &[Certificate],
    store: &TrustStore,
    options: &VerifyOptions,
) -> Result<VerifiedPath, VerifyError> {
    let mut builder = builder::Builder::new(target, intermediates, store, options);
    builder.take_target_key(target_key);
    let search = Search::run(&mut builder, options, &NoRevocation);
    search.result(&builder)
}

/// Runs the validation [`verify`] runs and reports every callback OpenSSL
/// 4.1.1 makes on the path `verify` settles on, going on past failures as
/// `continuation` says: [`Continuation::Verify`] gives each error
/// `openssl verify` prints, [`Continuation::Always`] the callbacks
/// `s_client -verify` prints.
///
/// ```
/// use oxi_ssl_asn1::DateTime;
/// use oxi_ssl_x509::{Certificate, Continuation, TrustStore, VerifyEvent, VerifyOptions, verify, verify_report};
/// # fn chain() -> (Certificate, TrustStore) { unimplemented!() }
/// # let _ = |(leaf, store): (Certificate, TrustStore)| {
/// let options = VerifyOptions::new(DateTime::new(2040, 1, 1, 0, 0, 0)?);
/// let report = verify_report(&leaf, &[], &store, &options, Continuation::Verify);
/// let first = report.errors().next().copied();
/// assert_eq!(first, verify(&leaf, &[], &store, &options).err());
/// for event in report.events() {
///     if let VerifyEvent::Failed(error) = event {
///         println!("{error}");
///     }
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # };
/// ```
pub fn verify_report(
    target: &Certificate,
    intermediates: &[Certificate],
    store: &TrustStore,
    options: &VerifyOptions,
    continuation: Continuation,
) -> VerifyReport {
    verify_report_with(
        target,
        intermediates,
        store,
        options,
        &NoRevocation,
        continuation,
    )
}

/// [`verify_report`] with a revocation check.
pub fn verify_report_with(
    target: &Certificate,
    intermediates: &[Certificate],
    store: &TrustStore,
    options: &VerifyOptions,
    revocation: &dyn Revocation,
    continuation: Continuation,
) -> VerifyReport {
    let mut lookups = Lookups::new();
    verify_report_with_lookups(
        target,
        intermediates,
        store,
        options,
        revocation,
        continuation,
        &mut lookups,
    )
}

/// [`verify_report_with`] after the verifications `lookups` records, which
/// it goes on recording: the hashed directory's files those opened are
/// open from the start, so what they hold is found from the start, as both
/// oracles find it when one command verifies several certificates against
/// one store (`openssl verify A B`). A CRL issuer's own path, checked under
/// `extended_crl`, records into the same, so what its checks opened counts
/// for the rest of the verification.
///
/// ```
/// use oxi_ssl_asn1::DateTime;
/// use oxi_ssl_x509::{Certificate, Continuation, Lookups, NoRevocation, TrustStore, VerifyOptions, verify_report_with_lookups};
/// # fn chains() -> (Vec<Certificate>, TrustStore) { unimplemented!() }
/// # let _ = |(targets, store): (Vec<Certificate>, TrustStore)| {
/// let options = VerifyOptions::new(DateTime::new(2040, 1, 1, 0, 0, 0)?);
/// let mut lookups = Lookups::new();
/// for target in &targets {
///     let report = verify_report_with_lookups(target, &[], &store, &options, &NoRevocation, Continuation::Verify, &mut lookups);
///     println!("{}", report.result().is_ok());
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # };
/// ```
pub fn verify_report_with_lookups(
    target: &Certificate,
    intermediates: &[Certificate],
    store: &TrustStore,
    options: &VerifyOptions,
    revocation: &dyn Revocation,
    continuation: Continuation,
    lookups: &mut Lookups,
) -> VerifyReport {
    let mut builder = builder::Builder::new(target, intermediates, store, options);
    builder.ledger.lookups = core::mem::take(lookups);
    let search = Search::run(&mut builder, options, revocation);
    let result = search.result(&builder);
    let replayed = search.replay(&mut builder, options, revocation, continuation);
    *lookups = core::mem::take(&mut builder.ledger.lookups);
    VerifyReport {
        chain: builder.chain(&replayed.path).0,
        events: replayed.events,
        crl_paths: replayed.crl_paths,
        policies: replayed.policies,
        result,
    }
}

/// The options a CRL issuer's own path is validated with: `options` with
/// revocation checking only under [`CrlCheck::All`], and without
/// `extended_crl`, a purpose or reference identities.
fn crl_path_options(options: &VerifyOptions) -> VerifyOptions {
    let mut nested = options.clone();
    if nested.crl_check != CrlCheck::All {
        nested.crl_check = CrlCheck::Off;
    }
    nested.extended_crl = false;
    nested.purpose = None;
    nested.identities.clear();
    nested
}

/// The report on a CRL issuer's own path, validated as
/// [`crl_issuer_path`] validates it, under `continuation` and within
/// `budget`, after the verification's `lookups`, and the work its search
/// spent. The verification charges reports to an allowance of their own,
/// and what a report opens is not recorded, so a report reaches the
/// failures the verification found, and the verdict and its events do not
/// depend on whether reports are made.
pub(crate) fn crl_issuer_report(
    issuer: &Certificate,
    intermediates: &[Certificate],
    store: &TrustStore,
    options: &VerifyOptions,
    continuation: Continuation,
    budget: u64,
    lookups: Lookups,
) -> (VerifyReport, u64) {
    let nested = crl_path_options(options);
    let mut builder = builder::Builder::new(issuer, intermediates, store, &nested);
    builder.ledger.budget = work::Budget::with_limit(budget);
    builder.ledger.lookups = lookups;
    let search = Search::run(&mut builder, &nested, &NoRevocation);
    let spent = budget.saturating_sub(builder.ledger.budget.left());
    let result = search.result(&builder);
    let replayed = search.replay(&mut builder, &nested, &NoRevocation, continuation);
    let report = VerifyReport {
        chain: builder.chain(&replayed.path).0,
        events: replayed.events,
        crl_paths: replayed.crl_paths,
        policies: replayed.policies,
        result,
    };
    (report, spent)
}

/// The trust anchor a CRL issuer's own path reaches, validated as `verify`
/// validates with `options`, within `budget`, the work it spent, and
/// `lookups`, the verification's record of the files opened, with what
/// this path's search opened after it: both oracles keep one store, so a
/// file a CRL path's checks open counts for the rest of the verification.
/// Under [`CrlCheck::All`] every certificate of the CRL path has its
/// revocation checked, as both oracles check it under `-crl_check_all`,
/// and under [`CrlCheck::Target`] none, as under `-crl_check`; never with
/// `extended_crl`, so a CRL path never needs another; and without a
/// purpose or reference identities.
pub(crate) fn crl_issuer_path(
    issuer: &Certificate,
    intermediates: &[Certificate],
    store: &TrustStore,
    options: &VerifyOptions,
    budget: u64,
    lookups: Lookups,
) -> (Option<Vec<u8>>, u64, Lookups) {
    let nested = crl_path_options(options);
    let mut builder = builder::Builder::new(issuer, intermediates, store, &nested);
    builder.ledger.budget = work::Budget::with_limit(budget);
    builder.ledger.lookups = lookups;
    let search = Search::run(&mut builder, &nested, &NoRevocation);
    let spent = budget.saturating_sub(builder.ledger.budget.left());
    let reached = search
        .result(&builder)
        .ok()
        .and_then(|path| path.anchor().map(|anchor| anchor.to_der().to_vec()));
    (reached, spent, core::mem::take(&mut builder.ledger.lookups))
}

/// One complete path validated during the search: its failure, the path,
/// the work left and the files opened when its validation began, and its
/// events.
struct Attempt {
    error: VerifyError,
    path: Vec<usize>,
    budget: u64,
    lookups: Lookups,
    events: Vec<VerifyEvent>,
}

/// What a search found: the path that validated, the first complete path
/// that failed, the one the budget ran out on, and the first branch that
/// stopped short of an anchor.
struct Search {
    verified: Option<(Vec<usize>, PolicySets, Vec<VerifyEvent>)>,
    first_failure: Option<Attempt>,
    limit: Option<Attempt>,
    dead_end: Option<builder::DeadEnd>,
    exhausted: bool,
}

impl Search {
    /// Searches and validates, stopping at each path's first failure,
    /// until a path verifies, the paths run out, or the budget does.
    fn run(
        builder: &mut builder::Builder<'_>,
        options: &VerifyOptions,
        revocation: &dyn Revocation,
    ) -> Self {
        let mut verified = None;
        let mut first_failure: Option<Attempt> = None;
        let mut limit: Option<Attempt> = None;
        let dead_end = builder.search(&mut |complete| {
            let path = complete.path.to_vec();
            let budget = complete.ledger.budget.left();
            let lookups = complete.ledger.lookups.clone();
            let mut events = Vec::new();
            let mut sink = validate::Sink::new(Continuation::Stop, &mut events);
            match validate::validate(
                complete,
                options,
                revocation,
                validate::Top::Anchor,
                &mut sink,
            ) {
                Ok(sets) => {
                    verified = Some((path, sets, events));
                    true
                }
                Err(error) => {
                    let attempt = || Attempt {
                        error,
                        path: path.clone(),
                        budget,
                        lookups: lookups.clone(),
                        events: events.clone(),
                    };
                    if error.kind() == VerifyErrorKind::WorkLimitExceeded {
                        limit = Some(attempt());
                    }
                    if first_failure.is_none() {
                        first_failure = Some(attempt());
                    }
                    revocation_failure(error.kind())
                }
            }
        });
        Self {
            verified,
            first_failure,
            limit,
            dead_end,
            exhausted: builder.ledger.budget.exhausted(),
        }
    }

    /// What [`verify`] returns: the path that validated; or, when the
    /// budget ran out, the failure that says so; or the first complete
    /// path's failure; or why the first branch stopped short.
    fn result(&self, builder: &builder::Builder<'_>) -> Result<VerifiedPath, VerifyError> {
        if let Some((path, sets, _)) = &self.verified {
            let (chain, anchor) = builder.chain(path);
            return Ok(VerifiedPath {
                certificates: chain.into_iter().map(|entry| entry.certificate).collect(),
                anchor,
                policies: sets.user.iter().map(|valid| valid.policy.clone()).collect(),
            });
        }
        if self.exhausted {
            return Err(self.limit.as_ref().map_or(
                VerifyError::new(VerifyErrorKind::WorkLimitExceeded, 0),
                |attempt| attempt.error,
            ));
        }
        Err(self
            .first_failure
            .as_ref()
            .map(|attempt| attempt.error)
            .or(self.dead_end.as_ref().map(|dead_end| dead_end.error))
            .unwrap_or(VerifyError::new(
                VerifyErrorKind::UnableToGetIssuerCertLocally,
                0,
            )))
    }

    /// The path [`Search::result`] reports on, with its events under
    /// `continuation` and its policy sets. The first failing path is
    /// validated again from the work it began with and the files then
    /// open, its signature verdicts already known, so it reaches the same
    /// first failure, and what it opens going on past that is recorded
    /// after what the search opened; a branch that stopped short is
    /// validated as far as it went, after its failure, when `continuation`
    /// goes on past that.
    fn replay(
        self,
        builder: &mut builder::Builder<'_>,
        options: &VerifyOptions,
        revocation: &dyn Revocation,
        continuation: Continuation,
    ) -> Replayed {
        let replayed = |path, events, policies| Replayed {
            path,
            events,
            crl_paths: Vec::new(),
            policies,
        };
        if let Some((path, sets, events)) = self.verified {
            return replayed(path, events, Some(sets));
        }
        if self.exhausted {
            return match self.limit {
                Some(attempt) => replayed(attempt.path, attempt.events, None),
                None => replayed(
                    vec![0],
                    vec![VerifyEvent::Failed(VerifyError::new(
                        VerifyErrorKind::WorkLimitExceeded,
                        0,
                    ))],
                    None,
                ),
            };
        }
        let searched = builder.ledger.lookups.clone();
        let (path, budget, top, first) = match (self.first_failure, self.dead_end) {
            (Some(attempt), _) if continuation == Continuation::Stop => {
                return replayed(attempt.path, attempt.events, None);
            }
            (Some(attempt), _) => {
                builder.ledger.lookups = attempt.lookups;
                (
                    attempt.path,
                    attempt.budget,
                    validate::Top::Anchor,
                    Vec::new(),
                )
            }
            (None, Some(dead_end)) => {
                // Past the depth limit both oracles report error 22 at the
                // top, then the error the top has (20 for an issuer not
                // looked for, 19 for a self-signed certificate), then the
                // path's own.
                let mut first = vec![dead_end.error];
                if dead_end.error.kind() == VerifyErrorKind::CertChainTooLong {
                    first.push(builder.dead_end(&dead_end.path, false));
                }
                let top = match first.last().map(VerifyError::kind) {
                    Some(
                        VerifyErrorKind::DepthZeroSelfSignedCert
                        | VerifyErrorKind::SelfSignedCertInChain,
                    ) => validate::Top::SelfSigned,
                    _ => validate::Top::Unfinished,
                };
                (dead_end.path, work::WORK_LIMIT, top, first)
            }
            (None, None) => {
                let error = VerifyError::new(VerifyErrorKind::UnableToGetIssuerCertLocally, 0);
                return replayed(vec![0], vec![VerifyEvent::Failed(error)], None);
            }
        };
        let mut events = Vec::new();
        let mut sink = validate::Sink::new(continuation, &mut events);
        if first.into_iter().any(|error| sink.fail(error).is_err()) {
            return replayed(path, events, None);
        }
        builder.ledger.budget = work::Budget::with_limit(budget);
        validate::validate(builder.path(&path), options, revocation, top, &mut sink).ok();
        let replayed_lookups = core::mem::replace(&mut builder.ledger.lookups, searched);
        builder.ledger.lookups.merge(&replayed_lookups);
        let policies = sink.policies();
        let crl_paths = sink.crl_paths();
        Replayed {
            path,
            events,
            crl_paths,
            policies,
        }
    }
}

/// What [`Search::replay`] gives a report: the path, its events, the
/// reports on CRL issuers' paths that failed, and the policy sets.
struct Replayed {
    path: Vec<usize>,
    events: Vec<VerifyEvent>,
    crl_paths: Vec<(usize, VerifyReport)>,
    policies: Option<PolicySets>,
}

/// Whether a failure is revocation's, which ends the search: both oracles
/// try no other path when the one they built fails revocation, so a
/// certificate revoked on the first path is not passed by another path
/// through another certificate of the same key (`alt/A-first-revoked`).
fn revocation_failure(kind: VerifyErrorKind) -> bool {
    matches!(
        kind,
        VerifyErrorKind::UnableToGetCrl
            | VerifyErrorKind::CrlSignatureFailure
            | VerifyErrorKind::CrlNotYetValid
            | VerifyErrorKind::CrlHasExpired
            | VerifyErrorKind::CertRevoked
            | VerifyErrorKind::KeyUsageNoCrlSign
            | VerifyErrorKind::UnhandledCriticalCrlExtension
            | VerifyErrorKind::DifferentCrlScope
            | VerifyErrorKind::CrlPathValidationError
    )
}

/// The extensions oxi-ssl processes when they are critical. Others marked
/// critical fail the certificate (RFC 5280 section 4.2), the key
/// identifiers, alternative issuer names and access descriptions included,
/// which RFC 5280 never lets a CA mark critical, as OpenSSL 4.1.1 does
/// (docs/research/x509-oracle.md).
const HANDLED: [ObjectIdentifier; 11] = [
    BasicConstraints::OID,
    KeyUsage::OID,
    ExtendedKeyUsage::OID,
    SubjectAltName::OID,
    NameConstraints::OID,
    CertificatePolicies::OID,
    PolicyMappings::OID,
    PolicyConstraints::OID,
    InhibitAnyPolicy::OID,
    NETSCAPE_CERT_TYPE,
    CRL_DISTRIBUTION_POINTS,
];

/// cRLDistributionPoints (RFC 5280 section 4.2.1.13), which revocation
/// checking reads; OpenSSL handles it critical too.
const CRL_DISTRIBUTION_POINTS: ObjectIdentifier = ObjectIdentifier::from_dotted("2.5.29.31");

/// Netscape's certificate type, which OpenSSL's purposes read.
const NETSCAPE_CERT_TYPE: ObjectIdentifier = ObjectIdentifier::from_dotted("2.16.840.1.113730.1.1");

/// What validation needs from a certificate, decoded once.
#[derive(Debug)]
pub(crate) struct Facts<'a> {
    pub(crate) certificate: &'a Certificate,
    pub(crate) subject: Vec<u8>,
    pub(crate) issuer: Vec<u8>,
    pub(crate) trusted: bool,
    /// The trust settings it came with into the store.
    pub(crate) trust: Option<&'a TrustSettings>,
    pub(crate) basic_constraints: Option<BasicConstraints>,
    pub(crate) key_usage: Option<KeyUsage>,
    pub(crate) key_usage_critical: bool,
    pub(crate) extended_key_usage: Option<ExtendedKeyUsage>,
    pub(crate) extended_key_usage_critical: bool,
    pub(crate) subject_alt_name: Option<SubjectAltName>,
    pub(crate) name_constraints: Option<NameConstraints>,
    pub(crate) policies: Option<CertificatePolicies>,
    /// Whether the certificatePolicies extension is critical.
    pub(crate) policies_critical: bool,
    pub(crate) policy_mappings: Option<PolicyMappings>,
    pub(crate) policy_constraints: Option<PolicyConstraints>,
    pub(crate) inhibit_any_policy: Option<InhibitAnyPolicy>,
    pub(crate) subject_key_id: Option<Vec<u8>>,
    pub(crate) authority_key_id: Option<AuthorityKeyIdentifier>,
    /// A known extension other than a policy one whose DER does not
    /// decode. Both oracles then neither chain the certificate to an issuer
    /// nor use it as one, and fail with error 20
    /// (docs/research/x509-oracle.md); path building does the same.
    pub(crate) malformed: bool,
    /// The first known extension that decodes but breaks the profile, as
    /// [`VerifyErrorKind::InvalidExtension`] or
    /// [`VerifyErrorKind::SubtreeMinMax`].
    pub(crate) invalid: Option<VerifyErrorKind>,
    /// [`Facts::invalid`] under `x509_strict`, which reports three of the
    /// views' refusals itself ([`strict::Marks::excuse`]).
    pub(crate) invalid_strict: Option<VerifyErrorKind>,
    /// What the `x509_strict` checks read where the views refuse.
    pub(crate) marks: strict::Marks,
    /// A policy extension that does not decode or breaks the profile.
    pub(crate) invalid_policy: bool,
    pub(crate) unhandled_critical: bool,
    /// The first octet of a Netscape certificate type extension, whose bits
    /// from the top are SSL client, SSL server, S/MIME, object signing, a
    /// reserved bit, SSL CA, S/MIME CA, and object-signing CA.
    pub(crate) netscape_cert_type: Option<u8>,
    key: OnceCell<Result<PublicKey, Error>>,
    /// The subject's public key as the caller of [`verify_with_target_key`]
    /// decoded it, which [`Facts::public_key`] takes in place of decoding.
    given_key: Option<&'a PublicKey>,
    names: OnceCell<constraints::Names>,
    subtrees: OnceCell<Option<constraints::Subtrees>>,
}

/// How a known extension failed to decode.
#[derive(Default)]
struct Decoding {
    malformed: bool,
    invalid: Option<VerifyErrorKind>,
    invalid_strict: Option<VerifyErrorKind>,
    invalid_policy: bool,
    marks: strict::Marks,
}

impl Decoding {
    /// The extension of kind `T`, or `None`, noting a failure: DER that
    /// does not decode is malformed, anything else breaks the profile.
    fn extension<T: ExtensionValue>(&mut self, extensions: &Extensions) -> Option<T> {
        extensions.find().unwrap_or_else(|err| {
            match err {
                Error::Der(_) => self.malformed = true,
                Error::SubtreeDistance => {
                    self.invalid.get_or_insert(VerifyErrorKind::SubtreeMinMax);
                    self.invalid_strict
                        .get_or_insert(VerifyErrorKind::SubtreeMinMax);
                }
                _ => {
                    self.invalid
                        .get_or_insert(VerifyErrorKind::InvalidExtension);
                    if !self.marks.excuse(&T::OID) {
                        self.invalid_strict
                            .get_or_insert(VerifyErrorKind::InvalidExtension);
                    }
                }
            }
            None
        })
    }

    /// A policy extension of kind `T`, or `None`, noting any failure.
    fn policy<T: ExtensionValue>(&mut self, extensions: &Extensions) -> Option<T> {
        extensions.find().unwrap_or_else(|_| {
            self.invalid_policy = true;
            None
        })
    }
}

impl<'a> Facts<'a> {
    pub(crate) fn new(certificate: &'a Certificate, trusted: bool, subject: Vec<u8>) -> Self {
        let extensions = certificate.extensions();
        let mut decoding = Decoding {
            marks: strict::Marks::read(extensions),
            ..Decoding::default()
        };
        let basic_constraints = decoding.extension(extensions);
        let key_usage: Option<KeyUsage> = decoding.extension(extensions);
        let extended_key_usage = decoding.extension(extensions);
        let subject_alt_name = decoding.extension(extensions);
        let name_constraints = decoding.extension(extensions);
        let subject_key_id: Option<SubjectKeyIdentifier> = decoding.extension(extensions);
        let authority_key_id = decoding.extension(extensions).or_else(|| {
            // An issuer or a serial number alone, which the view refuses:
            // both oracles match issuers against the fields given all the
            // same, so a mismatch leaves no issuer (20).
            if !decoding.marks.unpaired_authority_key_id() {
                return None;
            }
            let value = extensions.get(&AuthorityKeyIdentifier::OID)?.value();
            AuthorityKeyIdentifier::read_unpaired(value).ok()
        });
        let policies = decoding.policy(extensions);
        let policy_mappings = decoding.policy(extensions);
        let policy_constraints = decoding.policy(extensions);
        let inhibit_any_policy = decoding.policy(extensions);
        let netscape_cert_type = netscape_cert_type(extensions, &mut decoding.malformed);
        let critical =
            |oid: &ObjectIdentifier| extensions.get(oid).is_some_and(Extension::critical);
        let unhandled_critical = extensions
            .iter()
            .any(|extension| extension.critical() && !HANDLED.contains(extension.oid()));
        if let Some(usage) = key_usage
            && !key_usage_fits_key(usage, certificate.subject_public_key_info())
        {
            decoding
                .invalid
                .get_or_insert(VerifyErrorKind::InvalidExtension);
            decoding
                .invalid_strict
                .get_or_insert(VerifyErrorKind::InvalidExtension);
        }
        Self {
            certificate,
            issuer: names::canonical(certificate.issuer()),
            subject,
            trusted,
            trust: None,
            basic_constraints,
            key_usage,
            key_usage_critical: critical(&KeyUsage::OID),
            extended_key_usage,
            extended_key_usage_critical: critical(&ExtendedKeyUsage::OID),
            subject_alt_name,
            name_constraints,
            policies,
            policies_critical: critical(&CertificatePolicies::OID),
            policy_mappings,
            policy_constraints,
            inhibit_any_policy,
            subject_key_id: subject_key_id.map(|skid| skid.0),
            authority_key_id,
            malformed: decoding.malformed,
            invalid: decoding.invalid,
            invalid_strict: decoding.invalid_strict,
            marks: decoding.marks,
            invalid_policy: decoding.invalid_policy,
            unhandled_critical,
            netscape_cert_type,
            key: OnceCell::new(),
            given_key: None,
            names: OnceCell::new(),
            subtrees: OnceCell::new(),
        }
    }

    /// The names name constraints are checked on, prepared once.
    pub(crate) fn constrained_names(&self) -> &constraints::Names {
        self.names.get_or_init(|| {
            constraints::Names::new(self.certificate.subject(), self.subject_alt_name.as_ref())
        })
    }

    /// The name constraints this certificate sets, prepared once.
    pub(crate) fn subtrees(&self) -> Option<&constraints::Subtrees> {
        self.subtrees
            .get_or_init(|| {
                self.name_constraints
                    .as_ref()
                    .map(constraints::Subtrees::new)
            })
            .as_ref()
    }

    /// Whether the public key is decoded already.
    pub(crate) fn key_decoded(&self) -> bool {
        self.key.get().is_some()
    }

    /// Subject and issuer names match (RFC 5280 section 6.1).
    pub(crate) fn self_issued(&self) -> bool {
        self.subject == self.issuer
    }

    /// Self-issued, and the authority key identifier, where present, names
    /// this certificate: openssl-verification-options(1)'s "apparently
    /// self-signed", checked without the signature.
    pub(crate) fn apparently_self_signed(&self) -> bool {
        self.self_issued() && self.authority_key_id_names(self)
    }

    /// Whether this certificate's authority key identifier allows `issuer`:
    /// each field present in both agrees with the issuer's subject key
    /// identifier, serial number, and issuer name.
    pub(crate) fn authority_key_id_names(&self, issuer: &Facts<'_>) -> bool {
        self.authority_key_id
            .as_ref()
            .is_none_or(|akid| akid_allows(akid, issuer))
    }

    /// Takes `key`, decoded already, for the subject's public key when it
    /// encodes to this certificate's subjectPublicKeyInfo:
    /// [`Facts::public_key`] then copies it where it would decode the key,
    /// at the same point and at the same cost to the budget.
    pub(crate) fn take_key(&mut self, key: &'a PublicKey) {
        if key.to_der() == self.certificate.subject_public_key_info() {
            self.given_key = Some(key);
        }
    }

    /// The subject's public key, decoded on first use.
    pub(crate) fn public_key(&self) -> Result<&PublicKey, Error> {
        self.key
            .get_or_init(|| {
                self.given_key
                    .map_or_else(|| self.certificate.public_key(), |key| Ok(key.clone()))
            })
            .as_ref()
            .map_err(|err| *err)
    }

    /// Whether `time` is inside the validity period, or `unchecked`
    /// (`-no_check_time`).
    pub(crate) fn valid_at(&self, time: DateTime, unchecked: bool) -> bool {
        if unchecked {
            return true;
        }
        let validity = self.certificate.validity();
        validity.not_before.date_time() <= time && time <= validity.not_after.date_time()
    }
}

/// Whether an authority key identifier, a certificate's or a CRL's, allows
/// `issuer`: each field present in both agrees with the issuer's subject
/// key identifier, serial number, and issuer name.
pub(crate) fn akid_allows(akid: &AuthorityKeyIdentifier, issuer: &Facts<'_>) -> bool {
    if let (Some(key_id), Some(skid)) = (&akid.key_identifier, &issuer.subject_key_id)
        && key_id != skid
    {
        return false;
    }
    if let Some(serial) = &akid.authority_cert_serial_number
        && serial != issuer.certificate.serial_number()
    {
        return false;
    }
    if let Some(names) = &akid.authority_cert_issuer
        && let Some(GeneralName::DirectoryName(name)) = names
            .iter()
            .find(|name| matches!(name, GeneralName::DirectoryName(_)))
        && names::canonical(name) != issuer.issuer
    {
        return false;
    }
    true
}

/// The first octet of the Netscape certificate type BIT STRING, if the
/// certificate has one, noting an extension that does not decode as
/// malformed.
fn netscape_cert_type(extensions: &Extensions, malformed: &mut bool) -> Option<u8> {
    let extension = extensions.get(&NETSCAPE_CERT_TYPE)?;
    let mut reader = oxi_ssl_asn1::Reader::new(extension.value());
    let bits = reader
        .read::<oxi_ssl_asn1::BitString<'_>>()
        .ok()
        .filter(|_| reader.is_empty());
    match bits {
        Some(bits) => Some(bits.as_bytes().first().copied().unwrap_or(0)),
        None => {
            *malformed = true;
            None
        }
    }
}

/// Whether a keyUsage suits the subject's key: an ML-DSA or SLH-DSA key
/// only signs, so its keyUsage holds a signing bit and no encipherment or
/// agreement bit (RFC 9881 section 5, RFC 9909 section 6), and an ML-KEM
/// key only encapsulates, so keyEncipherment is its only bit (RFC 9935
/// section 5). Both oracles accept these certificates.
fn key_usage_fits_key(usage: KeyUsage, spki: &[u8]) -> bool {
    let Some(algorithm) = oxi_ssl_pkcs::SubjectPublicKeyInfo::from_der(spki)
        .ok()
        .and_then(|info| oxi_ssl_pkcs::KeyAlgorithm::from_oid(info.algorithm.oid()))
    else {
        return true;
    };
    let bits = usage.bits();
    let signing = KeyUsage::DIGITAL_SIGNATURE
        | KeyUsage::CONTENT_COMMITMENT
        | KeyUsage::KEY_CERT_SIGN
        | KeyUsage::CRL_SIGN;
    match algorithm {
        oxi_ssl_pkcs::KeyAlgorithm::MlDsa(_) | oxi_ssl_pkcs::KeyAlgorithm::SlhDsa(_) => {
            bits & signing != 0 && bits & !signing == 0
        }
        oxi_ssl_pkcs::KeyAlgorithm::MlKem(_) => bits == KeyUsage::KEY_ENCIPHERMENT,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use oxi_ssl_asn1::DateTime;
    use oxi_ssl_pkcs::PrivateKey;
    use oxi_ssl_pkey::ed25519::SigningKey;

    use super::work::Budget;
    use super::{
        Lookups, NoRevocation, Purpose, Search, TrustStore, VerifyErrorKind, VerifyOptions, builder,
    };
    use crate::name::attribute;
    use crate::{
        Algorithm, AttributeValue, BasicConstraints, Certificate, CertificateBuilder,
        CertificatePolicies, ExtendedKeyUsage, Extension, Name, PolicyConstraints,
        PolicyInformation, Validity,
    };
    use oxi_ssl_asn1::ObjectIdentifier;

    fn issue(issuer: &str, signer: &PrivateKey, subject: &str, key: &PrivateKey) -> Certificate {
        let name = |text: &str| {
            Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
        };
        let validity = Validity::new(
            DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
            DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
        );
        let ca = BasicConstraints {
            ca: true,
            path_len_constraint: None,
        };
        CertificateBuilder::new(
            1.into(),
            name(issuer),
            validity,
            name(subject),
            &key.public_key(),
        )
        .extension(Extension::from_value(true, &ca))
        .sign_deterministic(
            signer,
            Algorithm::for_key(signer.algorithm(), None).expect("alg"),
        )
        .expect("sign")
    }

    /// Both oracles keep every certificate of a hashed directory's file a
    /// lookup opens: root, filed only in int's file, is found once a lookup
    /// of int opened it, not by a lookup of its own name before that, and
    /// a record carried from one verification to the next keeps it open.
    #[test]
    fn a_misfiled_certificate_is_found_once_its_file_is_open() {
        let keys: [PrivateKey; 4] =
            [1, 2, 3, 4].map(|seed| PrivateKey::from(SigningKey::from_seed(&[seed; 32])));
        let root = issue("root", &keys[0], "root", &keys[0]);
        let int = issue("root", &keys[0], "int", &keys[1]);
        let leaf = issue("int", &keys[1], "leaf", &keys[2]);
        let lone = issue("root", &keys[0], "lone", &keys[3]);
        let hash = crate::subject_hash(int.subject());
        let name = alloc::format!("{hash:08x}.0");
        let file = [int.to_pem(), root.to_pem()].concat();
        let mut store = TrustStore::new();
        assert_eq!(
            store.add_hashed_files([(name.as_str(), file.as_bytes())]),
            1
        );
        assert!(store.contains(&int) && !store.contains(&root));
        assert_eq!(store.certificates().collect::<alloc::vec::Vec<_>>(), [&int]);
        assert_eq!(
            store
                .filed_certificates(hash)
                .collect::<alloc::vec::Vec<_>>(),
            [&int, &root]
        );
        let options = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0).expect("date"));
        assert!(super::verify(&leaf, &[], &store, &options).is_ok());
        let alone = super::verify(&lone, &[], &store, &options).expect_err("root unopened");
        assert_eq!(alone.kind(), VerifyErrorKind::UnableToGetIssuerCertLocally);
        let mut lookups = Lookups::new();
        for (target, verifies) in [(&lone, false), (&leaf, true), (&lone, true)] {
            let report = super::verify_report_with_lookups(
                target,
                &[],
                &store,
                &options,
                &NoRevocation,
                super::Continuation::Verify,
                &mut lookups,
            );
            assert_eq!(report.result().is_ok(), verifies);
        }
    }

    /// A key given for the target stands in for its own only when it is
    /// its own: an Ed448 key, which would pass security level 4 where the
    /// target's Ed25519 key fails, changes nothing.
    #[test]
    fn a_target_key_given_counts_only_when_it_is_the_targets() {
        let keys: [PrivateKey; 2] =
            [1, 2].map(|seed| PrivateKey::from(SigningKey::from_seed(&[seed; 32])));
        let stronger =
            PrivateKey::from(oxi_ssl_pkey::ed448::SigningKey::from_seed(&[3; 57])).public_key();
        let leaf = issue("root", &keys[0], "leaf", &keys[1]);
        let mut store = TrustStore::new();
        store.add(issue("root", &keys[0], "root", &keys[0]));
        let mut options = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0).expect("date"));
        let outcome = |result: Result<super::VerifiedPath, super::VerifyError>| {
            result
                .map(|path| path.certificates().len())
                .map_err(|error| error.kind())
        };
        for (level, expected) in [(3, Ok(2)), (4, Err(VerifyErrorKind::EeKeyTooSmall))] {
            options.security_level = Some(level);
            assert_eq!(
                outcome(super::verify(&leaf, &[], &store, &options)),
                expected
            );
            for key in [keys[1].public_key(), stronger.clone()] {
                assert_eq!(
                    outcome(super::verify_with_target_key(
                        &leaf,
                        &key,
                        &[],
                        &store,
                        &options
                    )),
                    expected,
                    "level {level}"
                );
            }
        }
    }

    /// RFC 5280 section 6.1.5 (b): the target's own requireExplicitPolicy
    /// of 0 asks for a valid policy at the end of the path.
    #[test]
    fn a_target_requiring_an_explicit_policy_needs_one() {
        let keys: [PrivateKey; 2] =
            [1, 2].map(|seed| PrivateKey::from(SigningKey::from_seed(&[seed; 32])));
        let mut store = TrustStore::new();
        store.add(issue("root", &keys[0], "root", &keys[0]));
        let options = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0).expect("date"));
        let name = |text: &str| {
            Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
        };
        let validity = Validity::new(
            DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
            DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
        );
        let require = PolicyConstraints {
            require_explicit_policy: Some(0),
            inhibit_policy_mapping: None,
        };
        let leaf = |policies: &[ObjectIdentifier]| {
            let mut builder = CertificateBuilder::new(
                2.into(),
                name("root"),
                validity,
                name("leaf"),
                &keys[1].public_key(),
            )
            .extension(Extension::from_value(true, &require));
            if !policies.is_empty() {
                let list = policies
                    .iter()
                    .map(|policy| PolicyInformation {
                        policy: policy.clone(),
                        qualifiers: vec![],
                    })
                    .collect();
                builder =
                    builder.extension(Extension::from_value(false, &CertificatePolicies(list)));
            }
            let algorithm = Algorithm::for_key(keys[0].algorithm(), None).expect("alg");
            builder
                .sign_deterministic(&keys[0], algorithm)
                .expect("sign")
        };
        let none = super::verify(&leaf(&[]), &[], &store, &options).expect_err("no policy");
        assert_eq!(
            (none.kind(), none.depth()),
            (VerifyErrorKind::NoExplicitPolicy, 0)
        );
        let gold = ObjectIdentifier::from_dotted("1.2.3.1");
        let path = super::verify(&leaf(core::slice::from_ref(&gold)), &[], &store, &options)
            .expect("gold");
        assert_eq!(path.policies(), [gold]);
    }

    /// The server-gated-cryptography usages stand in for serverAuth under
    /// `sslserver` and `nssslserver` only.
    #[test]
    fn sgc_usages_serve_only_server_purposes() {
        let keys: [PrivateKey; 2] =
            [1, 2].map(|seed| PrivateKey::from(SigningKey::from_seed(&[seed; 32])));
        let mut store = TrustStore::new();
        store.add(issue("root", &keys[0], "root", &keys[0]));
        let name = |text: &str| {
            Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
        };
        let validity = Validity::new(
            DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
            DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
        );
        let sgc = ExtendedKeyUsage(vec![ObjectIdentifier::from_dotted(
            "1.3.6.1.4.1.311.10.3.3",
        )]);
        let algorithm = Algorithm::for_key(keys[0].algorithm(), None).expect("alg");
        let leaf = CertificateBuilder::new(
            2.into(),
            name("root"),
            validity,
            name("leaf"),
            &keys[1].public_key(),
        )
        .extension(Extension::from_value(false, &sgc))
        .sign_deterministic(&keys[0], algorithm)
        .expect("sign");
        let mut options = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0).expect("date"));
        for (purpose, allowed) in [
            (Purpose::SslServer, true),
            (Purpose::NsSslServer, true),
            (Purpose::SslClient, false),
            (Purpose::SmimeSign, false),
        ] {
            options.purpose = Some(purpose);
            let result = super::verify(&leaf, &[], &store, &options).map(|_| ());
            let expected = if allowed {
                Ok(())
            } else {
                Err(VerifyErrorKind::InvalidPurpose)
            };
            assert_eq!(result.map_err(|err| err.kind()), expected, "{purpose:?}");
        }
    }

    #[test]
    fn a_verification_stops_when_its_budget_runs_out() {
        let keys: [PrivateKey; 3] =
            [1, 2, 3].map(|seed| PrivateKey::from(SigningKey::from_seed(&[seed; 32])));
        let root = issue("root", &keys[0], "root", &keys[0]);
        let pool = vec![issue("root", &keys[0], "int", &keys[1])];
        let leaf = issue("int", &keys[1], "leaf", &keys[2]);
        let mut store = TrustStore::new();
        store.add(root);
        let options = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0).expect("date"));
        let verify_within = |budget: Budget| {
            let mut search = builder::Builder::new(&leaf, &pool, &store, &options);
            search.ledger.budget = budget;
            Search::run(&mut search, &options, &NoRevocation).result(&search)
        };
        assert!(verify_within(Budget::new()).is_ok());
        let error = verify_within(Budget::with_limit(200_000)).expect_err("two signatures");
        assert_eq!(error.kind(), VerifyErrorKind::WorkLimitExceeded);
        assert_eq!(error.code(), 1);
        // Out of budget before any path is complete: no other failure to
        // report.
        let error = verify_within(Budget::with_limit(10)).expect_err("one lookup");
        assert_eq!(error.kind(), VerifyErrorKind::WorkLimitExceeded);
    }
}
