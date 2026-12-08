//! RFC 5280 section 6.1 over one path, from the trust anchor down to the
//! target, with RFC 9618's policy graph in place of the policy tree.
//!
//! The checks run in the order `openssl verify` reports failures, which is
//! also cheapest first, and a path stops at the first stage that fails
//! (docs/research/x509-oracle.md has the pairs both oracles were run on):
//!
//! 1. Each certificate's own fields: the target's key strength (66) first,
//!    then the anchor's trust settings (28), then extensions, CA marks,
//!    the `x509_strict` checks ([`strict`]), path length and purpose (41,
//!    34, 79, 25, 26) from the target up, then
//!    key and signature-digest strength (67, 68) from the target up, then
//!    the reference identities (62, 64, 63). The first in that order is
//!    reported.
//! 2. Revocation, from the target up (see [`revocation`]), before any
//!    signature, as both oracles check it.
//! 3. Signatures and validity periods from the anchor down: each
//!    certificate's signature, then its dates, ending at the first
//!    signature that fails. Signatures come before name constraints and
//!    policies, so a path with a link that is not real costs one signature
//!    check, made with a key the trust anchor vouches for.
//! 4. Name constraints from the anchor down.
//! 5. Policies from the anchor down: at each certificate, an empty graph
//!    under an explicit-policy requirement (43), then an invalid policy
//!    extension or mapping (42); 43 at the end of the path last.
//!
//! Each stage reports its failures, and each certificate that passes its
//! signature and validity checks, to a [`Sink`], in the order OpenSSL's
//! verify callback sees them; the sink's [`Continuation`] says whether
//! validation goes on past a failure. [`verify`](crate::verify) stops at
//! the first, so its error is always the first event of a
//! [`VerifyReport`](crate::VerifyReport) of the same path.
//!
//! The trust anchor is a certificate here, and, as OpenSSL does, its trust
//! settings, its validity period, its CA marks, its pathLenConstraint, its
//! key strength and its name constraints count (RFC 5937 lets a trust
//! anchor's certificate constrain the path); its own signature is checked
//! only on request, and its policy extensions are not processed (RFC 5280
//! section 6.1.1 starts policy processing below the anchor).

use alloc::vec::Vec;

use crate::verify::builder::CompletePath;
use crate::verify::constraints::{self, Subtrees};
use crate::verify::error::{VerifyError, VerifyErrorKind};
use crate::verify::level::{required_bits, signature_bits, spki_bits};
use crate::verify::policy::PolicyGraph;
use crate::verify::report::{Continuation, PolicySets, VerifyEvent};
use crate::verify::revocation::{self, CrlCheck};
use crate::verify::strict;
use crate::verify::{Facts, Purpose, Revocation, VerifyOptions};
use crate::{Certificate, CertificatePolicies, Error, KeyUsage};

/// Where validation reports, and whether it goes on past a failure.
pub(crate) struct Sink<'e> {
    continuation: Continuation,
    events: &'e mut Vec<VerifyEvent>,
    first: Option<VerifyError>,
    policies: Option<PolicySets>,
    /// The reports on CRL issuers' paths that failed, each with the number
    /// of events before it.
    crl_paths: Vec<(usize, crate::VerifyReport)>,
}

impl<'e> Sink<'e> {
    pub(crate) fn new(continuation: Continuation, events: &'e mut Vec<VerifyEvent>) -> Self {
        Self {
            continuation,
            events,
            first: None,
            policies: None,
            crl_paths: Vec::new(),
        }
    }

    /// The continuation, when the sink keeps reports on CRL issuers'
    /// paths: a report's, not a search's, which stops at the first
    /// failure.
    pub(crate) fn crl_path_continuation(&self) -> Option<Continuation> {
        (self.continuation != Continuation::Stop).then_some(self.continuation)
    }

    /// Keeps the report on a CRL issuer's path that failed, before the
    /// next event.
    pub(crate) fn crl_path(&mut self, report: crate::VerifyReport) {
        self.crl_paths.push((self.events.len(), report));
    }

    /// The reports on CRL issuers' paths kept.
    pub(crate) fn crl_paths(&mut self) -> Vec<(usize, crate::VerifyReport)> {
        core::mem::take(&mut self.crl_paths)
    }

    /// Reports a failure, and gives it back as `Err` when validation stops
    /// there. Running out of work always stops.
    pub(crate) fn fail(&mut self, error: VerifyError) -> Result<(), VerifyError> {
        self.events.push(VerifyEvent::Failed(error));
        self.first.get_or_insert(error);
        if error.kind() != VerifyErrorKind::WorkLimitExceeded
            && self.continuation.continues_after(error.kind())
        {
            Ok(())
        } else {
            Err(error)
        }
    }

    /// Reports that the certificate at `depth` passed.
    fn pass(&mut self, depth: usize) {
        self.events.push(VerifyEvent::Passed(depth));
    }

    /// The first failure reported.
    pub(crate) fn first(&self) -> Option<VerifyError> {
        self.first
    }

    /// The policy sets, once policy processing has run.
    pub(crate) fn policies(&mut self) -> Option<PolicySets> {
        self.policies.take()
    }
}

/// How the path ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Top {
    /// At a trust anchor.
    Anchor,
    /// Short of one, at a self-signed certificate (errors 18 and 19).
    SelfSigned,
    /// Short of one, at a certificate whose issuer was not found, or past
    /// the depth limit (errors 20, 2 and 22).
    Unfinished,
}

/// The failures one stage notes.
#[derive(Default)]
struct Failures(Vec<VerifyError>);

impl Failures {
    fn note(&mut self, kind: VerifyErrorKind, depth: usize) {
        self.0.push(VerifyError::new(kind, depth));
    }

    /// Reports the failures in the order the oracle does, ties going to
    /// the one noted first, each once.
    fn emit(self, sink: &mut Sink<'_>) -> Result<(), VerifyError> {
        let mut ordered: Vec<(usize, VerifyError)> = self.0.into_iter().enumerate().collect();
        ordered.sort_by_key(|(order, error)| (rank(error), *order));
        let mut reported: Vec<VerifyError> = Vec::new();
        for (_, error) in ordered {
            if !reported.contains(&error) {
                reported.push(error);
                sink.fail(error)?;
            }
        }
        Ok(())
    }
}

/// The order failures of the first two stages are reported in, ties going
/// to the one noted first.
fn rank(error: &VerifyError) -> (u8, isize) {
    use VerifyErrorKind as K;
    let depth = isize::try_from(error.depth()).unwrap_or(isize::MAX);
    match error.kind() {
        K::EeKeyTooSmall => (0, 0),
        K::CertRejected => (1, 0),
        K::CaKeyTooSmall | K::CaMdTooWeak => (3, depth),
        K::HostnameMismatch | K::EmailMismatch | K::IpAddressMismatch => (4, 0),
        // Dates of a certificate come after its signature, and both after
        // those of the certificate above it.
        K::CertNotYetValid | K::CertHasExpired => (5, depth.saturating_mul(-2)),
        K::UnableToDecodeIssuerPublicKey
        | K::CertSignatureFailure
        | K::UnsupportedSignatureAlgorithm
        | K::SignatureAlgorithmMismatch
        | K::SignatureAlgorithmInconsistency => (5, depth.saturating_mul(-2).saturating_sub(1)),
        _ => (2, depth),
    }
}

/// The kind a certificate-level signature error reports as.
fn signature_failure(err: Error) -> VerifyErrorKind {
    match err {
        Error::SignatureAlgorithmMismatch => VerifyErrorKind::SignatureAlgorithmInconsistency,
        Error::UnsupportedAlgorithm => VerifyErrorKind::UnsupportedSignatureAlgorithm,
        Error::UnsupportedKey | Error::PublicKey(_) => {
            VerifyErrorKind::UnableToDecodeIssuerPublicKey
        }
        Error::KeyMismatch => VerifyErrorKind::SignatureAlgorithmMismatch,
        _ => VerifyErrorKind::CertSignatureFailure,
    }
}

fn work_limit(depth: usize) -> VerifyError {
    VerifyError::new(VerifyErrorKind::WorkLimitExceeded, depth)
}

/// The extension checks every certificate gets: each known extension
/// decodes and keeps to the profile, and no critical one goes unprocessed.
fn check_extensions(
    facts: &Facts<'_>,
    depth: usize,
    options: &VerifyOptions,
    failures: &mut Failures,
) {
    let invalid = if options.x509_strict {
        facts.invalid_strict
    } else {
        facts.invalid
    };
    if facts.malformed || invalid == Some(VerifyErrorKind::InvalidExtension) {
        failures.note(VerifyErrorKind::InvalidExtension, depth);
    }
    if facts.unhandled_critical && !options.ignore_critical {
        failures.note(VerifyErrorKind::UnhandledCriticalExtension, depth);
    }
}

/// Key strength under the security level: a CA's key, and the digest of
/// the signature `issuer` made on `facts`. The target's key is checked
/// first of all, apart.
fn check_level(
    path: &[&Facts<'_>],
    depth: usize,
    needed: u32,
    ledger: &mut crate::verify::builder::Ledger,
    failures: &mut Failures,
) -> Result<(), VerifyError> {
    let Some(&facts) = path.get(depth) else {
        return Ok(());
    };
    if depth > 0 {
        let key = ledger.key(facts).map_err(|_| work_limit(depth))?;
        let own = spki_bits(facts.certificate.subject_public_key_info(), key);
        if own.is_none_or(|bits| bits < needed) {
            failures.note(VerifyErrorKind::CaKeyTooSmall, depth);
        }
    }
    if let Some(&issuer) = path.get(depth + 1) {
        let key = ledger.key(issuer).map_err(|_| work_limit(depth))?;
        if let Some(signer) = spki_bits(issuer.certificate.subject_public_key_info(), key)
            && signature_bits(facts.certificate.signature_algorithm(), signer) < needed
        {
            failures.note(VerifyErrorKind::CaMdTooWeak, depth);
        }
    }
    Ok(())
}

/// A keyUsage without keyCertSign (section 6.1.4 (n)), which OpenSSL counts
/// as no CA.
fn lacks_cert_sign(facts: &Facts<'_>) -> bool {
    facts
        .key_usage
        .is_some_and(|usage| !usage.contains(KeyUsage::KEY_CERT_SIGN))
}

/// Validates the path (target first, its top last), reporting to `sink`,
/// and gives the policy sets, or the first failure reported. A path that
/// stops short of a trust anchor (`top` other than [`Top::Anchor`]) is
/// validated as far as it goes, after its path-building failure.
pub(crate) fn validate(
    complete: CompletePath<'_, '_>,
    options: &VerifyOptions,
    hook: &dyn Revocation,
    top: Top,
    sink: &mut Sink<'_>,
) -> Result<PolicySets, VerifyError> {
    let CompletePath {
        nodes,
        key_class,
        path,
        ledger,
        store,
        intermediates,
        anchor,
    } = complete;
    let facts: Vec<&Facts<'_>> = path.iter().filter_map(|&node| nodes.get(node)).collect();
    if facts.is_empty() || facts.len() != path.len() {
        return Err(sink
            .fail(VerifyError::new(
                VerifyErrorKind::UnableToGetIssuerCertLocally,
                0,
            ))
            .err()
            .or(sink.first())
            .unwrap_or(VerifyError::new(
                VerifyErrorKind::UnableToGetIssuerCertLocally,
                0,
            )));
    }
    let stages = (|| {
        match own_fields(&facts, options, ledger, top, anchor) {
            Ok(failures) => failures.emit(sink)?,
            Err(error) => sink.fail(error)?,
        }
        let sources = revocation::Sources {
            store,
            nodes,
            intermediates,
            hook,
        };
        revocations(&facts, anchor, &sources, options, hook, ledger, sink)?;
        signatures(&facts, path, key_class, options, ledger, top, sink)?;
        name_constraints(&facts, ledger, sink)?;
        policies(&facts, options, sink)
    })();
    match (stages, sink.first()) {
        (Ok(sets), None) => Ok(sets),
        (_, Some(first)) => Err(first),
        (Err(error), None) => Err(error),
    }
}

/// Stage 2: revocation, from the target up, before any signature, as
/// both oracles check it. [`CrlCheck::All`] checks every certificate below
/// the trust anchor (`anchor` in `path`, the top but for a target the
/// store holds under `partial_chain`, which nothing is below), and the
/// anchor too when its trust settings alone make it one (not apparently
/// self-signed, without `partial_chain`), as both oracles check it; its
/// issuer is not on the path, so no CRL can be used for it (3 in 4.1.1;
/// 3.5.10 checks the root's CRL with the anchor's own key, 8). 4.1.1
/// checks no other trust anchor under `-crl_check_all`, where 3.5.10
/// checks one that is not self-signed. [`CrlCheck::Target`] checks the
/// target, even when it is the anchor, unless it is apparently
/// self-signed. The hook runs for every certificate below the anchor,
/// after the CRLs.
fn revocations(
    path: &[&Facts<'_>],
    anchor: usize,
    sources: &revocation::Sources<'_, '_>,
    options: &VerifyOptions,
    hook: &dyn Revocation,
    ledger: &mut crate::verify::builder::Ledger,
    sink: &mut Sink<'_>,
) -> Result<(), VerifyError> {
    let n = path.len().saturating_sub(1);
    let certificates: Vec<&Certificate> = path.iter().map(|facts| facts.certificate).collect();
    for depth in 0..=n {
        let checked = match options.crl_check {
            CrlCheck::Off => false,
            CrlCheck::Target => {
                depth == 0
                    && (n > 0
                        || path
                            .first()
                            .is_some_and(|target| !target.apparently_self_signed()))
            }
            CrlCheck::All => {
                depth < anchor
                    || (depth == n
                        && path
                            .get(n)
                            .is_some_and(|top| anchored_by_trust_settings(top, n, options)))
            }
        };
        if checked {
            revocation::check(path, depth, sources, options, ledger, sink)?;
        }
        if depth < anchor
            && let Err(error) = hook.check(&certificates, depth, options.time)
        {
            sink.fail(error)?;
        }
    }
    Ok(())
}

/// Stage 1: the checks on each certificate's own fields.
fn own_fields(
    path: &[&Facts<'_>],
    options: &VerifyOptions,
    ledger: &mut crate::verify::builder::Ledger,
    top: Top,
    anchor_index: usize,
) -> Result<Failures, VerifyError> {
    let (Some(&target), Some((&anchor, _))) = (path.first(), path.split_last()) else {
        return Ok(Failures::default());
    };
    let n = path.len() - 1;
    let mut failures = Failures::default();
    let needed = options
        .security_level
        .map(required_bits)
        .filter(|&bits| bits > 0);
    if let Some(needed) = needed {
        let key = ledger.key(target).map_err(|_| work_limit(0))?;
        let bits = spki_bits(target.certificate.subject_public_key_info(), key);
        if bits.is_none_or(|bits| bits < needed) {
            failures.note(VerifyErrorKind::EeKeyTooSmall, 0);
        }
    }
    if let (Top::Anchor, Some(settings), Some(usage)) = (
        top,
        path.get(anchor_index).and_then(|anchor| anchor.trust),
        Purpose::trust_usage(options.purpose),
    ) && settings.verdict(&usage) == Some(false)
    {
        failures.note(VerifyErrorKind::CertRejected, anchor_index);
    }

    // After each certificate's CA mark, the `x509_strict` checks.
    let strict_checks = |facts: &Facts<'_>, depth: usize, failures: &mut Failures| {
        if options.x509_strict {
            strict::check(facts, depth == n, |kind| failures.note(kind, depth));
        }
    };

    // The trust anchor.
    check_extensions(anchor, n, options, &mut failures);
    if n > 0 && anchor.ca_mark().is_none() {
        failures.note(VerifyErrorKind::InvalidCa, n);
    }
    strict_checks(anchor, n, &mut failures);
    if n > 0
        && let Some(purpose) = options.purpose
        && !purpose.ca_allows(anchor)
    {
        failures.note(VerifyErrorKind::InvalidPurpose, n);
    }
    let mut max_path_length = anchor
        .basic_constraints
        .and_then(|bc| bc.path_len_constraint)
        .and_then(|length| usize::try_from(length).ok())
        .map_or(n, |length| length.min(n));
    // The depth of the certificate whose pathLenConstraint set
    // max_path_length, where OpenSSL reports the constraint exceeded.
    let mut path_length_set_at = n;

    for depth in (0..n).rev() {
        let Some(&facts) = path.get(depth) else {
            continue;
        };
        check_extensions(facts, depth, options, &mut failures);
        if depth == 0 {
            strict_checks(facts, depth, &mut failures);
            break;
        }
        // Section 6.1.4 (k) to (n), and the purpose's CA checks.
        if !facts.basic_constraints.is_some_and(|bc| bc.ca) || lacks_cert_sign(facts) {
            failures.note(VerifyErrorKind::InvalidCa, depth);
        }
        strict_checks(facts, depth, &mut failures);
        if !facts.self_issued() {
            if max_path_length == 0 {
                failures.note(VerifyErrorKind::PathLengthExceeded, path_length_set_at);
            } else {
                max_path_length -= 1;
            }
        }
        if let Some(length) = facts
            .basic_constraints
            .and_then(|bc| bc.path_len_constraint)
            .and_then(|length| usize::try_from(length).ok())
            && length < max_path_length
        {
            max_path_length = length;
            path_length_set_at = depth;
        }
        if let Some(purpose) = options.purpose
            && !purpose.ca_allows(facts)
        {
            failures.note(VerifyErrorKind::InvalidPurpose, depth);
        }
    }
    if let Some(purpose) = options.purpose
        && !purpose.leaf_allows(target)
    {
        failures.note(VerifyErrorKind::InvalidPurpose, 0);
    }
    if let Some(needed) = needed {
        for depth in 0..=n {
            check_level(path, depth, needed, ledger, &mut failures)?;
        }
    }
    for identity in &options.identities {
        if !identity.matches(target.subject_alt_name.as_ref()) {
            failures.note(identity.mismatch(), 0);
        }
    }
    Ok(failures)
}

/// Stage 3: from the top of the path down, for each certificate: that its
/// issuer's keyUsage holds keyCertSign (32, at the issuer), its signature
/// by the issuer, its validity period, and then that it passed. The top's
/// own signature is checked only with `check_self_signature`, after the
/// same keyCertSign check when the top is not the target. The first
/// signature that fails ends the stage when validation stops there. A top
/// with no issuer is not checked; when it is the target, it cannot be
/// verified (21).
///
/// The stage's events are found before any is reported. Running out of
/// work before any signature failed reports that alone, whatever came
/// before, as a validation that stops at its first failure would; running
/// out after one reports the events found so far and then that.
fn signatures(
    path: &[&Facts<'_>],
    nodes: &[usize],
    key_class: &[usize],
    options: &VerifyOptions,
    ledger: &mut crate::verify::builder::Ledger,
    top: Top,
    sink: &mut Sink<'_>,
) -> Result<(), VerifyError> {
    let Some((&anchor, _)) = path.split_last() else {
        return Ok(());
    };
    let n = path.len() - 1;
    let node = |depth: usize| nodes.get(depth).copied().unwrap_or(0);
    let class = |depth: usize| key_class.get(node(depth)).copied().unwrap_or(0);
    let mut events: Vec<VerifyEvent> = Vec::new();
    let failed =
        |kind: VerifyErrorKind, depth: usize| VerifyEvent::Failed(VerifyError::new(kind, depth));
    let mut signature_failed = false;
    let mut link = |child: usize, issuer: usize, events: &mut Vec<VerifyEvent>| {
        let (Some(&child_facts), Some(&issuer_facts)) = (path.get(child), path.get(issuer)) else {
            return Ok(true);
        };
        match ledger.link((node(child), child_facts), (class(issuer), issuer_facts)) {
            Err(_) => {
                if !signature_failed {
                    events.clear();
                }
                events.push(VerifyEvent::Failed(work_limit(child)));
                Err(())
            }
            Ok(Ok(())) => Ok(true),
            Ok(Err(err)) => {
                signature_failed = true;
                events.push(VerifyEvent::Failed(VerifyError::caused_by(
                    signature_failure(err),
                    child,
                    err,
                )));
                Ok(false)
            }
        }
    };
    let time = |facts: &Facts<'_>, depth: usize, events: &mut Vec<VerifyEvent>| {
        if options.no_check_time {
            return;
        }
        let validity = facts.certificate.validity();
        if options.time < validity.not_before.date_time() {
            events.push(failed(VerifyErrorKind::CertNotYetValid, depth));
        } else if options.time > validity.not_after.date_time() {
            events.push(failed(VerifyErrorKind::CertHasExpired, depth));
        }
    };
    let stops = |events: &[VerifyEvent]| {
        matches!(events.last(), Some(VerifyEvent::Failed(error))
            if !sink.continuation.continues_after(error.kind()))
    };
    let mut below = n;
    let mut stage = || -> Result<(), ()> {
        match top {
            Top::Unfinished if n == 0 => {
                events.push(failed(VerifyErrorKind::UnableToVerifyLeafSignature, 0));
                time(anchor, 0, &mut events);
                events.push(VerifyEvent::Passed(0));
                below = 0;
            }
            Top::Unfinished => {}
            Top::Anchor | Top::SelfSigned => {
                if options.check_self_signature && anchor.self_issued() {
                    if n > 0 && lacks_cert_sign(anchor) {
                        events.push(failed(VerifyErrorKind::KeyUsageNoCertSign, n));
                    }
                    link(n, n, &mut events)?;
                }
                if !anchored_by_trust_settings(anchor, n, options) {
                    time(anchor, n, &mut events);
                }
                events.push(VerifyEvent::Passed(n));
            }
        }
        for depth in (0..below).rev() {
            if let Some(&issuer) = path.get(depth + 1)
                && lacks_cert_sign(issuer)
            {
                events.push(failed(VerifyErrorKind::KeyUsageNoCertSign, depth + 1));
            }
            if !link(depth, depth + 1, &mut events)? && stops(&events) {
                break;
            }
            if let Some(&facts) = path.get(depth) {
                time(facts, depth, &mut events);
            }
            events.push(VerifyEvent::Passed(depth));
        }
        Ok(())
    };
    stage().ok();
    for event in events {
        match event {
            VerifyEvent::Failed(error) => sink.fail(error)?,
            VerifyEvent::Passed(depth) => sink.pass(depth),
        }
    }
    Ok(())
}

/// Whether `anchor`, the top of a path at depth `n`, is a trust anchor by
/// its trust settings alone: a store certificate above the target that is
/// not apparently self-signed, without `partial_chain`. Both oracles leave
/// the validity period of such an anchor unchecked (`trust/int-trust-*`
/// at 2100), and check it for a self-signed one and for any under
/// `-partial_chain`.
fn anchored_by_trust_settings(anchor: &Facts<'_>, n: usize, options: &VerifyOptions) -> bool {
    n > 0 && anchor.trusted && !options.partial_chain && !anchor.apparently_self_signed()
}

/// Stage 4: each name, from the anchor down, against the constraints of
/// every CA above it (a self-issued intermediate's names are not checked,
/// section 6.1.3 (b)).
fn name_constraints(
    path: &[&Facts<'_>],
    ledger: &mut crate::verify::builder::Ledger,
    sink: &mut Sink<'_>,
) -> Result<(), VerifyError> {
    let mut subtrees: Vec<&Subtrees> = Vec::new();
    for (depth, &facts) in path.iter().enumerate().rev() {
        let last = depth == 0;
        let anchor = depth + 1 == path.len();
        if !anchor
            && (!facts.self_issued() || last)
            && let Err(kind) =
                constraints::check(facts.constrained_names(), &subtrees, &mut ledger.budget)
        {
            sink.fail(VerifyError::new(kind, depth))?;
        }
        if facts.invalid == Some(VerifyErrorKind::SubtreeMinMax) {
            sink.fail(VerifyError::new(VerifyErrorKind::SubtreeMinMax, depth))?;
        }
        if !last {
            subtrees.extend(facts.subtrees());
        }
    }
    Ok(())
}

/// Stage 5: RFC 5280 sections 6.1.2 to 6.1.5 for policies, with the RFC
/// 9618 graph. At most one failure: OpenSSL checks policies in one step.
fn policies(
    path: &[&Facts<'_>],
    options: &VerifyOptions,
    sink: &mut Sink<'_>,
) -> Result<PolicySets, VerifyError> {
    let mut sets = PolicySets::default();
    let processed = policy_graph(path, options, &mut sets);
    if processed.is_err() {
        sets.authority.clear();
        sets.user.clear();
    }
    sink.policies = Some(sets.clone());
    if let Err(error) = processed {
        sink.fail(error)?;
    }
    Ok(sets)
}

/// The policy processing of [`policies`], filling `sets` as it goes: the
/// explicit-policy requirement, and at the end of the path the authority
/// and user sets.
fn policy_graph(
    path: &[&Facts<'_>],
    options: &VerifyOptions,
    sets: &mut PolicySets,
) -> Result<(), VerifyError> {
    let Some((&anchor, _)) = path.split_last() else {
        return Ok(());
    };
    let n = path.len() - 1;
    let invalid = |depth| VerifyError::new(VerifyErrorKind::InvalidPolicyExtension, depth);
    if anchor.invalid_policy {
        return Err(invalid(n));
    }
    // A path of the trust anchor alone holds no certificate to process
    // (RFC 5280 section 6.1): both oracles print no explicit-policy
    // requirement and two empty sets, whatever the options.
    if n == 0 {
        return Ok(());
    }
    // Section 6.1.2, initialization.
    let start = n.saturating_add(1);
    let mut graph = Some(PolicyGraph::new());
    let mut explicit_policy = if options.explicit_policy { 0 } else { start };
    let mut inhibit_any_policy = if options.inhibit_any_policy { 0 } else { start };
    let mut policy_mapping = if options.inhibit_policy_mapping {
        0
    } else {
        start
    };
    sets.require_explicit = explicit_policy == 0;
    for depth in (0..n).rev() {
        let Some(&facts) = path.get(depth) else {
            continue;
        };
        let last = depth == 0;
        if facts.invalid_policy {
            return Err(invalid(depth));
        }
        // Section 6.1.3 (d) to (f).
        graph = match (graph, &facts.policies) {
            (Some(graph), Some(policies)) => {
                let any_allowed = inhibit_any_policy > 0 || (!last && facts.self_issued());
                graph.add_certificate(policies, any_allowed, facts.policies_critical)
            }
            _ => None,
        };
        // Section 6.1.3 (f): both oracles stop here with 43 when the graph
        // is empty and an explicit policy is required, before any later
        // certificate's 42 (`order/nullgraph-pol42`).
        if explicit_policy == 0 && graph.is_none() {
            sets.require_explicit = true;
            return Err(VerifyError::new(VerifyErrorKind::NoExplicitPolicy, 0));
        }
        if last {
            // Section 6.1.5, wrap-up.
            explicit_policy = explicit_policy.saturating_sub(1);
            if facts
                .policy_constraints
                .is_some_and(|pc| pc.require_explicit_policy == Some(0))
            {
                explicit_policy = 0;
            }
            sets.require_explicit = explicit_policy == 0;
            if let Some(graph) = &graph {
                (sets.authority, sets.user) = graph.constrained(&options.initial_policies);
            }
            if explicit_policy == 0 && sets.user.is_empty() {
                return Err(VerifyError::new(VerifyErrorKind::NoExplicitPolicy, 0));
            }
            return Ok(());
        }

        // Section 6.1.4 (a) to (j).
        if let Some(mappings) = &facts.policy_mappings {
            let any = CertificatePolicies::ANY_POLICY;
            if mappings
                .0
                .iter()
                .any(|m| m.issuer_domain_policy == any || m.subject_domain_policy == any)
            {
                return Err(invalid(depth));
            }
            graph = graph.and_then(|graph| graph.apply_mappings(mappings, policy_mapping > 0));
        }
        if !facts.self_issued() {
            explicit_policy = explicit_policy.saturating_sub(1);
            policy_mapping = policy_mapping.saturating_sub(1);
            inhibit_any_policy = inhibit_any_policy.saturating_sub(1);
        }
        if let Some(pc) = facts.policy_constraints {
            if let Some(skip) = pc
                .require_explicit_policy
                .and_then(|s| usize::try_from(s).ok())
            {
                explicit_policy = explicit_policy.min(skip);
            }
            if let Some(skip) = pc
                .inhibit_policy_mapping
                .and_then(|s| usize::try_from(s).ok())
            {
                policy_mapping = policy_mapping.min(skip);
            }
        }
        if let Some(skip) = facts
            .inhibit_any_policy
            .and_then(|skip| usize::try_from(skip.0).ok())
        {
            inhibit_any_policy = inhibit_any_policy.min(skip);
        }
        sets.require_explicit = explicit_policy == 0;
    }
    Ok(())
}
