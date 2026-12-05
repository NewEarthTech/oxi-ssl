//! RFC 5280 section 6.1 over one path, from the trust anchor down to the
//! target, with RFC 9618's policy graph in place of the policy tree.
//!
//! The checks run in the order `openssl verify` reports failures, which is
//! also cheapest first, and a path stops at the first stage that fails
//! (docs/research/x509-oracle.md has the pairs both oracles were run on):
//!
//! 1. Each certificate's own fields: the target's key strength (66) first,
//!    then the anchor's trust settings (28), then extensions, CA marks,
//!    path length and purpose (41, 34, 79, 25, 26) from the target up, then
//!    key and signature-digest strength (67, 68) from the target up, then
//!    the reference identities (62, 64, 63). The first in that order is
//!    reported.
//! 2. Signatures and validity periods from the anchor down: each
//!    certificate's signature, then its dates, ending at the first
//!    signature that fails. Signatures come before name constraints and
//!    policies, so a path with a link that is not real costs one signature
//!    check, made with a key the trust anchor vouches for.
//! 3. Revocation.
//! 4. Name constraints from the anchor down.
//! 5. Policies from the anchor down: at each certificate, an empty graph
//!    under an explicit-policy requirement (43), then an invalid policy
//!    extension or mapping (42); 43 at the end of the path last.
//!
//! The trust anchor is a certificate here, and, as OpenSSL does, its trust
//! settings, its validity period, its CA marks, its pathLenConstraint, its
//! key strength and its name constraints count (RFC 5937 lets a trust
//! anchor's certificate constrain the path); its own signature is checked
//! only on request, and its policy extensions are not processed (RFC 5280
//! section 6.1.1 starts policy processing below the anchor).

use alloc::vec::Vec;

use oxi_ssl_asn1::ObjectIdentifier;

use crate::verify::builder::CompletePath;
use crate::verify::constraints::{self, Subtrees};
use crate::verify::error::{VerifyError, VerifyErrorKind};
use crate::verify::level::{required_bits, signature_bits, spki_bits};
use crate::verify::policy::PolicyGraph;
use crate::verify::{Facts, Purpose, Revocation, VerifyOptions};
use crate::{Certificate, CertificatePolicies, Error, KeyUsage};

/// The failures one stage notes.
#[derive(Default)]
struct Failures(Vec<VerifyError>);

impl Failures {
    fn note(&mut self, kind: VerifyErrorKind, depth: usize) {
        self.0.push(VerifyError::new(kind, depth));
    }

    /// The failure the oracle reports first, if any.
    fn first(self) -> Result<(), VerifyError> {
        match self
            .0
            .into_iter()
            .enumerate()
            .min_by_key(|(order, error)| (rank(error), *order))
        {
            Some((_, error)) => Err(error),
            None => Ok(()),
        }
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

fn check_time(facts: &Facts<'_>, depth: usize, options: &VerifyOptions, failures: &mut Failures) {
    let validity = facts.certificate.validity();
    if options.time < validity.not_before.date_time() {
        failures.note(VerifyErrorKind::CertNotYetValid, depth);
    } else if options.time > validity.not_after.date_time() {
        failures.note(VerifyErrorKind::CertHasExpired, depth);
    }
}

/// The extension checks every certificate gets: each known extension
/// decodes and keeps to the profile, and no critical one goes unprocessed.
fn check_extensions(
    facts: &Facts<'_>,
    depth: usize,
    options: &VerifyOptions,
    failures: &mut Failures,
) {
    if facts.malformed || facts.invalid == Some(VerifyErrorKind::InvalidExtension) {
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

/// Validates the path (target first, trust anchor last) and gives the
/// user_constrained_policy_set.
pub(crate) fn validate(
    complete: CompletePath<'_, '_>,
    options: &VerifyOptions,
    revocation: &dyn Revocation,
) -> Result<Vec<ObjectIdentifier>, VerifyError> {
    let CompletePath {
        nodes,
        key_class,
        path,
        ledger,
    } = complete;
    let facts: Vec<&Facts<'_>> = path.iter().filter_map(|&node| nodes.get(node)).collect();
    if facts.is_empty() || facts.len() != path.len() {
        return Err(VerifyError::new(
            VerifyErrorKind::UnableToGetIssuerCertLocally,
            0,
        ));
    }
    own_fields(&facts, options, ledger)?;
    signatures(&facts, path, key_class, options, ledger)?;
    let certificates: Vec<&Certificate> = facts.iter().map(|facts| facts.certificate).collect();
    for depth in (0..facts.len() - 1).rev() {
        revocation.check(&certificates, depth, options.time)?;
    }
    name_constraints(&facts, ledger)?;
    policies(&facts, options)
}

/// Stage 1: the checks on each certificate's own fields.
fn own_fields(
    path: &[&Facts<'_>],
    options: &VerifyOptions,
    ledger: &mut crate::verify::builder::Ledger,
) -> Result<(), VerifyError> {
    let (Some(&target), Some((&anchor, _))) = (path.first(), path.split_last()) else {
        return Ok(());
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
    if let (Some(settings), Some(usage)) = (anchor.trust, Purpose::trust_usage(options.purpose))
        && settings.verdict(&usage) == Some(false)
    {
        failures.note(VerifyErrorKind::CertRejected, n);
    }

    // The trust anchor.
    check_extensions(anchor, n, options, &mut failures);
    if n > 0 {
        if anchor.ca_mark().is_none() {
            failures.note(VerifyErrorKind::InvalidCa, n);
        }
        if let Some(purpose) = options.purpose
            && !purpose.ca_allows(anchor)
        {
            failures.note(VerifyErrorKind::InvalidPurpose, n);
        }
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
            break;
        }
        // Section 6.1.4 (k) to (n), and the purpose's CA checks.
        if !facts.basic_constraints.is_some_and(|bc| bc.ca) || lacks_cert_sign(facts) {
            failures.note(VerifyErrorKind::InvalidCa, depth);
        }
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
    failures.first()
}

/// Stage 2: signatures and validity periods from the anchor down, ending
/// at the first signature that fails.
fn signatures(
    path: &[&Facts<'_>],
    nodes: &[usize],
    key_class: &[usize],
    options: &VerifyOptions,
    ledger: &mut crate::verify::builder::Ledger,
) -> Result<(), VerifyError> {
    let Some((&anchor, _)) = path.split_last() else {
        return Ok(());
    };
    let n = path.len() - 1;
    let node = |depth: usize| nodes.get(depth).copied().unwrap_or(0);
    let class = |depth: usize| key_class.get(node(depth)).copied().unwrap_or(0);
    let mut failures = Failures::default();
    let mut link = |child: usize, issuer: usize, failures: &mut Failures| {
        let (Some(&child_facts), Some(&issuer_facts)) = (path.get(child), path.get(issuer)) else {
            return Ok(true);
        };
        match ledger.link((node(child), child_facts), (class(issuer), issuer_facts)) {
            Err(_) => Err(work_limit(child)),
            Ok(Ok(())) => Ok(true),
            Ok(Err(err)) => {
                failures
                    .0
                    .push(VerifyError::caused_by(signature_failure(err), child, err));
                Ok(false)
            }
        }
    };
    if options.check_self_signature && anchor.self_issued() {
        link(n, n, &mut failures)?;
    }
    check_time(anchor, n, options, &mut failures);
    for depth in (0..n).rev() {
        if !link(depth, depth + 1, &mut failures)? {
            break;
        }
        if let Some(&facts) = path.get(depth) {
            check_time(facts, depth, options, &mut failures);
        }
    }
    failures.first()
}

/// Stage 4: each name, from the anchor down, against the constraints of
/// every CA above it (a self-issued intermediate's names are not checked,
/// section 6.1.3 (b)).
fn name_constraints(
    path: &[&Facts<'_>],
    ledger: &mut crate::verify::builder::Ledger,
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
            return Err(VerifyError::new(kind, depth));
        }
        if facts.invalid == Some(VerifyErrorKind::SubtreeMinMax) {
            return Err(VerifyError::new(VerifyErrorKind::SubtreeMinMax, depth));
        }
        if !last {
            subtrees.extend(facts.subtrees());
        }
    }
    Ok(())
}

/// Stage 5: RFC 5280 sections 6.1.2 to 6.1.5 for policies, with the RFC
/// 9618 graph.
fn policies(
    path: &[&Facts<'_>],
    options: &VerifyOptions,
) -> Result<Vec<ObjectIdentifier>, VerifyError> {
    let Some((&anchor, _)) = path.split_last() else {
        return Ok(Vec::new());
    };
    let n = path.len() - 1;
    let invalid = |depth| VerifyError::new(VerifyErrorKind::InvalidPolicyExtension, depth);
    if anchor.invalid_policy {
        return Err(invalid(n));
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
                graph.add_certificate(policies, any_allowed)
            }
            _ => None,
        };
        // Section 6.1.3 (f): both oracles stop here with 43 when the graph
        // is empty and an explicit policy is required, before any later
        // certificate's 42 (`order/nullgraph-pol42`).
        if explicit_policy == 0 && graph.is_none() {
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
            let policies = graph
                .as_ref()
                .map(|graph| graph.user_constrained(&options.initial_policies))
                .unwrap_or_default();
            if explicit_policy == 0 && policies.is_empty() {
                return Err(VerifyError::new(VerifyErrorKind::NoExplicitPolicy, 0));
            }
            return Ok(policies);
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
    }
    // The target is the trust anchor itself.
    Ok(graph
        .map(|graph| graph.user_constrained(&options.initial_policies))
        .unwrap_or_default())
}
