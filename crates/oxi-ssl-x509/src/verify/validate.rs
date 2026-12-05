//! RFC 5280 section 6.1 as a state machine over one path, from the trust
//! anchor down to the target, with RFC 9618's policy graph in place of the
//! policy tree.
//!
//! The machine runs over the whole path and notes every failure, as `openssl
//! verify` reports every problem it finds; the failure returned is the
//! first in the order the oracle reports them ([`rank`]). The trust anchor
//! is a certificate here, and, as OpenSSL does, its validity period, its
//! CA flags and key usage, its pathLenConstraint, and its name constraints
//! count (RFC 5937 lets a trust anchor's certificate constrain the path);
//! its own signature is checked only on request, and its policy extensions
//! are not processed (RFC 5280 section 6.1.1 starts policy processing below
//! the anchor).

use alloc::vec::Vec;

use oxi_ssl_asn1::ObjectIdentifier;

use crate::verify::constraints;
use crate::verify::error::{VerifyError, VerifyErrorKind};
use crate::verify::level::{required_bits, signature_bits, spki_bits};
use crate::verify::policy::PolicyGraph;
use crate::verify::{Facts, Revocation, VerifyOptions};
use crate::{Certificate, CertificatePolicies, Error, KeyUsage, NameConstraints};

/// Every failure noted while the machine runs.
#[derive(Default)]
struct Failures(Vec<VerifyError>);

impl Failures {
    fn note(&mut self, kind: VerifyErrorKind, depth: usize) {
        self.0.push(VerifyError::new(kind, depth));
    }

    /// The failure the oracle would report first.
    fn first(self) -> Option<VerifyError> {
        self.0
            .into_iter()
            .enumerate()
            .min_by_key(|(order, error)| (rank(error), *order))
            .map(|(_, error)| error)
    }
}

/// The order failures are reported in: checks on the extensions, then name
/// constraints, the identity, key strength, then signatures and validity
/// periods from the anchor down, revocation, and policy. Within a group,
/// the target side first, except signatures and dates, anchor side first.
fn rank(error: &VerifyError) -> (u8, isize) {
    use VerifyErrorKind as K;
    let depth = isize::try_from(error.depth()).unwrap_or(isize::MAX);
    let (group, from_anchor) = match error.kind() {
        K::InvalidExtension
        | K::UnhandledCriticalExtension
        | K::InvalidCa
        | K::PathLengthExceeded
        | K::KeyUsageNoCertSign
        | K::InvalidPurpose => (0, false),
        K::PermittedViolation
        | K::ExcludedViolation
        | K::SubtreeMinMax
        | K::UnsupportedConstraintType
        | K::UnsupportedConstraintSyntax
        | K::UnsupportedNameSyntax => (1, false),
        K::HostnameMismatch | K::EmailMismatch | K::IpAddressMismatch => (2, false),
        K::EeKeyTooSmall | K::CaKeyTooSmall | K::CaMdTooWeak => (3, false),
        K::InvalidPolicyExtension | K::NoExplicitPolicy => (6, false),
        K::UnableToDecodeIssuerPublicKey
        | K::CertSignatureFailure
        | K::CertNotYetValid
        | K::CertHasExpired
        | K::UnsupportedSignatureAlgorithm
        | K::SignatureAlgorithmMismatch
        | K::SignatureAlgorithmInconsistency => (4, true),
        _ => (5, true),
    };
    (group, if from_anchor { -depth } else { depth })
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

/// Checks `subject`'s signature with `issuer`'s key. A signature algorithm
/// whose registry row names no oxi-ssl key, RSA until oxi-ssl reads RSA
/// keys, fails with [`Error::UnsupportedKey`] underneath.
fn check_signature(subject: &Facts<'_>, issuer: &Facts<'_>, depth: usize, failures: &mut Failures) {
    let no_key = subject
        .certificate
        .signature_algorithm()
        .algorithm()
        .is_some_and(|algorithm| algorithm.key().is_none());
    let result = if no_key {
        Err(Error::UnsupportedKey)
    } else {
        issuer
            .public_key()
            .and_then(|key| subject.certificate.verify_signature(key))
    };
    if let Err(err) = result {
        failures
            .0
            .push(VerifyError::caused_by(signature_failure(err), depth, err));
    }
}

fn check_time(facts: &Facts<'_>, depth: usize, options: &VerifyOptions, failures: &mut Failures) {
    let validity = facts.certificate.validity();
    if options.time < validity.not_before.date_time() {
        failures.note(VerifyErrorKind::CertNotYetValid, depth);
    } else if options.time > validity.not_after.date_time() {
        failures.note(VerifyErrorKind::CertHasExpired, depth);
    }
}

/// The extension checks every certificate gets: none it cannot decode and
/// no critical one it does not process.
fn check_extensions(
    facts: &Facts<'_>,
    depth: usize,
    options: &VerifyOptions,
    failures: &mut Failures,
) {
    if let Some(kind) = facts.invalid {
        failures.note(kind, depth);
    }
    if facts.unhandled_critical && !options.ignore_critical {
        failures.note(VerifyErrorKind::UnhandledCriticalExtension, depth);
    }
}

/// Key strength under the security level: the target's key, each CA's key,
/// and each signature's digest below the anchor.
fn check_level(
    facts: &Facts<'_>,
    issuer: Option<&Facts<'_>>,
    depth: usize,
    level: u8,
    failures: &mut Failures,
) {
    let needed = required_bits(level);
    if needed == 0 {
        return;
    }
    let own = spki_bits(
        facts.certificate.subject_public_key_info(),
        facts.public_key().ok(),
    );
    if own.is_none_or(|bits| bits < needed) {
        let kind = if depth == 0 {
            VerifyErrorKind::EeKeyTooSmall
        } else {
            VerifyErrorKind::CaKeyTooSmall
        };
        failures.note(kind, depth);
    }
    if let Some(issuer) = issuer
        && let Some(signer) = spki_bits(
            issuer.certificate.subject_public_key_info(),
            issuer.public_key().ok(),
        )
        && signature_bits(facts.certificate.signature_algorithm(), signer) < needed
    {
        failures.note(VerifyErrorKind::CaMdTooWeak, depth);
    }
}

/// A keyUsage without keyCertSign (section 6.1.4 (n)). OpenSSL counts such
/// a certificate as no CA as well, and reports both.
fn lacks_cert_sign(facts: &Facts<'_>) -> bool {
    facts
        .key_usage
        .is_some_and(|usage| !usage.contains(KeyUsage::KEY_CERT_SIGN))
}

/// Validates `path` (target first, trust anchor last) and gives the
/// user_constrained_policy_set. `checked[k]` says path building already
/// verified the signature of the certificate at depth `k`.
pub(crate) fn validate(
    path: &[&Facts<'_>],
    checked: &[bool],
    options: &VerifyOptions,
    revocation: &dyn Revocation,
) -> Result<Vec<ObjectIdentifier>, VerifyError> {
    let Some((&anchor, below)) = path.split_last() else {
        return Err(VerifyError::new(
            VerifyErrorKind::UnableToGetIssuerCertLocally,
            0,
        ));
    };
    let n = below.len();
    let certificates: Vec<&Certificate> = path.iter().map(|facts| facts.certificate).collect();
    let mut failures = Failures::default();

    // The trust anchor.
    check_time(anchor, n, options, &mut failures);
    check_extensions(anchor, n, options, &mut failures);
    if options.check_self_signature && anchor.self_issued() {
        check_signature(anchor, anchor, n, &mut failures);
    }
    if n > 0 {
        let no_cert_sign = lacks_cert_sign(anchor);
        if anchor.basic_constraints.is_some_and(|bc| !bc.ca) || no_cert_sign {
            failures.note(VerifyErrorKind::InvalidCa, n);
        }
        if no_cert_sign {
            failures.note(VerifyErrorKind::KeyUsageNoCertSign, n);
        }
        if let Some(purpose) = options.purpose
            && !purpose.ca_allows(anchor)
        {
            failures.note(VerifyErrorKind::InvalidPurpose, n);
        }
    }
    if let Some(level) = options.security_level {
        check_level(anchor, None, n, level, &mut failures);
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
    let mut permitted: Vec<&NameConstraints> = anchor.name_constraints.iter().collect();
    let mut max_path_length = anchor
        .basic_constraints
        .and_then(|bc| bc.path_len_constraint)
        .and_then(|length| usize::try_from(length).ok())
        .map_or(n, |length| length.min(n));
    // The depth of the certificate whose pathLenConstraint set
    // max_path_length, where OpenSSL reports the constraint exceeded.
    let mut path_length_set_at = n;
    let mut no_explicit_policy_noted = false;

    for depth in (0..n).rev() {
        let (Some(&facts), Some(&issuer)) = (path.get(depth), path.get(depth + 1)) else {
            continue;
        };
        let last = depth == 0;

        // Section 6.1.3, basic certificate processing.
        if checked.get(depth) != Some(&true) {
            check_signature(facts, issuer, depth, &mut failures);
        }
        check_time(facts, depth, options, &mut failures);
        if let Err(error) = revocation.check(&certificates, depth, options.time) {
            failures.0.push(error);
        }
        if (!facts.self_issued() || last)
            && let Err(kind) = constraints::check(
                facts.certificate.subject(),
                facts.subject_alt_name.as_ref(),
                &permitted,
            )
        {
            failures.note(kind, depth);
        }
        graph = match (graph, &facts.policies) {
            (Some(graph), Some(policies)) => {
                let any_allowed = inhibit_any_policy > 0 || (!last && facts.self_issued());
                graph.add_certificate(policies, any_allowed)
            }
            _ => None,
        };
        if explicit_policy == 0 && graph.is_none() && !no_explicit_policy_noted {
            failures.note(VerifyErrorKind::NoExplicitPolicy, 0);
            no_explicit_policy_noted = true;
        }
        check_extensions(facts, depth, options, &mut failures);
        if let Some(level) = options.security_level {
            check_level(facts, Some(issuer), depth, level, &mut failures);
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
            if explicit_policy == 0 && policies.is_empty() && !no_explicit_policy_noted {
                failures.note(VerifyErrorKind::NoExplicitPolicy, 0);
            }
            if let Some(purpose) = options.purpose
                && !purpose.leaf_allows(facts)
            {
                failures.note(VerifyErrorKind::InvalidPurpose, 0);
            }
            for identity in &options.identities {
                if !identity.matches(facts.subject_alt_name.as_ref()) {
                    failures.note(identity.mismatch(), 0);
                }
            }
            return failures.first().map_or(Ok(policies), Err);
        }

        // Section 6.1.4, preparation for the next certificate.
        if let Some(mappings) = &facts.policy_mappings {
            let any = CertificatePolicies::ANY_POLICY;
            if mappings
                .0
                .iter()
                .any(|m| m.issuer_domain_policy == any || m.subject_domain_policy == any)
            {
                failures.note(VerifyErrorKind::InvalidPolicyExtension, depth);
            } else {
                graph = graph.and_then(|graph| graph.apply_mappings(mappings, policy_mapping > 0));
            }
        }
        if let Some(constraints) = &facts.name_constraints {
            permitted.push(constraints);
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
        if lacks_cert_sign(facts) {
            failures.note(VerifyErrorKind::KeyUsageNoCertSign, depth);
        }
        if let Some(purpose) = options.purpose
            && !purpose.ca_allows(facts)
        {
            failures.note(VerifyErrorKind::InvalidPurpose, depth);
        }
    }

    // The target is the trust anchor itself.
    if let Some(purpose) = options.purpose
        && !purpose.leaf_allows(anchor)
    {
        failures.note(VerifyErrorKind::InvalidPurpose, 0);
    }
    for identity in &options.identities {
        if !identity.matches(anchor.subject_alt_name.as_ref()) {
            failures.note(identity.mismatch(), 0);
        }
    }
    let policies = graph
        .map(|graph| graph.user_constrained(&options.initial_policies))
        .unwrap_or_default();
    failures.first().map_or(Ok(policies), Err)
}
