//! Revocation checking with CRLs (RFC 5280 section 6.3), as OpenSSL 4.1.1's
//! `-crl_check`, `-crl_check_all`, `-use_deltas` and `-extended_crl` do it.
//!
//! For each certificate checked, from the target up, the CRLs from its
//! issuer are ranked and the best one is used (docs/research/x509-oracle.md
//! has the measurements). As in both oracles, the CRLs given to check
//! against ([`TrustStore::add_crl`], `-CRLfile`) are ranked first, and the
//! store's own (a `-CAfile`'s, and those of the hashed directory's files
//! the search opens, see [`TrustStore::add_hashed_files`]) join them only
//! when none of those is a candidate in scope; a delta comes from where its
//! complete CRL came from. A [`Revocation`] source that gives CRLs
//! ([`Revocation::crls`], `-crl_download`) takes the store's place: its
//! CRLs join those given to check against, and the store's are not used.
//!
//! 1. A complete CRL is a candidate when its issuer's name is the
//!    certificate's issuer's, and its authority key identifier allows the
//!    certificate's issuer on the path; a certificate whose issuer the path
//!    does not hold (the trust anchor) has none, as in both oracles, which
//!    look for no other signer then, `-extended_crl` or not. With
//!    `-extended_crl` a CRL whose authority key identifier names another
//!    key, or an indirect CRL, may be signed by a certificate off the path
//!    that validates to the same anchor. A CRL carrying a deltaCRLIndicator
//!    is never a candidate,
//!    whatever its value, and without `extended_crl` neither is a CRL with
//!    onlySomeReasons, whatever reasons it lists, nor an indirect CRL.
//! 2. Candidates rank by: no critical extension oxi-ssl does not know (a
//!    certificateIssuer that does not decode does not count, as both oracles
//!    use such a CRL), then in scope, then current at the validation time,
//!    then the later thisUpdate, then the order the store holds them in:
//!    the order added for those given to check against and for a
//!    `-CAfile`'s, then those of the hashed directory's files in the order
//!    the files were opened ([`Lookups`](crate::Lookups)).
//! 3. With `use_deltas`, when the complete CRL or the certificate names a
//!    freshest CRL, the first delta CRL of the same issuer, authority key
//!    identifier and scope whose base number is at most the complete CRL's
//!    number and whose own number is above it updates the complete CRL,
//!    the numbers compared as signed integers, negative ones included, as
//!    both oracles compare them.
//!
//! The chosen CRL is then checked, each failure reported in this order: no
//! candidate (3); the issuer's keyUsage without cRLSign (35); out of scope
//! (44); not yet valid or expired (11, 12, which `openssl verify` goes on
//! past), for the complete CRL and then the delta, and only when neither is
//! current; the signatures (8); then the delta's unprocessed critical
//! extension (36) and its entry, which revokes (23) or, as removeFromCRL,
//! releases; then the complete CRL's critical extension (36) and its entry
//! (23); and last, for a CRL out of scope, which gives no status (RFC 5280
//! section 6.3.3), no CRL to use (3), the final code both oracles' `s_client`
//! ends on. With `extended_crl`, CRLs limited to some reasons are used until
//! every reason is covered, and 3 when they cannot be.

use alloc::vec::Vec;
use core::cell::OnceCell;

use oxi_ssl_asn1::DateTime;

use crate::verify::builder::Ledger;
use crate::verify::error::{VerifyError, VerifyErrorKind};
use crate::verify::names::canonical;
use crate::verify::store::{CrlInteger, CrlKind, Lookups, StoredCrl};
use crate::verify::validate::Sink;
use crate::verify::work::Budget;
use crate::verify::{Facts, Revocation, TrustStore, VerifyOptions, akid_allows};
use crate::{
    Certificate, CrlDistributionPoints, CrlReason, CrlScope, DistributionPointName, ExtensionValue,
    FreshestCrl, GeneralName, KeyUsage, Name, ReasonFlags,
};

/// Which certificates revocation is checked for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum CrlCheck {
    /// None, as `openssl verify` without `-crl_check`.
    #[default]
    Off,
    /// The target only (`-crl_check`).
    Target,
    /// Every certificate below the trust anchor (`-crl_check_all`).
    All,
}

/// The work of looking at one CRL or one entry.
const LOOK: u64 = crate::verify::work::COMPARISON;

/// What revocation checking reads besides the path: the store's CRLs and
/// certificates, the intermediates given, and every certificate the
/// search has met, where a CRL issuer off the path is looked for.
pub(crate) struct Sources<'s, 'a> {
    pub(crate) store: &'a TrustStore,
    pub(crate) nodes: &'s [Facts<'a>],
    pub(crate) intermediates: &'a [Certificate],
    /// Where CRLs the store does not hold come from ([`Revocation::crls`]).
    pub(crate) hook: &'s dyn Revocation,
}

/// Gives the error `kind` at `depth` to `sink`.
fn fail(sink: &mut Sink<'_>, kind: VerifyErrorKind, depth: usize) -> Result<(), VerifyError> {
    sink.fail(VerifyError::new(kind, depth))
}

/// Reports running out of work, which always stops.
fn out_of_work(sink: &mut Sink<'_>, depth: usize) -> VerifyError {
    let error = VerifyError::new(VerifyErrorKind::WorkLimitExceeded, depth);
    sink.fail(error).err().unwrap_or(error)
}

/// Checks revocation for the certificate at `depth` of `path` (target
/// first), reporting each failure to `sink`. The files of the hashed
/// directory this check opens are recorded in the ledger's [`Lookups`],
/// where the checks before it, of this verification, a CRL issuer's path,
/// or an earlier verification, recorded theirs. Gives `Err` when
/// validation stops.
pub(crate) fn check(
    path: &[&Facts<'_>],
    depth: usize,
    sources: &Sources<'_, '_>,
    options: &VerifyOptions,
    ledger: &mut Ledger,
    sink: &mut Sink<'_>,
) -> Result<(), VerifyError> {
    let Some(&facts) = path.get(depth) else {
        return Ok(());
    };
    let certificate = CertificateFacts::new(facts);
    let all_reasons = if options.extended_crl {
        ReasonFlags::ALL
    } else {
        0
    };
    let crls = sources.store.stored_crls();
    let fetched = OnceCell::new();
    let mut covered = 0u16;
    loop {
        let context = Context {
            path,
            depth,
            sources,
            options,
        };
        let chosen = match select(&context, &certificate, (crls, &fetched), ledger, covered) {
            Ok(Some(chosen)) => chosen,
            Ok(None) => return fail(sink, VerifyErrorKind::UnableToGetCrl, depth),
            Err(()) => return Err(out_of_work(sink, depth)),
        };
        let Some(issuer) = chosen.issuer.facts(path) else {
            return fail(sink, VerifyErrorKind::UnableToGetCrl, depth);
        };
        if chosen.issuer.validated() {
            match ledger.crl_path(
                issuer.certificate,
                path.last().map(|anchor| anchor.certificate),
                sources,
                options,
            ) {
                Err(()) => return Err(out_of_work(sink, depth)),
                Ok(true) => {}
                Ok(false) => {
                    if let Some(continuation) = sink.crl_path_continuation() {
                        let report =
                            ledger.crl_report(issuer.certificate, sources, options, continuation);
                        sink.crl_path(report);
                    }
                    fail(sink, VerifyErrorKind::CrlPathValidationError, depth)?;
                }
            }
        }
        let delta = if options.use_deltas
            && (chosen.crl.freshest || certificate.freshest)
            && let Some(base) = &chosen.crl.number
        {
            match find_delta(&chosen, base, crls, ledger) {
                Ok(delta) => delta,
                Err(()) => return Err(out_of_work(sink, depth)),
            }
        } else {
            None
        };
        let delta_crl = delta.map(|(_, delta)| delta);
        if issuer
            .key_usage
            .is_some_and(|usage| !usage.contains(KeyUsage::CRL_SIGN))
        {
            fail(sink, VerifyErrorKind::KeyUsageNoCrlSign, depth)?;
        }
        if !chosen.in_scope {
            fail(sink, VerifyErrorKind::DifferentCrlScope, depth)?;
        }
        let delta_current = delta_crl.is_some_and(|delta| current(delta, options).is_none());
        if !delta_current && let Some(kind) = current(chosen.crl, options) {
            fail(sink, kind, depth)?;
            if let Some(kind) = delta_crl.and_then(|delta| current(delta, options)) {
                fail(sink, kind, depth)?;
            }
        }
        for (index, crl) in core::iter::once((chosen.index, chosen.crl)).chain(delta) {
            match ledger.crl_signature(index, &crl.crl, issuer) {
                Err(()) => return Err(out_of_work(sink, depth)),
                Ok(Ok(())) => {}
                Ok(Err(_)) => fail(sink, VerifyErrorKind::CrlSignatureFailure, depth)?,
            }
        }
        for crl in delta_crl.into_iter().chain(core::iter::once(chosen.crl)) {
            if crl.unhandled_critical && !options.ignore_critical {
                fail(sink, VerifyErrorKind::UnhandledCriticalCrlExtension, depth)?;
            }
            match lookup(crl, facts, ledger) {
                Err(()) => return Err(out_of_work(sink, depth)),
                Ok(None) => continue,
                Ok(Some(CrlReason::RemoveFromCrl)) => break,
                Ok(Some(_)) => {
                    fail(sink, VerifyErrorKind::CertRevoked, depth)?;
                    break;
                }
            }
        }
        if !chosen.in_scope {
            return fail(sink, VerifyErrorKind::UnableToGetCrl, depth);
        }
        covered |= chosen.reasons;
        if covered & all_reasons == all_reasons {
            return Ok(());
        }
    }
}

/// The entry of `crl` for the certificate `facts`, by serial number and,
/// in an indirect CRL, by the issuers each entry belongs to, which the
/// store worked out when it took the CRL, and its reason:
/// `Some(Unspecified)` for an entry without a reason or with one that does
/// not decode, as both oracles revoke on it. A lookup compares serial
/// numbers only, so its cost is the entries' count, which it pays first.
fn lookup(
    crl: &StoredCrl,
    facts: &Facts<'_>,
    ledger: &mut Ledger,
) -> Result<Option<CrlReason>, ()> {
    ledger
        .budget
        .spend(LOOK.saturating_mul(u64::try_from(crl.crl.revoked_count()).unwrap_or(u64::MAX)))
        .map_err(|_| ())?;
    let serial = facts.certificate.serial_number().as_bytes();
    Ok(crl
        .crl
        .entries()
        .enumerate()
        .find(|(index, entry)| {
            entry.serial == serial
                && crl
                    .entry_issuers
                    .as_ref()
                    .is_none_or(|issuers| issuers.lists(*index, &facts.issuer))
        })
        .and_then(|(_, entry)| entry.decode())
        .map(|entry| {
            entry
                .reason()
                .ok()
                .flatten()
                .unwrap_or(CrlReason::Unspecified)
        }))
}

/// What one revocation check reads.
struct Context<'c, 'p, 's, 'a> {
    path: &'c [&'p Facts<'a>],
    depth: usize,
    sources: &'c Sources<'s, 'a>,
    options: &'c VerifyOptions,
}

/// Where a CRL's issuer was found.
enum CrlIssuer<'a> {
    /// On the path, at this depth: the path validates it.
    Path(usize),
    /// Off the path, found with `-extended_crl`: its own path must reach
    /// the same trust anchor (RFC 5280 section 6.3.3 (f)).
    Other(alloc::boxed::Box<Facts<'a>>),
}

impl<'a> CrlIssuer<'a> {
    fn facts<'f>(&'f self, path: &'f [&'f Facts<'a>]) -> Option<&'f Facts<'a>> {
        match self {
            Self::Path(depth) => path.get(*depth).copied(),
            Self::Other(facts) => Some(facts),
        }
    }

    fn validated(&self) -> bool {
        matches!(self, Self::Other(_))
    }
}

/// The certificate named `name` (canonical) whose key `akid` allows, on
/// the path above `depth`, or else among the certificates met and the
/// store's that it holds once `lookups` has opened the files it records,
/// in the store's order.
fn find_issuer<'a>(
    context: &Context<'_, '_, '_, 'a>,
    name: &[u8],
    akid: Option<&crate::AuthorityKeyIdentifier>,
    budget: &mut Budget,
    lookups: &Lookups,
) -> Result<Option<(Option<usize>, Facts<'a>)>, ()> {
    let allows = |candidate: &Facts<'_>| {
        candidate.subject == name && akid.is_none_or(|akid| akid_allows(akid, candidate))
    };
    let count = context
        .path
        .len()
        .saturating_add(context.sources.nodes.len())
        .saturating_add(context.sources.store.anchors().len());
    budget
        .spend(LOOK.saturating_mul(u64::try_from(count).unwrap_or(u64::MAX)))
        .map_err(|_| ())?;
    if let Some((depth, facts)) = context
        .path
        .iter()
        .enumerate()
        .skip(context.depth + 1)
        .find(|(_, facts)| allows(facts))
    {
        return Ok(Some((
            Some(depth),
            Facts::new(facts.certificate, false, Vec::new()),
        )));
    }
    let met = context
        .sources
        .nodes
        .iter()
        .filter(|node| allows(node))
        .map(|node| Facts::new(node.certificate, node.trusted, node.subject.clone()));
    let store = context.sources.store;
    let named: Vec<usize> = store
        .anchors()
        .iter()
        .enumerate()
        .filter(|(_, anchor)| anchor.subject == name)
        .map(|(index, _)| index)
        .collect();
    let stored = store
        .available(&named, lookups)
        .into_iter()
        .filter_map(|index| store.anchors().get(index))
        .map(|anchor| Facts::new(&anchor.certificate, true, anchor.subject.clone()))
        .filter(|candidate| allows(candidate));
    Ok(met.chain(stored).next().map(|candidate| (None, candidate)))
}

/// What the scope checks read from the certificate being checked.
struct CertificateFacts<'f, 'a> {
    facts: &'f Facts<'a>,
    is_ca: bool,
    points: Option<CrlDistributionPoints>,
    freshest: bool,
}

impl<'f, 'a> CertificateFacts<'f, 'a> {
    fn new(facts: &'f Facts<'a>) -> Self {
        let extensions = facts.certificate.extensions();
        Self {
            facts,
            is_ca: facts.basic_constraints.is_some_and(|bc| bc.ca),
            points: extensions.find().ok().flatten(),
            freshest: extensions.get(&FreshestCrl::OID).is_some(),
        }
    }

    /// Whether a distribution point of the certificate names `issuer`
    /// (canonical) as its cRLIssuer.
    fn names_crl_issuer(&self, issuer: &[u8]) -> bool {
        self.points.as_ref().is_some_and(|points| {
            points.0.iter().any(|point| {
                point.crl_issuer.as_ref().is_some_and(|names| {
                    names.iter().any(|name| {
                        matches!(name, GeneralName::DirectoryName(name) if canonical(name) == issuer)
                    })
                })
            })
        })
    }
}

/// A complete CRL chosen for a certificate.
struct Chosen<'c, 'a> {
    /// Its place in the store.
    index: usize,
    /// Whether it was chosen among the CRLs given to check against, where
    /// its delta is then looked for, or among the store's.
    listed: bool,
    crl: &'c StoredCrl,
    issuer: CrlIssuer<'a>,
    in_scope: bool,
    /// The reasons it covers.
    reasons: u16,
}

/// The CRLs a [`Revocation`] source gave for the certificate being
/// checked, with the number the first takes after the store's and those
/// given before; `None` when the source gives none and the store is
/// searched instead.
type Fetched = OnceCell<Option<(usize, Vec<StoredCrl>)>>;

/// The complete CRL for `certificate` that covers a reason outside
/// `covered`, found as both oracles find it: the best of the CRLs given to
/// check against when it is in scope, and otherwise, the better of that
/// and the best the store's search finds. That search is the
/// [`Revocation`] source's, when it gives CRLs: they are fetched once into
/// `fetched`, and the store's are not used. Otherwise the store is searched
/// for the issuer's CRLs, which opens the hashed-directory files of its
/// name hash, recorded in the ledger's [`Lookups`]. `None` when there is
/// none, or when the store is searched and one of those files did not
/// read, since it might hold the CRL that revokes.
fn select<'c, 'a>(
    context: &Context<'_, '_, '_, 'a>,
    certificate: &CertificateFacts<'_, '_>,
    (crls, fetched): (&'c [StoredCrl], &'c Fetched),
    ledger: &mut Ledger,
    covered: u16,
) -> Result<Option<Chosen<'c, 'a>>, ()> {
    let listed = choose(
        context,
        certificate,
        crls,
        (&mut ledger.budget, &ledger.lookups),
        covered,
        &|crl| crl.found.listed.then_some(0),
    )?;
    if let Some(ranked) = listed.as_ref().filter(|ranked| ranked.chosen.in_scope) {
        // A CRL given to check against that is not current sends both
        // oracles to search the store, where a source fetches; they keep
        // it all the same.
        if current(ranked.chosen.crl, context.options).is_some() {
            fetch(context, certificate, crls.len(), fetched, ledger);
        }
        return Ok(listed.map(|ranked| ranked.chosen));
    }
    let searched = match fetch(context, certificate, crls.len(), fetched, ledger) {
        Some((first, fetched)) => choose(
            context,
            certificate,
            fetched,
            (&mut ledger.budget, &ledger.lookups),
            covered,
            &|_| Some(0),
        )?
        .map(|mut ranked| {
            ranked.chosen.index = ranked.chosen.index.saturating_add(*first);
            ranked
        }),
        None => {
            let issuer = certificate.facts.certificate.issuer();
            if context.sources.store.crls_unreadable_for(issuer) {
                return Ok(None);
            }
            if let Some(hash) = context.sources.store.lookup_hash(issuer) {
                ledger.lookups.open_crls(hash);
            }
            let lookups = &ledger.lookups;
            choose(
                context,
                certificate,
                crls,
                (&mut ledger.budget, lookups),
                covered,
                &|crl| crl.found.store_order(lookups),
            )?
        }
    };
    let best = match (listed, searched) {
        (Some(listed), Some(stored)) if !stored.ranks_above(&listed) => Some(listed),
        (listed, None) => listed,
        (_, Some(mut stored)) => {
            stored.chosen.listed = false;
            Some(stored)
        }
    };
    Ok(best.map(|ranked| ranked.chosen))
}

/// The CRLs the [`Revocation`] source gives for `certificate` in place of
/// the store's, fetched once into `fetched` with the number of the first,
/// after the store's `stored` and those fetched before; `None` when it
/// gives none and the store is searched.
fn fetch<'c>(
    context: &Context<'_, '_, '_, '_>,
    certificate: &CertificateFacts<'_, '_>,
    stored: usize,
    fetched: &'c Fetched,
    ledger: &mut Ledger,
) -> Option<&'c (usize, Vec<StoredCrl>)> {
    fetched
        .get_or_init(|| {
            let found: Vec<StoredCrl> = context
                .sources
                .hook
                .crls(certificate.facts.certificate)?
                .into_iter()
                .map(StoredCrl::new)
                .collect();
            let first = stored.saturating_add(ledger.fetched);
            ledger.fetched = ledger.fetched.saturating_add(found.len());
            Some((first, found))
        })
        .as_ref()
}

/// The best candidate CRL that covers a reason outside `covered`, among
/// those `searched` takes, or `None`, paid from `budget`. `searched` gives
/// where a CRL it takes stands in its place, which settles a tie, and
/// `lookups` which of the store's certificates a CRL issuer off the path
/// may be.
fn choose<'c, 'a>(
    context: &Context<'_, '_, '_, 'a>,
    certificate: &CertificateFacts<'_, '_>,
    crls: &'c [StoredCrl],
    (budget, lookups): (&mut Budget, &Lookups),
    covered: u16,
    searched: &dyn Fn(&StoredCrl) -> Option<usize>,
) -> Result<Option<Ranked<'c, 'a>>, ()> {
    let options = context.options;
    budget
        .spend(LOOK.saturating_mul(u64::try_from(crls.len()).unwrap_or(u64::MAX)))
        .map_err(|_| ())?;
    let mut best: Option<Ranked<'c, 'a>> = None;
    for (index, crl) in crls.iter().enumerate() {
        if crl.kind != CrlKind::Complete {
            continue;
        }
        let Some(place) = searched(crl) else {
            continue;
        };
        let Ok(idp) = &crl.idp else {
            continue;
        };
        let some_reasons = idp.as_ref().and_then(|idp| idp.only_some_reasons);
        let indirect = idp.as_ref().is_some_and(|idp| idp.indirect_crl);
        if (some_reasons.is_some() || indirect) && !options.extended_crl {
            continue;
        }
        let reasons = some_reasons.map_or(ReasonFlags::ALL, ReasonFlags::bits) & ReasonFlags::ALL;
        if reasons & !covered == 0 {
            continue;
        }
        let direct = crl.issuer == certificate.facts.issuer;
        if !direct && !(indirect && certificate.names_crl_issuer(&crl.issuer)) {
            continue;
        }
        let path_issuer = context.path.get(context.depth + 1).copied();
        let issuer = match path_issuer {
            Some(issuer)
                if direct
                    && crl
                        .akid
                        .as_ref()
                        .is_none_or(|akid| akid_allows(akid, issuer)) =>
            {
                CrlIssuer::Path(context.depth + 1)
            }
            None if direct => continue,
            _ if options.extended_crl => {
                match find_issuer(context, &crl.issuer, crl.akid.as_ref(), budget, lookups)? {
                    Some((Some(depth), _)) => CrlIssuer::Path(depth),
                    Some((None, facts)) => CrlIssuer::Other(alloc::boxed::Box::new(facts)),
                    None => continue,
                }
            }
            _ => continue,
        };
        let in_scope = match idp {
            Some(idp) => in_scope(idp, certificate, &crl.crl, &crl.issuer, budget)?,
            None => true,
        };
        let score = (
            !crl.unknown_critical || options.ignore_critical,
            in_scope,
            current(crl, options).is_none(),
            matches!(issuer, CrlIssuer::Path(_)),
        );
        let ranked = Ranked {
            score,
            this_update: crl.crl.this_update().date_time(),
            order: (place, index),
            chosen: Chosen {
                index,
                listed: true,
                crl,
                issuer,
                in_scope,
                reasons,
            },
        };
        if best.as_ref().is_none_or(|best| ranked.beats(best)) {
            best = Some(ranked);
        }
    }
    Ok(best)
}

/// A candidate and what ranks it: no unprocessed critical extension, in
/// scope, current, issuer on the path, then the later thisUpdate, then the
/// order its place holds it in.
struct Ranked<'c, 'a> {
    score: (bool, bool, bool, bool),
    this_update: DateTime,
    /// Where it stands in its place, then its place in the store.
    order: (usize, usize),
    chosen: Chosen<'c, 'a>,
}

impl Ranked<'_, '_> {
    /// Whether it ranks above `other`, a candidate of the same place.
    fn beats(&self, other: &Self) -> bool {
        self.ranks_above(other)
            || (self.score == other.score
                && self.this_update == other.this_update
                && self.order < other.order)
    }

    /// Whether it ranks above `other` before order counts: the store's
    /// best against the best of those given to check against, which win a
    /// tie.
    fn ranks_above(&self, other: &Self) -> bool {
        self.score > other.score
            || (self.score == other.score && self.this_update > other.this_update)
    }
}

/// Whether the issuing distribution point covers the certificate (RFC
/// 5280 section 6.3.3 (b)(2)): the kind of certificate, and, when it names
/// a distribution point, one of the certificate's points that this CRL can
/// serve: one whose cRLIssuer names the CRL's issuer, or without a
/// cRLIssuer when the CRL is from the certificate's issuer. A certificate
/// with no cRLDistributionPoints is outside such a CRL, as in both oracles.
/// Every pair of names compared is paid from the budget first, so a huge
/// distribution point costs what the budget allows and no more.
fn in_scope(
    idp: &crate::IssuingDistributionPoint,
    certificate: &CertificateFacts<'_, '_>,
    crl: &crate::CertificateRevocationList,
    crl_issuer: &[u8],
    budget: &mut Budget,
) -> Result<bool, ()> {
    let kind = match idp.scope {
        CrlScope::All => true,
        CrlScope::UserCertificates => !certificate.is_ca,
        CrlScope::CaCertificates => certificate.is_ca,
        CrlScope::AttributeCertificates => false,
    };
    if !kind {
        return Ok(false);
    }
    let Some(name) = &idp.distribution_point else {
        return Ok(true);
    };
    let Some(points) = &certificate.points else {
        return Ok(false);
    };
    let idp_names = full_names(name, crl.issuer());
    let direct = crl_issuer == certificate.facts.issuer;
    let serves = |point: &crate::DistributionPoint| {
        match &point.crl_issuer {
        None => direct,
        Some(names) => names.iter().any(|name| {
            matches!(name, GeneralName::DirectoryName(name) if canonical(name) == crl_issuer)
        }),
    }
    };
    let theirs: usize = points
        .0
        .iter()
        .map(|point| {
            let names = match (&point.distribution_point, &point.crl_issuer) {
                (Some(DistributionPointName::FullName(names)), _) | (None, Some(names)) => {
                    names.len()
                }
                _ => 1,
            };
            names.max(1)
        })
        .fold(0, usize::saturating_add);
    let pairs = u64::try_from(theirs.saturating_mul(idp_names.len())).unwrap_or(u64::MAX);
    budget.spend(LOOK.saturating_mul(pairs)).map_err(|_| ())?;
    Ok(points.0.iter().filter(|point| serves(point)).any(|point| {
        let names = match (&point.distribution_point, &point.crl_issuer) {
            (Some(name), issuer) => {
                let base = issuer
                    .as_ref()
                    .and_then(|names| {
                        names.iter().find_map(|name| match name {
                            GeneralName::DirectoryName(name) => Some(name.clone()),
                            _ => None,
                        })
                    })
                    .unwrap_or_else(|| certificate.facts.certificate.issuer().clone());
                full_names(name, &base)
            }
            (None, Some(issuer)) => issuer.clone(),
            (None, None) => Vec::new(),
        };
        names
            .iter()
            .any(|name| idp_names.iter().any(|other| same_name(name, other)))
    }))
}

/// A distribution point's names: its full name, or the name of `base` with
/// the relative name appended.
fn full_names(name: &DistributionPointName, base: &Name) -> Vec<GeneralName> {
    match name {
        DistributionPointName::FullName(names) => names.clone(),
        DistributionPointName::RelativeToCrlIssuer(rdn) => {
            let mut rdns = base.rdns().to_vec();
            rdns.push(rdn.clone());
            alloc::vec![GeneralName::DirectoryName(Name::new(rdns))]
        }
    }
}

/// Two general names are the same: directory names by RFC 5280 section 7.1
/// comparison, others octet for octet.
fn same_name(a: &GeneralName, b: &GeneralName) -> bool {
    match (a, b) {
        (GeneralName::DirectoryName(a), GeneralName::DirectoryName(b)) => {
            canonical(a) == canonical(b)
        }
        _ => a == b,
    }
}

/// Why a CRL is not current at the validation time, or `None`: not yet
/// valid before thisUpdate, expired after nextUpdate; a CRL without
/// nextUpdate never expires, and `no_check_time` checks neither.
fn current(crl: &StoredCrl, options: &VerifyOptions) -> Option<VerifyErrorKind> {
    if options.no_check_time {
        return None;
    }
    if options.time < crl.crl.this_update().date_time() {
        Some(VerifyErrorKind::CrlNotYetValid)
    } else if crl
        .crl
        .next_update()
        .is_some_and(|next| options.time > next.date_time())
    {
        Some(VerifyErrorKind::CrlHasExpired)
    } else {
        None
    }
}

/// The first delta CRL that updates `chosen`, whose number is `base`, and
/// its place in the store, the numbers compared as signed integers as both
/// oracles compare them, from where `chosen` came from: the CRLs given to
/// check against, in the order added, or the store, in its order once the
/// ledger's [`Lookups`] has opened the files it records.
fn find_delta<'c>(
    chosen: &Chosen<'c, '_>,
    base: &CrlInteger,
    crls: &'c [StoredCrl],
    ledger: &mut Ledger,
) -> Result<Option<(usize, &'c StoredCrl)>, ()> {
    ledger
        .budget
        .spend(LOOK.saturating_mul(u64::try_from(crls.len()).unwrap_or(u64::MAX)))
        .map_err(|_| ())?;
    let lookups = &ledger.lookups;
    Ok(crls
        .iter()
        .enumerate()
        .filter_map(|(index, delta)| {
            let place = if chosen.listed {
                delta.found.listed.then_some(0)
            } else {
                delta.found.store_order(lookups)
            }?;
            let updates = delta.issuer == chosen.crl.issuer
                && delta.akid == chosen.crl.akid
                && delta.idp == chosen.crl.idp
                && match (&delta.kind, &delta.number) {
                    (CrlKind::Delta(Some(delta_base)), Some(number)) => {
                        delta_base <= base && number > base
                    }
                    _ => false,
                };
            updates.then_some(((place, index), (index, delta)))
        })
        .min_by_key(|(order, _)| *order)
        .map(|(_, found)| found))
}
