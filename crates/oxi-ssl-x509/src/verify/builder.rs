//! Path building: a depth-first search from the target toward the trust
//! store, over the issuers each certificate's name points to.
//!
//! The candidate issuers of a certificate are the certificates whose
//! subject matches its issuer name (RFC 5280 section 7.1), whose key
//! identifiers and serial number agree with its authority key identifier,
//! and whose key is of the algorithm its signature needs. A certificate
//! with a malformed extension is never a candidate and finds none, as in
//! both oracles. Candidates are tried in this order:
//!
//! 1. trusted before untrusted, as OpenSSL's `-trusted_first`;
//! 2. when there is more than one, those whose key verifies the
//!    certificate's signature first, as far as the budget's share for
//!    ranking goes;
//! 3. those valid at the validation time first, in the order given: the
//!    store's order, then the intermediates', as both oracles take the
//!    first valid one. A lookup in the store opens the hashed directory's
//!    certificate files of the name's hash, and the store's order is the
//!    certificates given to it, then those of the files opened, in the
//!    order opened ([`Lookups`]), so a certificate misfiled in a file an
//!    earlier lookup opened comes before one the lookup finds in its own;
//! 4. of those not valid, the later notAfter first, then the order given.
//!
//! A path never holds two certificates with the same subject and key, so a
//! loop in the pool ends the branch, through the same certificate or
//! through cross-certificates of the same CAs. A path ends at a store
//! certificate that is a trust anchor for the purpose (see
//! [`Builder::is_anchor`]); an untrusted apparently self-signed certificate
//! ends the branch without one. Under `partial_chain` a target the store
//! holds that is not apparently self-signed is the trust anchor, but, as
//! both oracles do, the search still builds on from it as far as it can:
//! the path ends at a store certificate above it, or, when the issuers run
//! out, wherever they do, with the target as the trust anchor and the
//! certificates above it validated too. The search stops after [`MAX_EXPANSIONS`]
//! certificates have been expanded or [`MAX_PATHS`] complete paths
//! validated, or when the verification's budget runs out.
//!
//! Signature verdicts are kept by certificate and issuer key, so a link is
//! checked once however many paths and cross-certificates share it, and
//! validation reuses the ones ranking checked.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_asn1::ObjectIdentifier;
use oxi_ssl_pkcs::{KeyAlgorithm, PublicKey, SubjectPublicKeyInfo};

use crate::verify::error::{VerifyError, VerifyErrorKind};
use crate::verify::work::{Budget, COMPARISON, Exhausted, decode_cost, signature_cost};
use crate::verify::{Facts, Lookups, Purpose, TrustStore, VerifyOptions};
use crate::{Certificate, Error};

/// The most certificates the search expands.
pub(crate) const MAX_EXPANSIONS: usize = 1024;

/// The most complete paths handed to validation.
pub(crate) const MAX_PATHS: usize = 16;

/// A path that reached a trust anchor, as the search hands it to
/// validation.
pub(crate) struct CompletePath<'p, 'a> {
    /// Every certificate the search has met.
    pub(crate) nodes: &'p [Facts<'a>],
    /// For each node, the first node with the same SubjectPublicKeyInfo.
    pub(crate) key_class: &'p [usize],
    /// The path's certificates as indices into `nodes`, the target first
    /// and the anchor last.
    pub(crate) path: &'p [usize],
    pub(crate) ledger: &'p mut Ledger,
    /// The trust store, whose CRLs revocation checking reads.
    pub(crate) store: &'a TrustStore,
    /// The intermediates given, where a CRL issuer's path may run.
    pub(crate) intermediates: &'a [Certificate],
    /// Where in `path` the trust anchor is: its top, or 0 when the path
    /// goes on above a target the store holds under `partial_chain`.
    pub(crate) anchor: usize,
}

/// A branch of the search that stopped short of a trust anchor: why, and
/// the path as far as it went, target first.
pub(crate) struct DeadEnd {
    pub(crate) error: VerifyError,
    pub(crate) path: Vec<usize>,
}

/// What one verification learns as it goes: each signature verdict, by
/// certificate and issuer key, the work left, and the hashed directory's
/// files opened.
pub(crate) struct Ledger {
    pub(crate) budget: Budget,
    /// The hashed directory's files the verification, and those before it
    /// that it goes on from, have opened.
    pub(crate) lookups: Lookups,
    links: BTreeMap<(usize, usize), Result<(), Error>>,
    costs: BTreeMap<usize, u64>,
    /// Each CRL signature verdict, by the CRL's place in the store and the
    /// issuer's SubjectPublicKeyInfo.
    crl_links: BTreeMap<(usize, Vec<u8>), Result<(), Error>>,
    /// How many CRLs a [`Revocation`](crate::Revocation) source has given,
    /// which number after the store's in `crl_links`.
    pub(crate) fetched: usize,
    /// Whether a CRL issuer off the path validates to the trust anchor, by
    /// the issuer's and the anchor's DER, with the record of files opened
    /// that its search ended with.
    crl_paths: BTreeMap<(Vec<u8>, Vec<u8>), (bool, Lookups)>,
    /// The report on a CRL issuer's own path that failed, by the issuer's
    /// DER, made once for every certificate whose CRL it signs.
    crl_reports: BTreeMap<Vec<u8>, crate::VerifyReport>,
    /// The work CRL issuer reports may still spend: one budget for all of
    /// them, apart from the verification's.
    reports_left: u64,
}

impl Ledger {
    fn new() -> Self {
        Self {
            budget: Budget::new(),
            lookups: Lookups::new(),
            links: BTreeMap::new(),
            costs: BTreeMap::new(),
            crl_links: BTreeMap::new(),
            fetched: 0,
            crl_paths: BTreeMap::new(),
            crl_reports: BTreeMap::new(),
            reports_left: super::work::WORK_LIMIT,
        }
    }

    /// The public key of `facts`, paying for its decoding the first time.
    pub(crate) fn key<'f>(
        &mut self,
        facts: &'f Facts<'_>,
    ) -> Result<Option<&'f PublicKey>, Exhausted> {
        if !facts.key_decoded() {
            self.budget
                .spend(decode_cost(facts.certificate.subject_public_key_info()))?;
        }
        Ok(facts.public_key().ok())
    }

    /// The cost of checking a signature with `issuer`'s key, decoding it
    /// included.
    fn link_cost(&mut self, issuer_class: usize, issuer: &Facts<'_>) -> u64 {
        let spki = issuer.certificate.subject_public_key_info();
        let check = *self
            .costs
            .entry(issuer_class)
            .or_insert_with(|| signature_cost(spki));
        if issuer.key_decoded() {
            check
        } else {
            check.saturating_add(decode_cost(spki))
        }
    }

    /// The verdict already known on node `child`'s signature by the key of
    /// class `issuer_class`.
    pub(crate) fn known(&self, child: usize, issuer_class: usize) -> Option<&Result<(), Error>> {
        self.links.get(&(child, issuer_class))
    }

    fn check(
        &mut self,
        child: (usize, &Facts<'_>),
        issuer: (usize, &Facts<'_>),
    ) -> Result<(), Error> {
        let verdict = issuer
            .1
            .public_key()
            .and_then(|key| child.1.certificate.verify_signature(key));
        self.links.insert((child.0, issuer.0), verdict);
        verdict
    }

    /// Node `child`'s signature by the key of class `issuer_class`,
    /// checked once and paid from the budget.
    pub(crate) fn link(
        &mut self,
        child: (usize, &Facts<'_>),
        issuer: (usize, &Facts<'_>),
    ) -> Result<Result<(), Error>, Exhausted> {
        if let Some(&verdict) = self.known(child.0, issuer.0) {
            return Ok(verdict);
        }
        let cost = self.link_cost(issuer.0, issuer.1);
        self.budget.spend(cost)?;
        Ok(self.check(child, issuer))
    }

    /// The CRL at `index` of the store checked with `issuer`'s key, once
    /// per key and paid from the budget.
    pub(crate) fn crl_signature(
        &mut self,
        index: usize,
        crl: &crate::CertificateRevocationList,
        issuer: &Facts<'_>,
    ) -> Result<Result<(), Error>, ()> {
        let spki = issuer.certificate.subject_public_key_info();
        let key = (index, spki.to_vec());
        if let Some(&verdict) = self.crl_links.get(&key) {
            return Ok(verdict);
        }
        let mut cost = signature_cost(spki);
        if !issuer.key_decoded() {
            cost = cost.saturating_add(decode_cost(spki));
        }
        self.budget.spend(cost).map_err(|_| ())?;
        let verdict = issuer
            .public_key()
            .and_then(|public_key| crl.verify_signature(public_key));
        self.crl_links.insert(key, verdict);
        Ok(verdict)
    }

    /// The report on the path of the CRL issuer `issuer`, off the path,
    /// under `continuation` ([`crate::verify::crl_issuer_report`]): made
    /// once per issuer and given again to every certificate whose CRL that
    /// issuer signs, within the work left to the verification and to the
    /// reports, and charged to the reports, so all of a verification's
    /// reports together cost at most one budget more.
    pub(crate) fn crl_report(
        &mut self,
        issuer: &Certificate,
        sources: &crate::verify::revocation::Sources<'_, '_>,
        options: &VerifyOptions,
        continuation: crate::Continuation,
    ) -> crate::VerifyReport {
        if let Some(report) = self.crl_reports.get(issuer.to_der()) {
            return report.clone();
        }
        let (report, spent) = crate::verify::crl_issuer_report(
            issuer,
            sources.intermediates,
            sources.store,
            options,
            continuation,
            self.budget.left().min(self.reports_left),
            self.lookups.clone(),
        );
        self.reports_left = self.reports_left.saturating_sub(spent);
        self.crl_reports
            .insert(issuer.to_der().to_vec(), report.clone());
        report
    }

    /// Whether the CRL issuer `issuer`, off the path, has a path of its own
    /// to `anchor` ([`crate::verify::crl_issuer_path`]); once per issuer and
    /// anchor, paid from this budget, and recording the files its search
    /// opens, again when the verdict is known, as a path validated again
    /// from the files open when it began must open them as it did.
    pub(crate) fn crl_path(
        &mut self,
        issuer: &Certificate,
        anchor: Option<&Certificate>,
        sources: &crate::verify::revocation::Sources<'_, '_>,
        options: &VerifyOptions,
    ) -> Result<bool, ()> {
        let Some(anchor) = anchor else {
            return Ok(false);
        };
        let key = (issuer.to_der().to_vec(), anchor.to_der().to_vec());
        if let Some((verdict, opened)) = self.crl_paths.get(&key) {
            self.lookups.merge(opened);
            return Ok(*verdict);
        }
        let left = self.budget.left();
        let (reached, spent, lookups) = crate::verify::crl_issuer_path(
            issuer,
            sources.intermediates,
            sources.store,
            options,
            left,
            core::mem::take(&mut self.lookups),
        );
        self.lookups = lookups.clone();
        self.budget.spend(spent).map_err(|_| ())?;
        let verdict = reached.is_some_and(|reached| reached == anchor.to_der());
        self.crl_paths.insert(key, (verdict, lookups));
        Ok(verdict)
    }

    /// Whether node `child`'s signature verifies with the key of class
    /// `issuer_class`, checked only when the ranking share pays for it;
    /// unchecked counts as not verifying.
    fn ranks_first(&mut self, child: (usize, &Facts<'_>), issuer: (usize, &Facts<'_>)) -> bool {
        if let Some(verdict) = self.known(child.0, issuer.0) {
            return verdict.is_ok();
        }
        if !self.budget.ranking_open() {
            return false;
        }
        let cost = self.link_cost(issuer.0, issuer.1);
        self.budget.spend_on_ranking(cost) && self.check(child, issuer).is_ok()
    }
}

/// The candidate issuers of one certificate of the current path, and the
/// next one to try.
struct Frame {
    candidates: Vec<usize>,
    next: usize,
}

/// Whether `issuer`'s key is one `child`'s signature algorithm verifies
/// with, as openssl-verification-options(1) requires of a candidate
/// issuer: of an algorithm the registry row accepts, by the key's
/// identifier, and for an elliptic-curve key, a point that decodes (cheap)
/// or a curve oxi-ssl lacks, so the path fails on the signature with the
/// reason. A signature that is not in the registry keeps its candidates.
/// The TBSCertificate's signature field decides, so an outer
/// signatureAlgorithm that differs fails on the signature too. Other keys
/// decode only when a signature needs them, which the budget pays for.
fn key_fits(child: &Facts<'_>, issuer: &Facts<'_>) -> bool {
    let Some(algorithm) = child.certificate.tbs_signature().algorithm() else {
        return true;
    };
    let Some(key) = SubjectPublicKeyInfo::from_der(issuer.certificate.subject_public_key_info())
        .ok()
        .and_then(|info| KeyAlgorithm::from_oid(info.algorithm.oid()))
    else {
        return false;
    };
    if !algorithm.accepts_key(key) {
        return false;
    }
    key != KeyAlgorithm::Ec
        || match issuer.public_key() {
            Ok(_) | Err(Error::PublicKey(oxi_ssl_pkcs::Error::UnsupportedCurve)) => true,
            Err(_) => false,
        }
}

/// A candidate issuer's rank, lowest first: not trusted, its key not
/// verifying the child's signature, not valid at the validation time, the
/// later notAfter for one that is not valid, and the order found.
type Rank = (
    bool,
    bool,
    bool,
    Option<core::cmp::Reverse<oxi_ssl_asn1::DateTime>>,
    usize,
);

/// The search state: every certificate it has met, the target at index 0,
/// then the intermediates, then store certificates as they are looked up.
pub(crate) struct Builder<'a> {
    nodes: Vec<Facts<'a>>,
    key_class: Vec<usize>,
    classes: BTreeMap<&'a [u8], usize>,
    /// The intermediates by canonical subject.
    pool: BTreeMap<Vec<u8>, Vec<usize>>,
    /// The store's certificates by canonical subject, as store indices.
    store_subjects: BTreeMap<&'a [u8], Vec<usize>>,
    store: &'a TrustStore,
    intermediates: &'a [Certificate],
    store_nodes: Vec<Option<usize>>,
    options: &'a VerifyOptions,
    trust_usage: Option<ObjectIdentifier>,
    pub(crate) ledger: Ledger,
    expansions: usize,
}

impl<'a> Builder<'a> {
    pub(crate) fn new(
        target: &'a Certificate,
        intermediates: &'a [Certificate],
        store: &'a TrustStore,
        options: &'a VerifyOptions,
    ) -> Self {
        let in_store: BTreeSet<&[u8]> = store
            .anchors()
            .iter()
            .filter(|anchor| anchor.placed.by_name())
            .map(|anchor| anchor.certificate.to_der())
            .collect();
        let mut store_subjects: BTreeMap<&'a [u8], Vec<usize>> = BTreeMap::new();
        for (index, anchor) in store.anchors().iter().enumerate() {
            store_subjects
                .entry(anchor.subject.as_slice())
                .or_default()
                .push(index);
        }
        let mut builder = Self {
            nodes: Vec::new(),
            key_class: Vec::new(),
            classes: BTreeMap::new(),
            pool: BTreeMap::new(),
            store_subjects,
            store,
            intermediates,
            store_nodes: vec![None; store.anchors().len()],
            options,
            trust_usage: Purpose::trust_usage(options.purpose),
            ledger: Ledger::new(),
            expansions: 0,
        };
        let subject = crate::verify::names::canonical(target.subject());
        let mut facts = Facts::new(target, in_store.contains(target.to_der()), subject);
        facts.trust = store
            .anchors()
            .iter()
            .find(|anchor| {
                anchor.placed.by_name() && anchor.certificate.to_der() == target.to_der()
            })
            .and_then(|anchor| anchor.trust.as_ref());
        builder.push(facts);
        let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
        seen.insert(target.to_der());
        for certificate in intermediates {
            if !seen.insert(certificate.to_der()) || in_store.contains(certificate.to_der()) {
                continue;
            }
            let subject = crate::verify::names::canonical(certificate.subject());
            let node = builder.push(Facts::new(certificate, false, subject.clone()));
            builder.pool.entry(subject).or_default().push(node);
        }
        builder
    }

    /// Takes `key` for the target's public key; see [`Facts::take_key`].
    pub(crate) fn take_target_key(&mut self, key: &'a PublicKey) {
        if let Some(target) = self.nodes.first_mut() {
            target.take_key(key);
        }
    }

    /// Adds a node with its key class, and gives its index.
    fn push(&mut self, facts: Facts<'a>) -> usize {
        let node = self.nodes.len();
        let class = *self
            .classes
            .entry(facts.certificate.subject_public_key_info())
            .or_insert(node);
        self.key_class.push(class);
        self.nodes.push(facts);
        node
    }

    /// The facts of the store certificate at `index`, looked up once.
    fn store_node(&mut self, index: usize) -> Option<usize> {
        if let Some(node) = self.store_nodes.get(index).copied().flatten() {
            return Some(node);
        }
        let anchor = self.store.anchors().get(index)?;
        let node = if anchor.certificate.to_der() == self.nodes.first()?.certificate.to_der() {
            0
        } else {
            self.push(Facts::new(
                &anchor.certificate,
                true,
                anchor.subject.clone(),
            ))
        };
        if let Some(facts) = self.nodes.get_mut(node) {
            facts.trust = anchor.trust.as_ref();
        }
        if let Some(slot) = self.store_nodes.get_mut(index) {
            *slot = Some(node);
        }
        Some(node)
    }

    /// Whether `candidate` repeats the subject and key of a certificate
    /// already in `path`.
    fn on_path(&self, candidate: usize, path: &[usize]) -> bool {
        let (Some(facts), Some(class)) = (self.nodes.get(candidate), self.key_class.get(candidate))
        else {
            return true;
        };
        path.iter().any(|&node| {
            self.key_class.get(node) == Some(class)
                && self
                    .nodes
                    .get(node)
                    .is_some_and(|other| other.subject == facts.subject)
        })
    }

    /// The candidate issuers of `child`, best first.
    fn candidates(&mut self, child: usize, path: &[usize]) -> Result<Vec<usize>, Exhausted> {
        let Some(issuer_name) = self
            .nodes
            .get(child)
            .filter(|node| !node.malformed)
            .map(|node| node.issuer.clone())
        else {
            return Ok(Vec::new());
        };
        let mut found = Vec::new();
        if let Some(hash) = self.store.certificate_lookup_hash(&issuer_name) {
            self.ledger.lookups.open_certificates(hash);
        }
        let in_store = self.store.available(
            self.store_subjects
                .get(issuer_name.as_slice())
                .map_or(&[][..], Vec::as_slice),
            &self.ledger.lookups,
        );
        for index in in_store {
            if let Some(node) = self.store_node(index) {
                found.push(node);
            }
        }
        found.extend(self.pool.get(&issuer_name).into_iter().flatten());
        let looked_at =
            u64::try_from(found.len().saturating_mul(path.len() + 1)).unwrap_or(u64::MAX);
        self.ledger
            .budget
            .spend(looked_at.saturating_mul(COMPARISON))?;
        found.retain(|&candidate| {
            !self.on_path(candidate, path)
                && match (self.nodes.get(child), self.nodes.get(candidate)) {
                    (Some(child), Some(candidate)) => {
                        !candidate.malformed
                            && child.authority_key_id_names(candidate)
                            && key_fits(child, candidate)
                    }
                    _ => false,
                }
        });
        let extends = self.extends();
        let rank_signatures = found.len() > 1 && !extends;
        let time = self.options.time;
        let mut ranked: Vec<Rank> = Vec::with_capacity(found.len());
        for candidate in found {
            let (Some(child_facts), Some(facts), Some(&class)) = (
                self.nodes.get(child),
                self.nodes.get(candidate),
                self.key_class.get(candidate),
            ) else {
                continue;
            };
            let verifies = rank_signatures
                && self
                    .ledger
                    .ranks_first((child, child_facts), (class, facts));
            let valid = facts.valid_at(time, self.options.no_check_time);
            let not_after = core::cmp::Reverse(facts.certificate.validity().not_after.date_time());
            ranked.push((
                !facts.trusted,
                !verifies,
                !valid,
                (!valid).then_some(not_after),
                candidate,
            ));
        }
        ranked.sort();
        Ok(ranked.into_iter().map(|rank| rank.4).collect())
    }

    /// Whether the path ends at `node`, at `depth`. A store certificate
    /// does when it is apparently self-signed, or with `partial_chain`,
    /// but for a target the search builds on from ([`Builder::extends`]);
    /// above the target it also does when its trust settings speak for the
    /// purpose's usage, trusting it (whatever it is) or rejecting it (to
    /// fail with error 28), as both oracles end a path there
    /// (docs/research/x509-oracle.md).
    fn is_anchor(&self, node: usize, depth: usize) -> bool {
        if depth == 0 && self.extends() {
            return false;
        }
        let Some(facts) = self.nodes.get(node).filter(|facts| facts.trusted) else {
            return false;
        };
        let compatible = self.options.partial_chain || facts.apparently_self_signed();
        let speaks = depth > 0
            && facts
                .trust
                .zip(self.trust_usage.as_ref())
                .is_some_and(|(settings, usage)| settings.verdict(usage).is_some());
        compatible || speaks
    }

    /// Whether the target is a trust anchor the search builds on from: one
    /// the store holds, under `partial_chain`, that is not apparently
    /// self-signed. A branch above it that runs out of issuers is then a
    /// complete path with the target as its trust anchor. The search then
    /// builds as both oracles do, without trying signatures, and the first
    /// complete path is the only one, so a namesake listed before the real
    /// issuer fails the target's signature (7) as in both oracles.
    fn extends(&self) -> bool {
        self.options.partial_chain
            && self
                .nodes
                .first()
                .is_some_and(|target| target.trusted && !target.apparently_self_signed())
    }

    /// Where in `path` the trust anchor is: its top, or the target when
    /// the search built on from it and the top is no anchor.
    fn anchor_index(&self, path: &[usize]) -> usize {
        let n = path.len().saturating_sub(1);
        let top = path.last().copied().unwrap_or(0);
        if self.extends() && !self.is_anchor(top, n) {
            0
        } else {
            n
        }
    }

    /// Why the branch `path` stopped short of an anchor: past the depth
    /// limit when `too_long`, whatever its top is, as both oracles report
    /// error 22 first there; otherwise what its top is.
    pub(crate) fn dead_end(&self, path: &[usize], too_long: bool) -> VerifyError {
        let depth = path.len().saturating_sub(1);
        let top = path.last().and_then(|&node| self.nodes.get(node));
        let kind = match top {
            _ if too_long => VerifyErrorKind::CertChainTooLong,
            Some(top) if !top.trusted && top.apparently_self_signed() => {
                if depth == 0 {
                    VerifyErrorKind::DepthZeroSelfSignedCert
                } else {
                    VerifyErrorKind::SelfSignedCertInChain
                }
            }
            Some(top) if top.trusted && depth > 0 => VerifyErrorKind::UnableToGetIssuerCert,
            _ => VerifyErrorKind::UnableToGetIssuerCertLocally,
        };
        VerifyError::new(kind, depth)
    }

    /// The path `path` (indices from a search), for validating it again.
    pub(crate) fn path<'p>(&'p mut self, path: &'p [usize]) -> CompletePath<'p, 'a> {
        let anchor = self.anchor_index(path);
        CompletePath {
            nodes: &self.nodes,
            key_class: &self.key_class,
            path,
            ledger: &mut self.ledger,
            store: self.store,
            intermediates: self.intermediates,
            anchor,
        }
    }

    /// The certificates of `path` with their origins, and the trust
    /// anchor's place among them. `openssl verify -show_chain` marks
    /// `(untrusted)` each certificate below the first one above the target
    /// taken from the store, the target included, unless the target is the
    /// trust anchor, when it marks none.
    pub(crate) fn chain(
        &self,
        path: &[usize],
    ) -> (Vec<crate::verify::report::ChainCertificate>, usize) {
        use crate::verify::report::{ChainCertificate, Origin};
        let anchor = self.anchor_index(path);
        let trusted_from = if anchor == 0 {
            0
        } else {
            path.iter()
                .skip(1)
                .position(|&node| self.nodes.get(node).is_some_and(|facts| facts.trusted))
                .map_or(path.len(), |index| index + 1)
        };
        let chain = path
            .iter()
            .enumerate()
            .filter_map(|(depth, &node)| {
                let facts = self.nodes.get(node)?;
                let origin = match (facts.trusted, node) {
                    (true, _) => Origin::TrustStore,
                    (false, 0) => Origin::Target,
                    (false, _) => Origin::Untrusted,
                };
                Some(ChainCertificate {
                    certificate: facts.certificate.clone(),
                    origin,
                    untrusted: depth < trusted_from,
                })
            })
            .collect();
        (chain, anchor)
    }

    /// Runs the search, handing each [`CompletePath`] to `visit` until
    /// `visit` returns `true`, the paths run out, or the budget does.
    /// Returns the first branch to stop short of an anchor, if one did.
    pub(crate) fn search(
        &mut self,
        visit: &mut dyn FnMut(CompletePath<'_, 'a>) -> bool,
    ) -> Option<DeadEnd> {
        let mut paths = 0;
        let max_len = self.options.max_depth.saturating_add(2);
        let extends = self.extends();
        let mut first_dead_end: Option<DeadEnd> = None;
        let mut path: Vec<usize> = vec![0];
        let mut frames: Vec<Frame> = Vec::new();
        loop {
            let top = path.last().copied().unwrap_or(0);
            if self.is_anchor(top, path.len() - 1) {
                paths += 1;
                let anchor = path.len() - 1;
                let complete = CompletePath {
                    nodes: &self.nodes,
                    key_class: &self.key_class,
                    path: &path,
                    ledger: &mut self.ledger,
                    store: self.store,
                    intermediates: self.intermediates,
                    anchor,
                };
                if visit(complete)
                    || extends
                    || paths >= MAX_PATHS
                    || self.ledger.budget.exhausted()
                {
                    return first_dead_end;
                }
            } else if self.expansions >= MAX_EXPANSIONS {
                return first_dead_end;
            } else {
                self.expansions += 1;
                let ends_here = self
                    .nodes
                    .get(top)
                    .is_some_and(|facts| !facts.trusted && facts.apparently_self_signed());
                let too_long = path.len() >= max_len;
                let candidates = if ends_here || too_long {
                    Vec::new()
                } else {
                    match self.candidates(top, &path) {
                        Ok(candidates) => candidates,
                        Err(Exhausted) => return first_dead_end,
                    }
                };
                if candidates.is_empty() && extends {
                    paths += 1;
                    let complete = CompletePath {
                        nodes: &self.nodes,
                        key_class: &self.key_class,
                        path: &path,
                        ledger: &mut self.ledger,
                        store: self.store,
                        intermediates: self.intermediates,
                        anchor: 0,
                    };
                    if visit(complete)
                        || extends
                        || paths >= MAX_PATHS
                        || self.ledger.budget.exhausted()
                    {
                        return first_dead_end;
                    }
                } else if candidates.is_empty() && first_dead_end.is_none() {
                    first_dead_end = Some(DeadEnd {
                        error: self.dead_end(&path, too_long),
                        path: path.clone(),
                    });
                }
                frames.push(Frame {
                    candidates,
                    next: 0,
                });
            }
            loop {
                if frames.len() == path.len() {
                    if let Some(frame) = frames.last_mut()
                        && let Some(&next) = frame.candidates.get(frame.next)
                    {
                        frame.next += 1;
                        path.push(next);
                        break;
                    }
                    frames.pop();
                }
                path.pop();
                if path.is_empty() {
                    return first_dead_end;
                }
            }
        }
    }
}
