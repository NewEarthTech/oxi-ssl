//! Trust stores: the certificates a path may end in, and the CRLs
//! revocation checking reads, from a PEM bundle (`-CAfile`), a hashed
//! directory (`-CApath`) or CRL files (`-CRLfile`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cmp::Ordering;

use oxi_ssl_asn1::{ObjectIdentifier, Reader, Tag};
use oxi_ssl_hash::{Digest, Sha256};

use crate::verify::names::{canonical, subject_hash};
use crate::{
    AuthorityKeyIdentifier, Certificate, CertificateRevocationList, CrlNumber, DeltaCrlIndicator,
    Error, ExtensionValue, FreshestCrl, GeneralName, IssuingDistributionPoint,
};

/// A CRL in the store, with what revocation checking reads from it decoded
/// once, when it is added.
#[derive(Clone, Debug)]
pub(crate) struct StoredCrl {
    pub(crate) crl: CertificateRevocationList,
    /// The issuer's canonical name.
    pub(crate) issuer: Vec<u8>,
    /// The cRLNumber, as the INTEGER it is.
    pub(crate) number: Option<CrlInteger>,
    pub(crate) kind: CrlKind,
    /// The issuing distribution point; `Err` when it breaks RFC 5280's
    /// profile, which makes the CRL unusable.
    pub(crate) idp: Result<Option<IssuingDistributionPoint>, ()>,
    /// The authority key identifier, read as both oracles read it
    /// ([`CertificateRevocationList::authority_key_identifier_as_read`]).
    pub(crate) akid: Option<AuthorityKeyIdentifier>,
    /// Whether the CRL carries a freshestCRL extension, whatever its value:
    /// both oracles look for a delta CRL then, even when the value is not
    /// DER or no CRLDistributionPoints at all.
    pub(crate) freshest: bool,
    /// A critical CRL or entry extension oxi-ssl does not process, which
    /// ranks the CRL below the others, as in both oracles.
    pub(crate) unknown_critical: bool,
    /// [`StoredCrl::unknown_critical`], or a certificateIssuer that does not
    /// decode, which both oracles take for an entry of no issuer: either
    /// makes the CRL unusable (RFC 5280 section 5.3), but the second does
    /// not change its rank, so a CRL from before it never stands in for it.
    pub(crate) unhandled_critical: bool,
    /// For an indirect CRL, which issuers its entries belong to; `None`
    /// for a CRL whose entries are all its issuer's.
    pub(crate) entry_issuers: Option<EntryIssuers>,
    /// Where the store found it, which says when it may be used.
    pub(crate) found: Found,
}

/// The hashed directory's files that the verifications against one
/// [`TrustStore`] have opened, in the order they opened them. Both oracles
/// keep one store for all of a command's verifications, and a CRL issuer's
/// own path, and open a hashed directory's files only when a lookup needs
/// them: a certificate file `H.N` at the first lookup of an issuer whose
/// name hashes to H, and a CRL file `H.rN` at the first search of the
/// store for the CRLs of such an issuer. What those files hold stays in
/// the store from then on, whatever its subject or issuer, so a later
/// lookup, of this verification or the next, finds it
/// (docs/research/x509-oracle.md). [`verify_report_with_lookups`](crate::verify_report_with_lookups)
/// carries one record from verification to verification; the other
/// verification functions start each from an empty one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lookups {
    certificates: Opened,
    crls: Opened,
}

/// Name hashes, each with its place in the order they were opened.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Opened {
    order: Vec<u32>,
    places: BTreeMap<u32, usize>,
}

impl Opened {
    fn open(&mut self, hash: u32) {
        if let alloc::collections::btree_map::Entry::Vacant(slot) = self.places.entry(hash) {
            slot.insert(self.order.len());
            self.order.push(hash);
        }
    }

    fn place(&self, hash: u32) -> Option<usize> {
        self.places.get(&hash).copied()
    }
}

impl Lookups {
    /// A record of nothing opened yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes in that the certificate files of `hash` are open.
    pub(crate) fn open_certificates(&mut self, hash: u32) {
        self.certificates.open(hash);
    }

    /// Takes in that the CRL files of `hash` are open.
    pub(crate) fn open_crls(&mut self, hash: u32) {
        self.crls.open(hash);
    }

    /// Takes in what `other`, a record that started as this one or as one
    /// before it, opened since, after what this one opened.
    pub(crate) fn merge(&mut self, other: &Self) {
        other
            .certificates
            .order
            .iter()
            .for_each(|&hash| self.certificates.open(hash));
        other
            .crls
            .order
            .iter()
            .for_each(|&hash| self.crls.open(hash));
    }
}

/// Where the store found a CRL, which says when revocation checking may use
/// it. Both oracles look in two places: first among the CRLs given to check
/// against (`-CRLfile`), and in the store (a `-CAfile`'s CRLs, and the
/// hashed directory's files they open) only when none of those is a
/// candidate in scope; a delta CRL comes from the place its complete CRL
/// came from (docs/research/x509-oracle.md).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Found {
    /// Given to check against: [`TrustStore::add_crl`] or a `-CRLfile`.
    pub(crate) listed: bool,
    /// In the store from a `-CAfile`.
    stored: bool,
    /// In the store from the hashed directory's CRL files of these name
    /// hashes, once a lookup has opened one: both oracles open `H.rN` only
    /// when they look in the store for the CRLs of an issuer whose name
    /// hashes to H, then keep every CRL it holds, whatever its issuer.
    filed: BTreeSet<u32>,
}

/// Where a CRL or a certificate was added from.
#[derive(Clone, Copy)]
enum Place {
    /// Given to check against.
    Listed,
    /// Given to the store.
    Stored,
    /// In the hashed directory's files of this name hash.
    Filed(u32),
}

impl Found {
    /// Where the CRL stands among the store's once `lookups` has opened
    /// the files it records: 0 for a `-CAfile`'s, else one more than the
    /// place of the first opened file that holds it, so of two that rank
    /// the same, the one in the store first, or in the file opened first,
    /// is used, as in both oracles; `None` while the store does not hold
    /// it.
    pub(crate) fn store_order(&self, lookups: &Lookups) -> Option<usize> {
        if self.stored {
            return Some(0);
        }
        self.filed
            .iter()
            .filter_map(|&hash| lookups.crls.place(hash))
            .min()
            .map(|place| place.saturating_add(1))
    }

    /// Takes in that the CRL was also added from `place`.
    fn add(&mut self, place: Place) {
        match place {
            Place::Listed => self.listed = true,
            Place::Stored => self.stored = true,
            Place::Filed(hash) => {
                self.filed.insert(hash);
            }
        }
    }
}

/// Where the store found a certificate, which says when path building may
/// use it: always when it was given to the store or filed under its own
/// subject's name hash, where a lookup of its name finds it; and when it
/// is misfiled, only once a lookup has opened a file holding it, as both
/// oracles keep every certificate a file they open holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Placed {
    /// Given to the store: [`TrustStore::add`], a `-CAfile` or `-trusted`.
    stored: bool,
    /// The name hash of its subject, when a file of that hash holds it.
    named: Option<u32>,
    /// The name hashes of the hashed directory's files that hold it.
    filed: BTreeSet<u32>,
}

impl Placed {
    /// Whether a lookup of its name finds it, whatever has been opened.
    pub(crate) fn by_name(&self) -> bool {
        self.stored || self.named.is_some()
    }

    /// Where the certificate stands among the store's certificates of its
    /// name once `lookups` has opened the files it records, lowest first:
    /// one given to the store, then one by the place of the first opened
    /// file that holds it, one filed under its own hash whose file no
    /// lookup has opened last; `None` while the store does not hold it.
    pub(crate) fn order(&self, lookups: &Lookups) -> Option<usize> {
        if self.stored {
            return Some(0);
        }
        let opened = self
            .filed
            .iter()
            .filter_map(|&hash| lookups.certificates.place(hash))
            .min();
        match (opened, self.named) {
            (Some(place), _) => Some(place.saturating_add(1)),
            (None, Some(_)) => Some(usize::MAX),
            (None, None) => None,
        }
    }

    fn add(&mut self, place: Place, subject_hash: impl FnOnce() -> u32) {
        match place {
            Place::Listed | Place::Stored => self.stored = true,
            Place::Filed(hash) => {
                self.filed.insert(hash);
                if self.named.is_none() && subject_hash() == hash {
                    self.named = Some(hash);
                }
            }
        }
    }
}

/// Whether a CRL is complete or a delta.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CrlKind {
    Complete,
    /// A CRL carrying a deltaCRLIndicator, whatever its value, with the
    /// base CRL number it gives; `None` when the indicator is no INTEGER,
    /// so the delta is never applied.
    Delta(Option<CrlInteger>),
}

/// A cRLNumber or a deltaCRLIndicator's base number as the INTEGER it is,
/// its minimal two's-complement octets, negative or not. RFC 5280 section
/// 5.2.3 makes CRL numbers INTEGER (0..MAX), but both oracles compare them
/// as signed integers, so a CA that writes 200 as the single octet C8
/// still has its delta matched to its complete CRL, and a delta numbered
/// -55 does not update CRL 200 (docs/research/x509-oracle.md).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CrlInteger(Vec<u8>);

impl CrlInteger {
    /// The INTEGER of `crl`'s extension `oid` as both oracles read it, the
    /// first BER element of its value, or `None` without one or when that
    /// is no INTEGER.
    fn of(crl: &CertificateRevocationList, oid: &ObjectIdentifier) -> Option<Self> {
        crl.integer_as_read(oid).map(Self)
    }

    fn negative(&self) -> bool {
        self.0.first().is_some_and(|&top| top >= 0x80)
    }
}

impl PartialOrd for CrlInteger {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CrlInteger {
    /// Numeric order: of two minimal encodings of the same sign, the
    /// longer is the larger when they are positive and the smaller when
    /// they are negative, and two of the same length order as their octets.
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.negative(), other.negative()) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => self.0.len().cmp(&other.0.len()),
            (true, true) => other.0.len().cmp(&self.0.len()),
        }
        .then_with(|| self.0.cmp(&other.0))
    }
}

/// The issuers of an indirect CRL's entries, worked out once when the CRL
/// is stored, so a lookup compares serial numbers only. Each entry belongs
/// to the DirectoryNames of the last certificateIssuer at or before it,
/// and the entries before the first to the CRL's issuer (RFC 5280 section
/// 5.3.3). A certificateIssuer with no DirectoryName, or one that does not
/// decode, gives an empty set, which matches no certificate.
#[derive(Clone, Debug)]
pub(crate) struct EntryIssuers {
    /// Each distinct set of issuers, as sorted canonical names.
    sets: Vec<Vec<Vec<u8>>>,
    /// Where each set takes over: the index of its first entry and the
    /// set's index, in entry order, starting at entry 0.
    runs: Vec<(usize, usize)>,
}

impl EntryIssuers {
    /// The issuers of `crl`'s entries, and whether every certificateIssuer
    /// decoded.
    fn new(crl: &CertificateRevocationList, issuer: &[u8]) -> (Self, bool) {
        let mut index_of: BTreeMap<Vec<Vec<u8>>, usize> = BTreeMap::new();
        let mut issuers = Self {
            sets: Vec::new(),
            runs: Vec::new(),
        };
        let mut decoded = true;
        let mut intern = |issuers: &mut Self, set: Vec<Vec<u8>>, start: usize| {
            let next = issuers.sets.len();
            let index = *index_of.entry(set.clone()).or_insert(next);
            if index == next {
                issuers.sets.push(set);
            }
            if issuers.runs.last().is_none_or(|&(_, last)| last != index) {
                issuers.runs.push((start, index));
            }
        };
        intern(&mut issuers, alloc::vec![issuer.to_vec()], 0);
        for (index, entry) in crl.entries().enumerate() {
            if !entry.has_extensions() {
                continue;
            }
            let names = match entry
                .decode()
                .map(|entry| entry.certificate_issuer_as_read())
            {
                Some(Ok(None)) => continue,
                Some(Ok(Some(names))) => names.0,
                Some(Err(())) | None => {
                    decoded = false;
                    Vec::new()
                }
            };
            let mut set: Vec<Vec<u8>> = names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DirectoryName(name) => Some(canonical(name)),
                    _ => None,
                })
                .collect();
            set.sort();
            set.dedup();
            intern(&mut issuers, set, index);
        }
        (issuers, decoded)
    }

    /// Whether the entry at `index` belongs to the issuer `issuer`
    /// (canonical).
    pub(crate) fn lists(&self, index: usize, issuer: &[u8]) -> bool {
        let run = self.runs.partition_point(|&(start, _)| start <= index);
        run.checked_sub(1)
            .and_then(|run| self.runs.get(run))
            .and_then(|&(_, set)| self.sets.get(set))
            .is_some_and(|set| {
                set.binary_search_by(|name| name.as_slice().cmp(issuer))
                    .is_ok()
            })
    }
}

impl StoredCrl {
    pub(crate) fn new(crl: CertificateRevocationList) -> Self {
        let issuer = canonical(crl.issuer());
        let idp = crl.issuing_distribution_point_as_read();
        let kind = if crl.extensions().get(&DeltaCrlIndicator::OID).is_some() {
            CrlKind::Delta(CrlInteger::of(&crl, &DeltaCrlIndicator::OID))
        } else {
            CrlKind::Complete
        };
        let indirect = idp
            .as_ref()
            .is_ok_and(|idp| idp.as_ref().is_some_and(|idp| idp.indirect_crl));
        let (entry_issuers, issuers_decoded) = if indirect {
            let (issuers, decoded) = EntryIssuers::new(&crl, &issuer);
            (Some(issuers), decoded)
        } else {
            (None, true)
        };
        let unknown_critical =
            crl.has_unhandled_critical_extension() || crl.has_unhandled_critical_entry_extension();
        Self {
            number: CrlInteger::of(&crl, &CrlNumber::OID),
            kind,
            idp,
            akid: crl.authority_key_identifier_as_read(),
            freshest: crl.extensions().get(&FreshestCrl::OID).is_some(),
            unknown_critical,
            unhandled_critical: unknown_critical || !issuers_decoded,
            entry_issuers,
            issuer,
            crl,
            found: Found::default(),
        }
    }
}

/// A certificate in the store, with its subject's canonical name kept for
/// lookups.
#[derive(Clone, Debug)]
pub(crate) struct Anchor {
    pub(crate) certificate: Certificate,
    pub(crate) subject: Vec<u8>,
    pub(crate) trust: Option<TrustSettings>,
    /// Where the store found it, which says when it may be used.
    pub(crate) placed: Placed,
}

/// The trust settings a `TRUSTED CERTIFICATE` block carries after its
/// certificate, as `openssl x509 -trustout -addtrust -addreject` writes
/// them: a SEQUENCE holding the uses the certificate is trusted for (a
/// SEQUENCE OF OBJECT IDENTIFIER), then the uses it is rejected for (`[0]`
/// holding object identifiers), then an alias and other fields oxi-ssl does
/// not read. The layout comes from `openssl asn1parse` of the oracle's
/// output (docs/research/x509-oracle.md).
/// [`Certificate::from_pem_all_trusted`] reads them with their
/// certificates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustSettings {
    trust: Vec<ObjectIdentifier>,
    reject: Vec<ObjectIdentifier>,
}

impl TrustSettings {
    /// The settings in `der`, or `None` when it lists no trusted or
    /// rejected use (an alias alone is not a trust setting).
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when `der` is not one such SEQUENCE.
    pub fn from_der(der: &[u8]) -> Result<Option<Self>, Error> {
        if der.is_empty() {
            return Ok(None);
        }
        let mut outer = Reader::new(der);
        let mut fields = outer.read_sequence()?;
        outer.finish()?;
        let mut settings = Self::default();
        if let Some(mut list) = fields.read_optional_constructed(Tag::SEQUENCE)? {
            while !list.is_empty() {
                settings.trust.push(list.read()?);
            }
        }
        if let Some(mut list) = fields.read_optional_constructed(Tag::context_constructed(0))? {
            while !list.is_empty() {
                settings.reject.push(list.read()?);
            }
        }
        Ok((!settings.trust.is_empty() || !settings.reject.is_empty()).then_some(settings))
    }

    /// The uses the certificate is trusted for, as listed.
    pub fn trusted(&self) -> &[ObjectIdentifier] {
        &self.trust
    }

    /// The uses the certificate is rejected for, as listed.
    pub fn rejected(&self) -> &[ObjectIdentifier] {
        &self.reject
    }

    /// What the settings say for `usage`, as a chain's trust anchor reads
    /// them: rejected when they reject it or anyExtendedKeyUsage, trusted
    /// when they trust it or anyExtendedKeyUsage, rejected when they trust
    /// other uses only, and silent otherwise (openssl-verification-options(1),
    /// "Trust Anchors").
    pub fn verdict(&self, usage: &ObjectIdentifier) -> Option<bool> {
        let names = |list: &[ObjectIdentifier]| {
            list.iter()
                .any(|oid| oid == usage || *oid == crate::ExtendedKeyUsage::ANY)
        };
        if names(&self.reject) {
            Some(false)
        } else if self.trust.is_empty() {
            None
        } else {
            Some(names(&self.trust))
        }
    }
}

/// The trusted certificates a path may end in.
///
/// A certificate with no trust settings is trusted for every purpose, and
/// ends a path when it is self-signed, or, with
/// [`VerifyOptions::partial_chain`](crate::VerifyOptions::partial_chain),
/// whatever it is. A `TRUSTED CERTIFICATE` block's trust settings are kept
/// and applied as OpenSSL applies them: a store certificate above the
/// target that the settings trust for the purpose ends a path even when it
/// is not self-signed, and one they reject, or that they trust for other
/// purposes only, ends it with [`VerifyErrorKind::CertRejected`](crate::VerifyErrorKind::CertRejected).
///
/// ```
/// use oxi_ssl_x509::{Certificate, TrustStore};
///
/// let bundle = std::fs::read("/etc/ssl/certs/ca-certificates.crt").unwrap_or_default();
/// let mut store = TrustStore::new();
/// let added = store.add_pem(&bundle)?;
/// assert_eq!(added, store.len());
/// # Ok::<(), oxi_ssl_x509::Error>(())
/// ```
#[derive(Clone, Debug, Default)]
pub struct TrustStore {
    /// Every certificate, misfiled ones included, in the order added.
    anchors: Vec<Anchor>,
    crls: Vec<StoredCrl>,
    /// The SHA-256 of each certificate's DER, with its place in `anchors`,
    /// so a store of many finds a repeat in logarithmic time.
    held: BTreeMap<[u8; 32], usize>,
    /// How many certificates a lookup of their names finds: those
    /// [`TrustStore::certificates`] gives.
    named: usize,
    /// The SHA-256 of each CRL's DER, with its place in `crls`.
    crl_places: BTreeMap<[u8; 32], usize>,
    /// Whether a CRL came from a hashed directory only.
    filed_crls: bool,
    /// Whether a certificate came from a hashed directory.
    filed_certificates: bool,
    /// For each name hash, the places in `anchors` and in `crls` of what
    /// the hashed directory's files of that hash held, in the order read.
    filed: BTreeMap<u32, (Vec<usize>, Vec<usize>)>,
    /// The issuer name hashes of the hashed directory's CRL files that did
    /// not read: no CRL is used for those issuers, since the one that did
    /// not read might revoke.
    unreadable_crls: BTreeSet<u32>,
}

/// One of a name hash's files in a hashed directory: whether it holds
/// CRLs, its number, and its contents.
type HashedFile<'f> = (bool, u32, &'f [u8]);

/// The digest a store files DER under.
fn held_digest(der: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(der);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

impl TrustStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a certificate. A certificate already in the store, byte for
    /// byte, is not added twice. Returns whether it was added.
    pub fn add(&mut self, certificate: Certificate) -> bool {
        self.add_placed(certificate, None, Place::Stored)
    }

    /// Adds a certificate found in `place`, and returns whether a lookup
    /// of its name finds it now and did not before. A certificate already
    /// in the store, byte for byte, is not added twice: it keeps the trust
    /// settings it came with first, and is from then on found wherever
    /// either copy would be.
    fn add_placed(
        &mut self,
        certificate: Certificate,
        trust: Option<TrustSettings>,
        place: Place,
    ) -> bool {
        let digest = held_digest(certificate.to_der());
        let index = match self.held.get(&digest) {
            Some(&index) => index,
            None => {
                let index = self.anchors.len();
                self.held.insert(digest, index);
                self.anchors.push(Anchor {
                    subject: canonical(certificate.subject()),
                    certificate,
                    trust,
                    placed: Placed::default(),
                });
                index
            }
        };
        let Some(anchor) = self.anchors.get_mut(index) else {
            return false;
        };
        let before = anchor.placed.by_name();
        if let Place::Filed(hash) = place {
            self.filed_certificates = true;
            if !anchor.placed.filed.contains(&hash) {
                self.filed.entry(hash).or_default().0.push(index);
            }
        }
        let certificate = &anchor.certificate;
        anchor
            .placed
            .add(place, || subject_hash(certificate.subject()));
        let found = !before && anchor.placed.by_name();
        self.named += usize::from(found);
        found
    }

    /// Adds every certificate of PEM text, as `-CAfile` reads a bundle,
    /// with the trust settings of each `TRUSTED CERTIFICATE` block, and
    /// every `X509 CRL` block, which `-CAfile` reads too, to the store's own
    /// CRLs ([`TrustStore::add_crl`] says when they are searched). A CRL block that
    /// does not read keeps the whole text from loading, as both oracles
    /// refuse a `-CAfile` holding one: skipping it could hide a revocation
    /// it lists.
    ///
    /// # Errors
    ///
    /// The errors of [`Certificate::from_pem_all`] and
    /// [`CertificateRevocationList::from_pem_all`], and [`Error::Der`] for
    /// trust settings that do not decode; nothing is added then.
    pub fn add_pem(&mut self, text: &[u8]) -> Result<usize, Error> {
        let blocks = Certificate::from_pem_all_trusted(text)?;
        let crls = CertificateRevocationList::from_pem_all(text)?;
        crls.into_iter().for_each(|crl| {
            self.add_found(crl, Place::Stored);
        });
        Ok(blocks
            .into_iter()
            .map(|(certificate, trust)| {
                usize::from(self.add_placed(certificate, trust, Place::Stored))
            })
            .sum())
    }

    /// Adds a CRL to check against, as `-CRLfile` gives one. A CRL already
    /// in the store, byte for byte, is not added twice. Returns whether it
    /// was added.
    ///
    /// For each certificate checked, the CRLs added here are searched first,
    /// in the order added, and of two that rank the same the first added is
    /// used; the CRLs [`TrustStore::add_pem`] and
    /// [`TrustStore::add_hashed_files`] read are searched beside them only
    /// when none of these is a candidate in scope, as `openssl verify` does.
    pub fn add_crl(&mut self, crl: CertificateRevocationList) -> bool {
        self.add_found(crl, Place::Listed)
    }

    /// Adds a CRL found in `place`. A CRL already in the store, byte for
    /// byte, is not added twice, and is from then on used wherever either
    /// copy would be.
    fn add_found(&mut self, crl: CertificateRevocationList, place: Place) -> bool {
        let digest = held_digest(crl.to_der());
        let (index, new) = match self.crl_places.get(&digest) {
            Some(&index) => (index, false),
            None => {
                self.crl_places.insert(digest, self.crls.len());
                self.crls.push(StoredCrl::new(crl));
                (self.crls.len() - 1, true)
            }
        };
        let Some(stored) = self.crls.get_mut(index) else {
            return false;
        };
        if let Place::Filed(hash) = place {
            self.filed_crls = true;
            if !stored.found.filed.contains(&hash) {
                self.filed.entry(hash).or_default().1.push(index);
            }
        }
        stored.found.add(place);
        new
    }

    /// Reads a `-CRLfile`: PEM text holding CRLs, or one DER CRL. Returns
    /// how many were added.
    ///
    /// # Errors
    ///
    /// The errors of [`CertificateRevocationList::from_pem_all`] or
    /// [`CertificateRevocationList::from_der`], and [`Error::MissingPemBlock`]
    /// for PEM text with no CRL block.
    pub fn add_crl_file_contents(&mut self, contents: &[u8]) -> Result<usize, Error> {
        let crls = if contents.windows(11).any(|window| window == b"-----BEGIN ") {
            let crls = CertificateRevocationList::from_pem_all(contents)?;
            if crls.is_empty() {
                return Err(Error::MissingPemBlock);
            }
            crls
        } else {
            alloc::vec![CertificateRevocationList::from_der(contents)?]
        };
        Ok(crls
            .into_iter()
            .map(|crl| usize::from(self.add_crl(crl)))
            .sum())
    }

    /// The CRLs, in the order added.
    pub fn crls(&self) -> impl Iterator<Item = &CertificateRevocationList> {
        self.crls.iter().map(|stored| &stored.crl)
    }

    pub(crate) fn stored_crls(&self) -> &[StoredCrl] {
        &self.crls
    }

    /// The name hash a lookup of `issuer`'s CRLs in the store opens the
    /// hashed directory's files of, or `None` when no CRL came from such a
    /// file.
    pub(crate) fn lookup_hash(&self, issuer: &crate::Name) -> Option<u32> {
        self.filed_crls.then(|| subject_hash(issuer))
    }

    /// The name hash a lookup of the certificates named `name` (canonical)
    /// opens the hashed directory's files of, or `None` when no
    /// certificate came from such a file.
    pub(crate) fn certificate_lookup_hash(&self, name: &[u8]) -> Option<u32> {
        self.filed_certificates
            .then(|| crate::verify::names::canonical_hash(name))
    }

    /// Reads a `-CAfile`: PEM text holding certificates, or one DER
    /// certificate. Returns how many were added.
    ///
    /// # Errors
    ///
    /// The errors of [`Certificate::from_pem_all`] or
    /// [`Certificate::from_der`].
    pub fn add_ca_file_contents(&mut self, contents: &[u8]) -> Result<usize, Error> {
        if contents.windows(11).any(|window| window == b"-----BEGIN ") {
            self.add_pem(contents)
        } else {
            Ok(usize::from(self.add(Certificate::from_der(contents)?)))
        }
    }

    /// Adds the certificates and CRLs of a hashed directory's files, given
    /// as `(file name, contents)` pairs, the way `-CApath` finds them: a
    /// file named `HHHHHHHH.D` (eight lowercase hexadecimal digits, a dot,
    /// and a decimal number without leading zeros, as `openssl rehash`
    /// names links) is read as PEM for certificates, and a file named
    /// `HHHHHHHH.rD` for CRLs. For each hash and kind the numbers are tried
    /// from 0 up and the first missing one ends the run, so `H.0` and `H.2`
    /// without `H.1` give only `H.0`. Other files, and certificate files
    /// that do not read, are skipped.
    ///
    /// Every certificate and CRL of a file is kept, whatever its subject or
    /// issuer, as both oracles keep what a file they open holds. A
    /// certificate whose subject's name hash is `HHHHHHHH` is found by a
    /// lookup of its name; one filed under another hash only once a lookup
    /// of a name with that hash has opened its file, as
    /// [`Lookups`] records. A CRL is used only once its file would be
    /// opened: when the store is searched for the CRLs of a certificate
    /// whose issuer has the hash `HHHHHHHH`, or of one checked below it, as
    /// both oracles open those files only when they look in the store for
    /// such an issuer's CRLs (the CRLs [`TrustStore::add_crl`] gives having
    /// none in scope), from the target up, and never for a distribution
    /// point's cRLIssuer. A CRL file that does not read is never skipped:
    /// when the store is searched for an issuer with its hash, no CRL is
    /// used, and the certificate's revocation check fails with
    /// [`VerifyErrorKind::UnableToGetCrl`](crate::VerifyErrorKind::UnableToGetCrl),
    /// since that file's CRL might be the one that revokes. Returns how
    /// many certificates a lookup of their names now finds that it did not
    /// before.
    pub fn add_hashed_files<'f>(
        &mut self,
        files: impl IntoIterator<Item = (&'f str, &'f [u8])>,
    ) -> usize {
        let mut by_hash: BTreeMap<u32, Vec<HashedFile<'_>>> = BTreeMap::new();
        for (name, contents) in files {
            if let Some((hash, crl, number)) = parse_hashed_name(name) {
                by_hash
                    .entry(hash)
                    .or_default()
                    .push((crl, number, contents));
            }
        }
        by_hash
            .into_iter()
            .map(|(hash, files)| self.add_hash_files(hash, files))
            .sum()
    }

    /// Adds the files of one name hash as [`TrustStore::add_hashed_files`]
    /// reads them.
    fn add_hash_files(&mut self, hash: u32, mut files: Vec<HashedFile<'_>>) -> usize {
        files.sort_by_key(|&(crl, number, _)| (crl, number));
        let mut added = 0;
        let mut expected = (false, 0u32);
        for (crl, number, contents) in files {
            if expected.0 != crl {
                expected = (crl, 0);
            }
            if number != expected.1 {
                continue;
            }
            expected.1 = expected.1.saturating_add(1);
            if crl {
                match CertificateRevocationList::from_pem_all(contents) {
                    Ok(lists) => {
                        for list in lists {
                            self.add_found(list, Place::Filed(hash));
                        }
                    }
                    Err(_) => {
                        self.unreadable_crls.insert(hash);
                    }
                }
                continue;
            }
            let Ok(blocks) = Certificate::from_pem_all_trusted(contents) else {
                continue;
            };
            for (certificate, trust) in blocks {
                added += usize::from(self.add_placed(certificate, trust, Place::Filed(hash)));
            }
        }
        added
    }

    /// The certificates the hashed directory's files of `hash` held, whose
    /// subjects have other hashes included, in the order read.
    pub fn filed_certificates(&self, hash: u32) -> impl Iterator<Item = &Certificate> {
        self.filed
            .get(&hash)
            .into_iter()
            .flat_map(|(anchors, _)| anchors)
            .filter_map(|&index| self.anchors.get(index))
            .map(|anchor| &anchor.certificate)
    }

    /// The CRLs the hashed directory's files of `hash` held, whatever their
    /// issuers, in the order read.
    pub fn filed_crls(&self, hash: u32) -> impl Iterator<Item = &CertificateRevocationList> {
        self.filed
            .get(&hash)
            .into_iter()
            .flat_map(|(_, crls)| crls)
            .filter_map(|&index| self.crls.get(index))
            .map(|stored| &stored.crl)
    }

    /// Reads a `-CAfile` from disk, up to 16 MiB.
    ///
    /// # Errors
    ///
    /// The file's I/O error; [`std::io::ErrorKind::FileTooLarge`] for a
    /// file longer than 16 MiB, such as a link to `/dev/zero`, which is
    /// read no further; or [`std::io::ErrorKind::InvalidData`] carrying the
    /// [`Error`] when it does not read as certificates.
    #[cfg(feature = "std")]
    pub fn add_ca_file(&mut self, path: impl AsRef<std::path::Path>) -> std::io::Result<usize> {
        let contents = read_file(path.as_ref())?;
        self.add_ca_file_contents(&contents)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
    }

    /// Reads a `-CApath` directory from disk, as
    /// [`TrustStore::add_hashed_files`] describes.
    ///
    /// # Errors
    ///
    /// The I/O error of listing the directory, and
    /// [`std::io::ErrorKind::InvalidData`] when a CRL file does not read or
    /// cannot be opened; the rest is added all the same, and that file's
    /// issuer gets no CRL, as [`TrustStore::add_hashed_files`] says. A
    /// certificate file that cannot be opened is skipped.
    #[cfg(feature = "std")]
    pub fn add_ca_path(&mut self, dir: impl AsRef<std::path::Path>) -> std::io::Result<usize> {
        let directory = HashedDirectory::list(dir)?;
        let mut added = 0;
        let mut unreadable = None;
        for hash in directory.hashes() {
            match self.add_hashed_directory(&directory, hash) {
                Ok(count) => added += count,
                Err(error) => unreadable = Some(error),
            }
        }
        unreadable.map_or(Ok(added), Err)
    }

    /// Reads the files of `directory` named for `hash`, as
    /// [`TrustStore::add_ca_path`] reads every hash's: a caller that looks
    /// up hashes one at a time reads each one's files once, and a file of a
    /// hash never looked up, readable or not, changes nothing, as in both
    /// oracles. Returns how many certificates a lookup of their names now
    /// finds that it did not before.
    ///
    /// # Errors
    ///
    /// [`std::io::ErrorKind::InvalidData`] when a CRL file of `hash` does
    /// not read or cannot be opened; the rest is added all the same.
    #[cfg(feature = "std")]
    pub fn add_hashed_directory(
        &mut self,
        directory: &HashedDirectory,
        hash: u32,
    ) -> std::io::Result<usize> {
        let mut read = Vec::new();
        let mut unopened = false;
        for (crl, number, name) in directory.files.get(&hash).into_iter().flatten() {
            match read_file(&directory.dir.join(name)) {
                Ok(contents) => read.push((*crl, *number, contents)),
                Err(_) if *crl => unopened = true,
                Err(_) => {}
            }
        }
        let was_unreadable = self.unreadable_crls.contains(&hash);
        let added = self.add_hash_files(
            hash,
            read.iter()
                .map(|(crl, number, contents)| (*crl, *number, contents.as_slice()))
                .collect(),
        );
        if unopened {
            self.unreadable_crls.insert(hash);
        }
        if !was_unreadable && self.unreadable_crls.contains(&hash) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "a CRL file of the directory does not read",
            ));
        }
        Ok(added)
    }

    /// Whether a hashed directory's CRL file for the issuer `name` did not
    /// read, so no CRL may be used for it.
    pub(crate) fn crls_unreadable_for(&self, name: &crate::Name) -> bool {
        !self.unreadable_crls.is_empty() && self.unreadable_crls.contains(&subject_hash(name))
    }

    /// How many certificates a lookup of their names finds: those given to
    /// the store and those filed under their own subjects' name hashes.
    pub fn len(&self) -> usize {
        self.named
    }

    /// Whether the store holds no certificate a lookup of its name finds.
    pub fn is_empty(&self) -> bool {
        self.named == 0
    }

    /// The certificates a lookup of their names finds, in the order added:
    /// a certificate a hashed directory holds under another name hash is
    /// left out, as both oracles find it only once a lookup has opened its
    /// file ([`TrustStore::add_hashed_files`]).
    pub fn certificates(&self) -> impl Iterator<Item = &Certificate> {
        self.anchors
            .iter()
            .filter(|anchor| anchor.placed.by_name())
            .map(|anchor| &anchor.certificate)
    }

    /// Whether the store holds this certificate, byte for byte, where a
    /// lookup of its name finds it.
    pub fn contains(&self, certificate: &Certificate) -> bool {
        self.held
            .get(&held_digest(certificate.to_der()))
            .and_then(|&index| self.anchors.get(index))
            .is_some_and(|anchor| anchor.placed.by_name())
    }

    /// Every certificate, misfiled ones included, in the order added.
    pub(crate) fn anchors(&self) -> &[Anchor] {
        &self.anchors
    }

    /// Of the certificates at `named`, places in [`TrustStore::anchors`],
    /// those the store holds once `lookups` has opened the files it
    /// records, in the order a lookup takes them ([`Placed::order`]).
    pub(crate) fn available(&self, named: &[usize], lookups: &Lookups) -> Vec<usize> {
        let mut found: Vec<(usize, usize)> = named
            .iter()
            .filter_map(|&index| {
                let order = self.anchors.get(index)?.placed.order(lookups)?;
                Some((order, index))
            })
            .collect();
        found.sort_unstable();
        found.into_iter().map(|(_, index)| index).collect()
    }
}

/// The most bytes the store reads of one file, a `-CAfile` or a file of a
/// hashed directory: 16 MiB, past any bundle of certificates and CRLs, so
/// a file that never ends, such as a link to `/dev/zero`, is refused there
/// rather than read until memory runs out.
#[cfg(feature = "std")]
const MAX_FILE: u64 = 16 << 20;

/// The bytes of the file at `path`, when it holds at most [`MAX_FILE`].
///
/// # Errors
///
/// The error of opening or reading it, and
/// [`std::io::ErrorKind::FileTooLarge`] for one longer than [`MAX_FILE`]
/// bytes.
#[cfg(feature = "std")]
fn read_file(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut contents = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_FILE + 1)
        .read_to_end(&mut contents)?;
    if u64::try_from(contents.len()).is_ok_and(|len| len <= MAX_FILE) {
        Ok(contents)
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            "the file is longer than 16 MiB",
        ))
    }
}

/// A hashed directory (`-CApath`) listed once: the names of its files that
/// [`TrustStore::add_hashed_files`] reads, by name hash, so a store can
/// read the files of one hash at a time, as lookups need them, without
/// listing the directory again.
#[cfg(feature = "std")]
#[derive(Clone, Debug, Default)]
pub struct HashedDirectory {
    dir: std::path::PathBuf,
    /// For each name hash, its files: whether CRLs, the number, the name.
    files: BTreeMap<u32, Vec<(bool, u32, alloc::string::String)>>,
}

#[cfg(feature = "std")]
impl HashedDirectory {
    /// Lists `dir`.
    ///
    /// # Errors
    ///
    /// The I/O error of listing it.
    pub fn list(dir: impl AsRef<std::path::Path>) -> std::io::Result<Self> {
        let mut listed = Self {
            dir: dir.as_ref().to_path_buf(),
            files: BTreeMap::new(),
        };
        for entry in std::fs::read_dir(dir)? {
            let Ok(name) = entry?.file_name().into_string() else {
                continue;
            };
            if let Some((hash, crl, number)) = parse_hashed_name(&name) {
                listed
                    .files
                    .entry(hash)
                    .or_default()
                    .push((crl, number, name));
            }
        }
        Ok(listed)
    }

    /// The name hashes it holds files of, in order.
    pub fn hashes(&self) -> impl Iterator<Item = u32> + '_ {
        self.files.keys().copied()
    }
}

/// `HHHHHHHH.D` or `HHHHHHHH.rD`: the hash, whether it names CRLs, and the
/// number, written as both oracles write the names they open: the decimal
/// number without leading zeros, so `H.00` and `H.r01` are no such file.
fn parse_hashed_name(name: &str) -> Option<(u32, bool, u32)> {
    let (hash, number) = name.split_once('.')?;
    let (crl, number) = match number.strip_prefix('r') {
        Some(number) => (true, number),
        None => (false, number),
    };
    let lower_hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
    if hash.len() != 8 || !hash.bytes().all(lower_hex) {
        return None;
    }
    if number.is_empty()
        || !number.bytes().all(|c| c.is_ascii_digit())
        || (number.len() > 1 && number.starts_with('0'))
    {
        return None;
    }
    Some((
        u32::from_str_radix(hash, 16).ok()?,
        crl,
        number.parse().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::{CrlInteger, TrustSettings, parse_hashed_name};
    use crate::ExtendedKeyUsage;

    #[test]
    fn crl_numbers_order_as_signed_integers_of_any_length() {
        // Minimal two's-complement encodings, in numeric order.
        let ordered: [&[u8]; 9] = [
            &[0x80, 0x00],
            &[0xff, 0x7f],
            &[0x80],
            &[0xff],
            &[0x00],
            &[0x02],
            &[0x7f],
            &[0x00, 0x80],
            &[0x01, 0x00],
        ];
        for (i, low) in ordered.iter().enumerate() {
            for (j, high) in ordered.iter().enumerate() {
                assert_eq!(
                    CrlInteger(low.to_vec()).cmp(&CrlInteger(high.to_vec())),
                    i.cmp(&j),
                    "{low:02x?} against {high:02x?}"
                );
            }
        }
    }

    #[test]
    fn trust_settings_read_as_the_oracle_writes_them() {
        // `x509 -trustout -addtrust serverAuth -addreject clientAuth`, then
        // an alias "x".
        let der =
            crate::tests::hex("301b 300a 06082b06010505070301 a00a 06082b06010505070302 0c0178");
        let settings = TrustSettings::from_der(&der)
            .expect("reads")
            .expect("settings");
        assert_eq!(settings.trusted(), [ExtendedKeyUsage::SERVER_AUTH]);
        assert_eq!(settings.rejected(), [ExtendedKeyUsage::CLIENT_AUTH]);
        assert_eq!(settings.verdict(&ExtendedKeyUsage::SERVER_AUTH), Some(true));
        assert_eq!(
            settings.verdict(&ExtendedKeyUsage::CLIENT_AUTH),
            Some(false)
        );
        assert_eq!(settings.verdict(&ExtendedKeyUsage::ANY), Some(false));
        let alias_only = crate::tests::hex("3003 0c0178");
        assert_eq!(TrustSettings::from_der(&alias_only), Ok(None));
        assert_eq!(TrustSettings::from_der(&[]), Ok(None));
        assert!(TrustSettings::from_der(&[0x30, 0x02, 0x06]).is_err());
        let not_an_identifier = crate::tests::hex("3004 a002 0500");
        assert!(TrustSettings::from_der(&not_an_identifier).is_err());
    }

    #[test]
    fn hashed_names_are_eight_hex_digits_a_dot_and_a_number() {
        assert_eq!(
            parse_hashed_name("0f5dc4f3.0"),
            Some((0x0f5d_c4f3, false, 0))
        );
        assert_eq!(
            parse_hashed_name("0f5dc4f3.12"),
            Some((0x0f5d_c4f3, false, 12))
        );
        assert_eq!(parse_hashed_name("0F5DC4F3.0"), None);
        assert_eq!(
            parse_hashed_name("0f5dc4f3.r0"),
            Some((0x0f5d_c4f3, true, 0))
        );
        assert_eq!(
            parse_hashed_name("0f5dc4f3.r10"),
            Some((0x0f5d_c4f3, true, 10))
        );
        assert_eq!(parse_hashed_name("0f5dc4f3.00"), None);
        assert_eq!(parse_hashed_name("0f5dc4f3.01"), None);
        assert_eq!(parse_hashed_name("0f5dc4f3.r00"), None);
        assert_eq!(parse_hashed_name("0f5dc4f3.r01"), None);
        assert_eq!(parse_hashed_name("0f5dc4f3.r"), None);
        assert_eq!(parse_hashed_name("0f5dc4f3.rr0"), None);
        assert_eq!(parse_hashed_name("0f5dc4f.0"), None);
        assert_eq!(parse_hashed_name("0f5dc4f3."), None);
        assert_eq!(parse_hashed_name("root.pem"), None);
    }

    /// A `-CAfile` past 16 MiB is refused and read no further, and a
    /// hashed directory's certificate file past it adds nothing, as a long
    /// file of zeros adds nothing in 4.1.1; on Unix a link to `/dev/zero`
    /// among the files ends too. A file of exactly 16 MiB still reads.
    #[cfg(feature = "std")]
    #[test]
    fn files_past_16_mib_are_refused() {
        use super::{MAX_FILE, TrustStore};
        use crate::Certificate;
        use crate::verify::names::subject_hash;

        let pem = std::fs::read("../../rust/app-cases/files/verify/root.pem").expect("fixture");
        let root = Certificate::from_pem(&pem).expect("root");
        let entry = alloc::format!("{:08x}.0", subject_hash(root.subject()));
        let padded = |len: u64| {
            let mut text = pem.clone();
            text.resize(usize::try_from(len).expect("fits"), b'\n');
            text
        };
        // The folder goes when the test ends, failing or not.
        struct Folder(std::path::PathBuf);
        impl Drop for Folder {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = Folder(
            std::env::temp_dir().join(alloc::format!("oxi-ssl-x509-store-{}", std::process::id())),
        );
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).expect("folder");
        let exact = dir.0.join("exact.pem");
        std::fs::write(&exact, padded(MAX_FILE)).expect("written");
        assert_eq!(TrustStore::new().add_ca_file(&exact).ok(), Some(1));
        let hashed = dir.0.join("hashed");
        std::fs::create_dir_all(&hashed).expect("folder");
        std::fs::write(hashed.join(&entry), padded(MAX_FILE + 1)).expect("written");
        let refused = TrustStore::new().add_ca_file(hashed.join(&entry));
        assert_eq!(
            refused.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::FileTooLarge)
        );
        assert_eq!(TrustStore::new().add_ca_path(&hashed).ok(), Some(0));
        #[cfg(unix)]
        {
            let linked = dir.0.join("linked");
            std::fs::create_dir_all(&linked).expect("folder");
            std::os::unix::fs::symlink("/dev/zero", linked.join(&entry)).expect("link");
            let listed = super::HashedDirectory::list(&linked).expect("listed");
            let added =
                TrustStore::new().add_hashed_directory(&listed, subject_hash(root.subject()));
            assert_eq!(added.ok(), Some(0));
        }
    }
}
