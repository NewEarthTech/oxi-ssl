//! Trust stores: the certificates a path may end in, and the CRLs
//! revocation checking reads, from a PEM bundle (`-CAfile`), a hashed
//! directory (`-CApath`) or CRL files (`-CRLfile`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cmp::Ordering;

use oxi_ssl_asn1::{Integer, ObjectIdentifier, Reader, Tag};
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

/// Where a CRL was added from.
#[derive(Clone, Copy)]
enum Place {
    Listed,
    Stored,
    Filed(u32),
}

impl Found {
    /// Whether the store holds the CRL once lookups of these name hashes
    /// have opened their files.
    pub(crate) fn in_store(&self, looked_up: &[u32]) -> bool {
        self.stored || looked_up.iter().any(|hash| self.filed.contains(hash))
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
    /// The INTEGER of `crl`'s extension `oid`, or `None` without one or
    /// when its value is no INTEGER.
    fn of(crl: &CertificateRevocationList, oid: &ObjectIdentifier) -> Option<Self> {
        let extension = crl.extensions().get(oid)?;
        let mut reader = Reader::new(extension.value());
        let integer: Integer<'_> = reader.read().ok()?;
        reader.finish().ok()?;
        Some(Self(integer.as_bytes().to_vec()))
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
    fn new(crl: CertificateRevocationList) -> Self {
        let issuer = canonical(crl.issuer());
        let idp = crl.issuing_distribution_point().map_err(|_| ());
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
    anchors: Vec<Anchor>,
    crls: Vec<StoredCrl>,
    /// The SHA-256 of each certificate's DER, so a store of many finds a
    /// repeat in logarithmic time.
    held: BTreeSet<[u8; 32]>,
    /// The SHA-256 of each CRL's DER, with its place in `crls`.
    crl_places: BTreeMap<[u8; 32], usize>,
    /// Whether a CRL came from a hashed directory only.
    filed_crls: bool,
    /// The issuer name hashes of the hashed directory's CRL files that did
    /// not read: no CRL is used for those issuers, since the one that did
    /// not read might revoke.
    unreadable_crls: BTreeSet<u32>,
}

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
        self.add_trusted(certificate, None)
    }

    fn add_trusted(&mut self, certificate: Certificate, trust: Option<TrustSettings>) -> bool {
        if !self.held.insert(held_digest(certificate.to_der())) {
            return false;
        }
        let subject = canonical(certificate.subject());
        self.anchors.push(Anchor {
            certificate,
            subject,
            trust,
        });
        true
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
            .map(|(certificate, trust)| usize::from(self.add_trusted(certificate, trust)))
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
        self.filed_crls |= matches!(place, Place::Filed(_));
        if let Some(stored) = self
            .crl_places
            .get(&digest)
            .and_then(|&place| self.crls.get_mut(place))
        {
            stored.found.add(place);
            return false;
        }
        let mut stored = StoredCrl::new(crl);
        stored.found.add(place);
        self.crl_places.insert(digest, self.crls.len());
        self.crls.push(stored);
        true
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
    /// names links) is read as PEM, and of its certificates those whose
    /// [`subject_hash`] is `HHHHHHHH` are added; a file named `HHHHHHHH.rD`
    /// is read the same way for CRLs. For each hash and kind the numbers are
    /// tried from 0 up and the first missing one ends the run, so `H.0` and
    /// `H.2` without `H.1` give only `H.0`. Other files, and certificate
    /// files that do not read, are skipped.
    ///
    /// Every CRL of a CRL file is kept, whatever its issuer, but it is used
    /// only once the file would be opened: when the store is searched for
    /// the CRLs of a certificate whose issuer has the hash `HHHHHHHH`, or of
    /// one checked below it, as both oracles open those files only when
    /// they look in the store for such an issuer's CRLs (the CRLs
    /// [`TrustStore::add_crl`] gives having none in scope), from the target
    /// up, and never for a distribution point's cRLIssuer. A CRL file that
    /// does not read is never skipped: when the store is searched for an
    /// issuer with its hash, no CRL is used, and the certificate's
    /// revocation check fails with
    /// [`VerifyErrorKind::UnableToGetCrl`](crate::VerifyErrorKind::UnableToGetCrl),
    /// since that file's CRL might be the one that revokes. Returns how
    /// many certificates were added.
    pub fn add_hashed_files<'f>(
        &mut self,
        files: impl IntoIterator<Item = (&'f str, &'f [u8])>,
    ) -> usize {
        let mut named: Vec<(u32, bool, u32, &[u8])> = files
            .into_iter()
            .filter_map(|(name, contents)| {
                let (hash, crl, number) = parse_hashed_name(name)?;
                Some((hash, crl, number, contents))
            })
            .collect();
        named.sort_by_key(|&(hash, crl, number, _)| (crl, hash, number));
        let mut added = 0;
        let mut expected = (None, 0u32);
        for (hash, crl, number, contents) in named {
            if expected.0 != Some((hash, crl)) {
                expected = (Some((hash, crl)), 0);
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
                if subject_hash(certificate.subject()) == hash
                    && self.add_trusted(certificate, trust)
                {
                    added += 1;
                }
            }
        }
        added
    }

    /// Reads a `-CAfile` from disk.
    ///
    /// # Errors
    ///
    /// The file's I/O error, or [`std::io::ErrorKind::InvalidData`] carrying
    /// the [`Error`] when it does not read as certificates.
    #[cfg(feature = "std")]
    pub fn add_ca_file(&mut self, path: impl AsRef<std::path::Path>) -> std::io::Result<usize> {
        let contents = std::fs::read(path)?;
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
        self.add_ca_path_files(dir.as_ref(), |_| true)
    }

    /// Reads the files of a `-CApath` directory whose names carry one of
    /// `hashes`, as [`TrustStore::add_ca_path`] reads them all: both
    /// oracles open a hashed directory's files only for the name hashes
    /// they look up, so a file of another hash, readable or not, changes
    /// nothing.
    ///
    /// # Errors
    ///
    /// As for [`TrustStore::add_ca_path`], for the files of `hashes`.
    #[cfg(feature = "std")]
    pub fn add_ca_path_hashes(
        &mut self,
        dir: impl AsRef<std::path::Path>,
        hashes: &BTreeSet<u32>,
    ) -> std::io::Result<usize> {
        self.add_ca_path_files(dir.as_ref(), |hash| hashes.contains(&hash))
    }

    #[cfg(feature = "std")]
    fn add_ca_path_files(
        &mut self,
        dir: &std::path::Path,
        wanted: impl Fn(u32) -> bool,
    ) -> std::io::Result<usize> {
        let mut files = Vec::new();
        let mut unopened = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let Some((hash, crl, _)) = parse_hashed_name(&name).filter(|&(hash, ..)| wanted(hash))
            else {
                continue;
            };
            match std::fs::read(entry.path()) {
                Ok(contents) => files.push((name, contents)),
                Err(_) if crl => unopened.push(hash),
                Err(_) => {}
            }
        }
        let unreadable = self.unreadable_crls.len();
        let added = self.add_hashed_files(
            files
                .iter()
                .map(|(name, contents)| (name.as_str(), contents.as_slice())),
        );
        self.unreadable_crls.extend(unopened);
        if self.unreadable_crls.len() > unreadable {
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

    /// How many certificates the store holds.
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// The certificates, in the order added.
    pub fn certificates(&self) -> impl Iterator<Item = &Certificate> {
        self.anchors.iter().map(|anchor| &anchor.certificate)
    }

    /// Whether the store holds this certificate, byte for byte.
    pub fn contains(&self, certificate: &Certificate) -> bool {
        self.held.contains(&held_digest(certificate.to_der()))
    }

    pub(crate) fn anchors(&self) -> &[Anchor] {
        &self.anchors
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
}
