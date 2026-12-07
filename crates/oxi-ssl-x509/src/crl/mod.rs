//! Certificate revocation lists (RFC 5280 section 5): parse one and write
//! it back byte for byte, check its signature, and build and sign new
//! ones.
//!
//! A CRL keeps its revoked certificates as the DER it read and decodes each
//! entry when asked, so a CRL of a million entries costs its DER and no
//! more; every entry is checked once, when the CRL is read.

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use oxi_ssl_asn1::{DateTime, Integer, Reader, Tag, Writer};
use oxi_ssl_pkcs::{PrivateKey, PublicKey};
use oxi_ssl_rand::Rng;

use crate::Randomness;
use crate::signed::{Envelope, assemble, encode_element, first_pem_block, read_sequence_element};
use crate::{
    AuthorityKeyIdentifier, Certificate, Error, Extension, ExtensionValue, Extensions, Name,
    SerialNumber, SignatureAlgorithm, Time,
};

mod views;

pub use views::{
    CertificateIssuer, CrlDistributionPoints, CrlNumber, CrlReason, CrlScope, DeltaCrlIndicator,
    DistributionPoint, DistributionPointName, FreshestCrl, InvalidityDate,
    IssuingDistributionPoint, ReasonFlags,
};

/// The PEM label RFC 7468 section 6 gives a CRL.
pub const CRL_PEM_LABEL: &str = "X509 CRL";

/// The version of a CRL (RFC 5280 section 5.1.2.1).
///
/// RFC 5280 leaves the version field out of a v1 CRL, puts 1 in a v2 one,
/// and allows extensions in v2 only; the builder writes CRLs that way.
/// Both oracles read the field without judging it and use the CRL all the
/// same, whatever number it holds and whatever version carries extensions,
/// so the reader does too: a CRL it refused would be skipped where the
/// oracles use it, which could hide a revocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CrlVersion {
    /// v1: the version field is absent, or written out as 0.
    V1,
    /// v2: the version field holds 1, or any other number but 0.
    V2,
}

/// The CRL extensions processed when critical, as OpenSSL 4.1.1 processes
/// them: a critical cRLNumber, freshestCRL or any other makes the CRL
/// unusable (docs/research/x509-oracle.md).
const HANDLED_CRITICAL: [oxi_ssl_asn1::ObjectIdentifier; 3] = [
    IssuingDistributionPoint::OID,
    DeltaCrlIndicator::OID,
    AuthorityKeyIdentifier::OID,
];

/// One revoked certificate: `SEQUENCE { userCertificate
/// CertificateSerialNumber, revocationDate Time, crlEntryExtensions
/// Extensions OPTIONAL }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedCertificate {
    serial_number: SerialNumber,
    revocation_date: Time,
    extensions: Extensions,
}

impl RevokedCertificate {
    /// The certificate with `serial_number`, revoked at `revocation_date`,
    /// with no entry extension.
    pub fn new(serial_number: SerialNumber, revocation_date: DateTime) -> Self {
        Self {
            serial_number,
            revocation_date: Time::new(revocation_date),
            extensions: Extensions::default(),
        }
    }

    /// The entry with `extensions` (a reasonCode, an invalidityDate, a
    /// certificateIssuer), in the order given.
    ///
    /// # Errors
    ///
    /// [`Error::DuplicateExtension`] when two share an identifier.
    pub fn with_extensions(mut self, extensions: Vec<Extension>) -> Result<Self, Error> {
        self.extensions = Extensions::new(extensions)?;
        Ok(self)
    }

    /// The revoked certificate's serial number.
    pub fn serial_number(&self) -> &SerialNumber {
        &self.serial_number
    }

    /// When it was revoked.
    pub fn revocation_date(&self) -> &Time {
        &self.revocation_date
    }

    /// The entry extensions, in order.
    pub fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    /// The reasonCode, or `None` without one.
    ///
    /// # Errors
    ///
    /// The errors of [`CrlReason`]'s reader.
    pub fn reason(&self) -> Result<Option<CrlReason>, Error> {
        self.extensions.find()
    }

    /// The invalidityDate, or `None` without one.
    ///
    /// # Errors
    ///
    /// The errors of [`InvalidityDate`]'s reader.
    pub fn invalidity_date(&self) -> Result<Option<InvalidityDate>, Error> {
        self.extensions.find()
    }

    /// The certificateIssuer, or `None` without one.
    ///
    /// # Errors
    ///
    /// The errors of [`CertificateIssuer`]'s reader.
    pub fn certificate_issuer(&self) -> Result<Option<CertificateIssuer>, Error> {
        self.extensions.find()
    }

    /// The certificateIssuer as both oracles read it, or `None` without
    /// one: the first BER element of its value ([`value_as_read`]); `Err`
    /// when there is none or it is no GeneralNames.
    pub(crate) fn certificate_issuer_as_read(&self) -> Result<Option<CertificateIssuer>, ()> {
        match self.extensions.get(&CertificateIssuer::OID) {
            None => Ok(None),
            Some(extension) => match value_as_read(extension, GENERAL_NAMES_IMPLICIT) {
                Some(Ok(issuer)) => Ok(Some(issuer)),
                Some(Err(())) | None => Err(()),
            },
        }
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut fields = reader.read_sequence()?;
        let serial_number = SerialNumber::from_integer(fields.read::<Integer<'_>>()?);
        let revocation_date = Time::decode(&mut fields)?;
        let extensions = if fields.is_empty() {
            Extensions::default()
        } else {
            Extensions::decode(&mut fields)?
        };
        fields.finish()?;
        Ok(Self {
            serial_number,
            revocation_date,
            extensions,
        })
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.element(Tag::INTEGER, self.serial_number.as_bytes());
            Time::new(self.revocation_date.date_time()).encode(w);
            if !self.extensions.is_empty() {
                self.extensions.encode(w);
            }
        });
    }
}

/// A certificate revocation list.
///
/// It owns the DER it was read from. The TBSCertList, the
/// signatureAlgorithm and the signatureValue are known by their places in
/// those bytes, so [`CertificateRevocationList::to_der`] gives back the
/// bytes read and the signature is checked over the TBSCertList as read.
///
/// ```
/// use oxi_ssl_asn1::DateTime;
/// use oxi_ssl_pkcs::PrivateKey;
/// use oxi_ssl_pkey::ed25519::SigningKey;
/// use oxi_ssl_x509::{Algorithm, AttributeValue, CertificateRevocationList, CrlBuilder, CrlNumber, Extension, Name, RevokedCertificate};
/// use oxi_ssl_x509::name::attribute;
///
/// let key = PrivateKey::from(SigningKey::from_seed(&[3; 32]));
/// let issuer = Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8("ca".into()))]);
/// let crl = CrlBuilder::new(issuer, DateTime::new(2026, 6, 1, 0, 0, 0)?)
///     .next_update(DateTime::new(2026, 7, 1, 0, 0, 0)?)
///     .revoke(RevokedCertificate::new(7u64.into(), DateTime::new(2026, 5, 1, 0, 0, 0)?))
///     .extension(Extension::from_value(false, &CrlNumber::from(1)))
///     .sign_deterministic(&key, Algorithm::for_key(key.algorithm(), None).expect("Ed25519"))?;
///
/// let read = CertificateRevocationList::from_der(crl.to_der())?;
/// read.verify_signature(&key.public_key())?;
/// assert!(read.find(&7u64.into()).is_some());
/// assert!(read.find(&8u64.into()).is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateRevocationList {
    /// The CRL as DER: as read, or, for a CRL read from BER, its DER
    /// rewriting, which the fields are read from.
    der: Vec<u8>,
    /// A CRL read from BER: the bytes as read, and the place of the
    /// TBSCertList in them, which the signature covers.
    ber: Option<(Vec<u8>, Range<usize>)>,
    envelope: Envelope,
    version: CrlVersion,
    tbs_signature_der: Vec<u8>,
    tbs_signature: SignatureAlgorithm,
    issuer: Name,
    this_update: Time,
    next_update: Option<Time>,
    /// The revokedCertificates SEQUENCE's contents, as a place in `der`.
    revoked: Range<usize>,
    revoked_count: usize,
    /// Whether an entry carries a critical extension other than
    /// certificateIssuer.
    unhandled_critical_entry: bool,
    extensions: Extensions,
}

impl CertificateRevocationList {
    /// Parses DER that holds one CRL and nothing after it.
    ///
    /// BER is read too, as both oracles read it: long-form and indefinite
    /// lengths and the other encodings X.690 lets BER choose, with
    /// constructed strings at most six deep, and a signatureValue in
    /// segments read as the octets of its segments joined, each segment's
    /// unused-bits octet included. The fields are read from the CRL's DER
    /// rewriting, the signature is checked over the TBSCertList as read,
    /// and [`CertificateRevocationList::to_der`] gives back the bytes read. A signature algorithm whose parameters
    /// break its rule (NULL with Ed25519) reads as
    /// [`SignatureAlgorithm::Unknown`], so the CRL loads, as in both
    /// oracles, and its signature never verifies: both fail it (8) when the
    /// identifiers in and outside the TBSCertList differ and verify it when
    /// they match, where oxi-ssl is the stricter.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when the input is no BER element, or breaks RFC
    /// 5280's structure, as both oracles refuse to load such a CRL; for an
    /// issuingDistributionPoint, cRLNumber or deltaCRLIndicator, the first
    /// BER element of the value is read, whatever follows it, as both
    /// oracles read it, and [`Error::Der`] or [`Error::InvalidValue`] when
    /// it is not of the extension's structure or the value holds no whole
    /// element. [`Error::InvalidValue`] for a certificateIssuer entry in a
    /// CRL that is not indirect (RFC 5280 section 5.3.3), which both
    /// oracles refuse to load, and for an authorityKeyIdentifier whose
    /// value starts with a BER element that is no AuthorityKeyIdentifier,
    /// which both oracles read as naming a key or as none, depending on the
    /// encoding; and the errors of [`Extensions`]. The version field is
    /// read as [`CrlVersion`] says, whatever it holds.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let mut whole = Reader::new(der);
        let strict = whole
            .read_element()
            .and_then(|_| whole.finish())
            .map_err(Error::Der)
            .and_then(|()| Self::parse(der.to_vec()));
        match strict {
            Err(Error::Der(err)) => Self::from_ber(der).ok_or(Error::Der(err)),
            result => result,
        }
    }

    /// The CRL `ber` holds when it is BER but not DER, read from its DER
    /// rewriting with the TBSCertList kept as read; `None` when it is not.
    ///
    /// It is read as both oracles read it. Constructed strings nest at most
    /// [`MAX_STRING_NESTING`] deep, past which neither oracle loads the
    /// CRL. A signatureValue in segments is the octets of its segments
    /// joined, each segment's unused-bits octet included, then read as one
    /// BIT STRING: both oracles verify one segment, or two whose second
    /// lacks that octet, and fail two whole segments (8). A constructed BIT
    /// STRING anywhere else, which only a name could hold, is refused.
    fn from_ber(ber: &[u8]) -> Option<Self> {
        let outer = ber_extent(ber, 0).ok()?;
        if ber.first() != Some(&0x30) || outer.total != ber.len() {
            return None;
        }
        let body = ber.get(outer.header..outer.end)?;
        let tbs_len = ber_extent(body, 0).ok()?.total;
        let signed = tbs_len.checked_add(ber_extent(body.get(tbs_len..)?, 0).ok()?.total)?;
        let signed_part = body.get(..signed)?;
        strings_nest_within(signed_part, 0, 0)?;
        let rest = body.get(signed..)?;
        let signature_len = ber_extent(rest, 0).ok()?.total;
        let signature = rest.get(..signature_len)?;
        let mut rewritten = Vec::with_capacity(ber.len().saturating_add(4));
        rewritten.extend_from_slice(&[0x30, 0x80]);
        rewritten.extend_from_slice(signed_part);
        if signature.first() == Some(&0x23) {
            let mut joined = Vec::with_capacity(signature.len());
            join_bit_string(signature, 1, &mut joined)?;
            let mut writer = Writer::new();
            writer.element(Tag::BIT_STRING, &joined);
            rewritten.extend_from_slice(&writer.into_vec());
        } else {
            rewritten.extend_from_slice(signature);
        }
        rewritten.extend_from_slice(rest.get(signature_len..)?);
        rewritten.extend_from_slice(&[0, 0]);
        let limit = rewritten.len().saturating_mul(2).saturating_add(64);
        let der = oxi_ssl_asn1::ber_to_der(&rewritten, &[], limit).ok()?;
        if der.as_slice() == ber {
            return None;
        }
        let mut crl = Self::parse(der.to_vec()).ok()?;
        crl.ber = Some((
            ber.to_vec(),
            outer.header..outer.header.checked_add(tbs_len)?,
        ));
        Some(crl)
    }

    /// Reads the first CRL in PEM text: the first `X509 CRL` block,
    /// decoded alone.
    ///
    /// # Errors
    ///
    /// [`Error::Pem`] when the block does not decode,
    /// [`Error::MissingPemBlock`] when the text holds no CRL block, and the
    /// errors of [`CertificateRevocationList::from_der`].
    pub fn from_pem(text: &[u8]) -> Result<Self, Error> {
        Self::from_der(&first_pem_block(text, &[CRL_PEM_LABEL])?)
    }

    /// Reads every `X509 CRL` block of PEM text, in order, as `-CRLfile`
    /// reads a file. Blocks with other labels are skipped.
    ///
    /// # Errors
    ///
    /// [`Error::Pem`] when the text does not decode, and the errors of
    /// [`CertificateRevocationList::from_der`] for the first block that
    /// fails.
    pub fn from_pem_all(text: &[u8]) -> Result<Vec<Self>, Error> {
        oxi_ssl_pem::decode_all(text)?
            .iter()
            .filter(|block| block.label() == CRL_PEM_LABEL)
            .map(|block| Self::from_der(block.contents()))
            .collect()
    }

    fn parse(der: Vec<u8>) -> Result<Self, Error> {
        let (envelope, mut fields) = Envelope::parse_with(&der, true)?;
        let version = match fields.peek_tag()? {
            Some(Tag::INTEGER) => match fields.read::<Integer<'_>>()?.as_bytes() {
                [0] => CrlVersion::V1,
                _ => CrlVersion::V2,
            },
            _ => CrlVersion::V1,
        };
        let tbs_signature_der = encode_element(&read_sequence_element(&mut fields)?);
        let tbs_signature =
            SignatureAlgorithm::decode_whole_lenient(fields.encapsulated(&tbs_signature_der)?)?;
        let issuer = Name::decode(&mut fields)?;
        let this_update = Time::decode(&mut fields)?;
        let next_update = match fields.peek_tag()? {
            Some(Tag::UTC_TIME | Tag::GENERALIZED_TIME) => Some(Time::decode(&mut fields)?),
            _ => None,
        };
        let mut revoked = 0..0;
        let mut revoked_count = 0;
        let mut unhandled_critical_entry = false;
        let mut certificate_issuer = false;
        if fields.peek_tag()? == Some(Tag::SEQUENCE) {
            let list = fields.read_element()?;
            let mut entries = fields.encapsulated(list.contents())?;
            while !entries.is_empty() {
                let mut fields = entries.read_sequence()?;
                fields.read::<Integer<'_>>()?;
                Time::decode(&mut fields)?;
                if !fields.is_empty() {
                    Extensions::visit(&mut fields, |oid, critical| {
                        let issuer = *oid == CertificateIssuer::OID;
                        certificate_issuer |= issuer;
                        unhandled_critical_entry |= critical && !issuer;
                    })?;
                }
                fields.finish()?;
                revoked_count += 1;
            }
            revoked = der
                .subslice_range(list.contents())
                .map(|range| range.start..range.end)
                .ok_or(Error::Der(oxi_ssl_asn1::Error::Truncated))?;
        }
        let extensions = match fields.read_optional_explicit(0)? {
            Some(mut explicit) => {
                let extensions = Extensions::decode(&mut explicit)?;
                explicit.finish()?;
                Some(extensions)
            }
            None => None,
        };
        fields.finish()?;
        let extensions = extensions.unwrap_or_default();
        let idp = structure_as_read::<IssuingDistributionPoint>(&extensions, IDP_IMPLICIT)?;
        structure_as_read::<CrlNumber>(&extensions, &[])?;
        structure_as_read::<DeltaCrlIndicator>(&extensions, &[])?;
        if let Some(extension) = extensions.get(&AuthorityKeyIdentifier::OID)
            && let Some(Err(())) = value_as_read::<AuthorityKeyIdentifier>(extension, AKID_IMPLICIT)
        {
            return Err(Error::InvalidValue);
        }
        let indirect = idp.is_some_and(|idp| idp.is_ok_and(|idp| idp.indirect_crl));
        if certificate_issuer && !indirect {
            return Err(Error::InvalidValue);
        }
        Ok(Self {
            envelope,
            version,
            tbs_signature_der,
            tbs_signature,
            issuer,
            this_update,
            next_update,
            revoked,
            revoked_count,
            unhandled_critical_entry,
            extensions,
            der,
            ber: None,
        })
    }

    /// The encoding, exactly as read or as signed: DER, or the BER read.
    pub fn to_der(&self) -> &[u8] {
        self.ber.as_ref().map_or(&self.der, |(ber, _)| ber)
    }

    /// The encoding, given up.
    pub fn into_der(self) -> Vec<u8> {
        self.ber.map_or(self.der, |(ber, _)| ber)
    }

    /// The encoding in an `X509 CRL` PEM block, as `openssl crl` writes it.
    pub fn to_pem(&self) -> String {
        let mut pem = oxi_ssl_pem::encode(CRL_PEM_LABEL, self.to_der());
        core::mem::take(&mut *pem)
    }

    /// The TBSCertList as read: the bytes the signature covers.
    pub fn tbs_der(&self) -> &[u8] {
        match &self.ber {
            Some((ber, tbs)) => ber.get(tbs.clone()).unwrap_or_default(),
            None => self.envelope.body(&self.der),
        }
    }

    /// The version.
    pub fn version(&self) -> CrlVersion {
        self.version
    }

    /// The signature field inside the TBSCertList.
    pub fn tbs_signature(&self) -> &SignatureAlgorithm {
        &self.tbs_signature
    }

    /// The issuer's name.
    pub fn issuer(&self) -> &Name {
        &self.issuer
    }

    /// thisUpdate: when the CRL was issued.
    pub fn this_update(&self) -> &Time {
        &self.this_update
    }

    /// nextUpdate: when the next CRL is due, if the CRL says.
    pub fn next_update(&self) -> Option<&Time> {
        self.next_update.as_ref()
    }

    /// How many certificates the CRL lists.
    pub fn revoked_count(&self) -> usize {
        self.revoked_count
    }

    /// The revoked certificates, in order, each decoded as it is reached.
    pub fn revoked(&self) -> impl Iterator<Item = RevokedCertificate> + '_ {
        let list = self.der.get(self.revoked.clone()).unwrap_or_default();
        let mut reader = Reader::new(list);
        core::iter::from_fn(move || {
            if reader.is_empty() {
                None
            } else {
                RevokedCertificate::decode(&mut reader).ok()
            }
        })
    }

    /// The first entry for `serial`, found in one pass over the list.
    pub fn find(&self, serial: &SerialNumber) -> Option<RevokedCertificate> {
        self.entries()
            .find(|entry| entry.serial == serial.as_bytes())
            .and_then(|entry| entry.decode())
    }

    /// Each entry's serial number and the DER of the entry, without
    /// decoding more: what a search compares.
    pub(crate) fn entries(&self) -> impl Iterator<Item = EntryRef<'_>> + '_ {
        let list = self.der.get(self.revoked.clone()).unwrap_or_default();
        let mut reader = Reader::new(list);
        core::iter::from_fn(move || {
            let element = reader.read_element().ok()?;
            let mut fields = Reader::new(element.contents());
            let serial = fields.read::<Integer<'_>>().ok()?.as_bytes();
            Some(EntryRef {
                serial,
                contents: element.contents(),
            })
        })
    }

    /// Whether an entry carries a critical extension other than
    /// certificateIssuer, which makes the CRL unusable.
    pub(crate) fn has_unhandled_critical_entry_extension(&self) -> bool {
        self.unhandled_critical_entry
    }

    /// Whether a critical CRL extension is one oxi-ssl does not process.
    pub(crate) fn has_unhandled_critical_extension(&self) -> bool {
        self.extensions
            .iter()
            .any(|extension| extension.critical() && !HANDLED_CRITICAL.contains(extension.oid()))
    }

    /// The CRL extensions, in order; empty for v1.
    pub fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    /// The cRLNumber, or `None` without one.
    ///
    /// # Errors
    ///
    /// The errors of [`CrlNumber`]'s reader.
    pub fn crl_number(&self) -> Result<Option<CrlNumber>, Error> {
        self.extensions.find()
    }

    /// The deltaCRLIndicator, which makes this a delta CRL, or `None`.
    ///
    /// # Errors
    ///
    /// The errors of [`DeltaCrlIndicator`]'s reader.
    pub fn delta_crl_indicator(&self) -> Result<Option<DeltaCrlIndicator>, Error> {
        self.extensions.find()
    }

    /// The issuingDistributionPoint, or `None` without one.
    ///
    /// # Errors
    ///
    /// The errors of [`IssuingDistributionPoint`]'s reader.
    pub fn issuing_distribution_point(&self) -> Result<Option<IssuingDistributionPoint>, Error> {
        self.extensions.find()
    }

    /// The authorityKeyIdentifier, or `None` without one.
    ///
    /// # Errors
    ///
    /// The errors of [`AuthorityKeyIdentifier`]'s reader.
    pub fn authority_key_identifier(&self) -> Result<Option<AuthorityKeyIdentifier>, Error> {
        self.extensions.find()
    }

    /// The authorityKeyIdentifier as both oracles read it: the first BER
    /// element of its value ([`value_as_read`]), or `None` without one or
    /// when the value is empty or cut short, which both oracles take for
    /// none. A CRL whose value holds an element that is no
    /// AuthorityKeyIdentifier does not read
    /// ([`CertificateRevocationList::from_der`]).
    pub(crate) fn authority_key_identifier_as_read(&self) -> Option<AuthorityKeyIdentifier> {
        self.extensions
            .get(&AuthorityKeyIdentifier::OID)
            .and_then(|extension| value_as_read(extension, AKID_IMPLICIT))
            .and_then(Result::ok)
    }

    /// The issuingDistributionPoint as both oracles read it: the first BER
    /// element of its value, whatever follows it, `Err` when that breaks
    /// RFC 5280's profile (two only* flags, a flag written FALSE, or none
    /// at all), which makes the CRL unusable. A value that holds no
    /// element of that structure keeps the CRL from loading
    /// ([`CertificateRevocationList::from_der`]).
    pub(crate) fn issuing_distribution_point_as_read(
        &self,
    ) -> Result<Option<IssuingDistributionPoint>, ()> {
        match self.extensions.get(&IssuingDistributionPoint::OID) {
            None => Ok(None),
            Some(extension) => match value_as_read(extension, IDP_IMPLICIT) {
                Some(Ok(idp)) => Ok(Some(idp)),
                _ => Err(()),
            },
        }
    }

    /// The INTEGER of the extension `oid` (a cRLNumber or a
    /// deltaCRLIndicator) as both oracles read it: the contents of the
    /// first BER element of its value rewritten as DER, whatever follows
    /// it, or `None` without one or when that is no INTEGER.
    pub(crate) fn integer_as_read(&self, oid: &oxi_ssl_asn1::ObjectIdentifier) -> Option<Vec<u8>> {
        let der = first_element_der(self.extensions.get(oid)?, &[])?.ok()?;
        let mut reader = Reader::new(&der);
        let integer: Integer<'_> = reader.read().ok()?;
        reader.finish().ok()?;
        Some(integer.as_bytes().to_vec())
    }

    /// The freshestCRL, or `None` without one.
    ///
    /// # Errors
    ///
    /// The errors of [`FreshestCrl`]'s reader.
    pub fn freshest_crl(&self) -> Result<Option<FreshestCrl>, Error> {
        self.extensions.find()
    }

    /// The signatureAlgorithm field after the TBSCertList.
    pub fn signature_algorithm(&self) -> &SignatureAlgorithm {
        self.envelope.algorithm()
    }

    /// The signatureValue's bytes.
    pub fn signature_value(&self) -> &[u8] {
        self.envelope.signature(&self.der)
    }

    /// Checks the signature with the issuer's public key, over the
    /// TBSCertList as read.
    ///
    /// # Errors
    ///
    /// The errors of [`Certificate::verify_signature`].
    pub fn verify_signature(&self, issuer_key: &PublicKey) -> Result<(), Error> {
        self.envelope.verify_over(
            self.tbs_der(),
            &self.der,
            Some(&self.tbs_signature_der),
            issuer_key,
        )
    }

    /// Checks the signature with the public key of `issuer`.
    ///
    /// # Errors
    ///
    /// The errors of [`CertificateRevocationList::verify_signature`], and
    /// [`Error::PublicKey`] when the issuer's key does not decode.
    pub fn verify_issued_by(&self, issuer: &Certificate) -> Result<(), Error> {
        self.verify_signature(&issuer.public_key()?)
    }
}

/// Where a BER element lies at the start of some input: its contents
/// start at `header` and end at `end`, and the whole element at `total`,
/// after the end-of-contents octets of an indefinite length.
struct Extent {
    header: usize,
    end: usize,
    total: usize,
}

/// Why no BER element was found at the start of some input.
#[derive(Debug, PartialEq, Eq)]
enum NoElement {
    /// The input ends before the element does: none is there to read.
    CutShort,
    /// The octets are not BER this reader takes: an identifier of more than
    /// five octets, the reserved length octet 0xFF, a length past
    /// `usize`, an indefinite length on a primitive element, or nesting
    /// past 64.
    Refused,
}

/// Where the BER element `input` starts with lies, indefinite lengths
/// included, nesting at most 64 deep. A long-form length may take up to
/// 126 octets, leading zeros included, as both oracles read it and
/// [`oxi_ssl_asn1::ber_to_der`] rewrites it.
fn ber_extent(input: &[u8], depth: usize) -> Result<Extent, NoElement> {
    let octet = |at: usize| input.get(at).copied().ok_or(NoElement::CutShort);
    if depth > 64 {
        return Err(NoElement::Refused);
    }
    let first = octet(0)?;
    let mut at = 1;
    if first & 0x1f == 0x1f {
        loop {
            let next = octet(at)?;
            at += 1;
            if next & 0x80 == 0 {
                break;
            }
            if at > 6 {
                return Err(NoElement::Refused);
            }
        }
    }
    let length = octet(at)?;
    at += 1;
    let contents = match length {
        0x80 if first & 0x20 != 0 => None,
        0..0x80 => Some(usize::from(length)),
        0x81..=0xfe => {
            let mut value = 0usize;
            for _ in 0..usize::from(length & 0x7f) {
                value = value
                    .checked_mul(256)
                    .ok_or(NoElement::Refused)?
                    .checked_add(usize::from(octet(at)?))
                    .ok_or(NoElement::Refused)?;
                at += 1;
            }
            Some(value)
        }
        _ => return Err(NoElement::Refused),
    };
    let header = at;
    let (end, total) = match contents {
        Some(contents) => {
            let total = at.checked_add(contents).ok_or(NoElement::CutShort)?;
            (total, total)
        }
        None => loop {
            let rest = input.get(at..).ok_or(NoElement::CutShort)?;
            if rest.starts_with(&[0, 0]) {
                break (at, at.checked_add(2).ok_or(NoElement::CutShort)?);
            }
            at = at
                .checked_add(ber_extent(rest, depth + 1)?.total)
                .ok_or(NoElement::CutShort)?;
        },
    };
    if total > input.len() {
        return Err(NoElement::CutShort);
    }
    Ok(Extent { header, end, total })
}

/// How deep constructed strings nest in a CRL that both oracles load: at
/// seven segments within segments neither does.
const MAX_STRING_NESTING: usize = 6;

/// Whether the BER elements `input` holds, inside `strings` constructed
/// strings and `depth` constructed elements, nest constructed strings at
/// most [`MAX_STRING_NESTING`] deep and hold no constructed BIT STRING.
fn strings_nest_within(input: &[u8], strings: usize, depth: usize) -> Option<()> {
    if depth > 64 {
        return None;
    }
    let mut rest = input;
    while !rest.is_empty() {
        let extent = ber_extent(rest, 0).ok()?;
        let tag = *rest.first()?;
        if tag & 0x20 != 0 {
            let string = tag & 0xc0 == 0 && is_string(tag & 0x1f);
            if tag == 0x23 || (string && strings >= MAX_STRING_NESTING) {
                return None;
            }
            strings_nest_within(
                rest.get(extent.header..extent.end)?,
                if string { strings + 1 } else { 0 },
                depth + 1,
            )?;
        }
        rest = rest.get(extent.total..)?;
    }
    Some(())
}

/// Whether a universal tag number is that of a type whose BER encoding may
/// be in segments: OCTET STRING, ObjectDescriptor, the character strings,
/// UTCTime and GeneralizedTime (X.690 8.7 and 8.23).
const fn is_string(number: u8) -> bool {
    matches!(number, 4 | 7 | 12 | 18..=28 | 30)
}

/// Appends to `joined` the octets of the BIT STRING `input` starts with,
/// the `layer`th constructed string from the outside, as both oracles read
/// one in segments: the contents of every primitive segment, its
/// unused-bits octet included, in order. `None` for a segment that is not
/// a BIT STRING, or nesting past [`MAX_STRING_NESTING`].
fn join_bit_string(input: &[u8], layer: usize, joined: &mut Vec<u8>) -> Option<()> {
    let extent = ber_extent(input, 0).ok()?;
    let contents = input.get(extent.header..extent.end)?;
    match input.first()? {
        0x03 => joined.extend_from_slice(contents),
        0x23 if layer <= MAX_STRING_NESTING => {
            let mut rest = contents;
            while !rest.is_empty() {
                let segment = ber_extent(rest, 0).ok()?.total;
                join_bit_string(rest.get(..segment)?, layer + 1, joined)?;
                rest = rest.get(segment..)?;
            }
        }
        _ => return None,
    }
    Some(())
}

/// The context-specific tags of an AuthorityKeyIdentifier's components that
/// stand for a string type: `keyIdentifier [0] IMPLICIT OCTET STRING`.
const AKID_IMPLICIT: &[(u32, Tag)] = &[(0, Tag::OCTET_STRING)];

/// The context-specific tags of a GeneralName that stand for a string type
/// (RFC 5280 section 4.2.1.6): rfc822Name, dNSName and
/// uniformResourceIdentifier (IA5String) and iPAddress (OCTET STRING).
const GENERAL_NAMES_IMPLICIT: &[(u32, Tag)] = &[
    (1, Tag::IA5_STRING),
    (2, Tag::IA5_STRING),
    (6, Tag::IA5_STRING),
    (7, Tag::OCTET_STRING),
];

/// The context-specific tags of an IssuingDistributionPoint's components
/// that stand for a universal type (RFC 5280 section 5.2.5): the four
/// BOOLEAN flags and onlySomeReasons, a BIT STRING.
const IDP_IMPLICIT: &[(u32, Tag)] = &[
    (1, Tag::BOOLEAN),
    (2, Tag::BOOLEAN),
    (3, Tag::BIT_STRING),
    (4, Tag::BOOLEAN),
    (5, Tag::BOOLEAN),
];

/// The first BER element of `extension`'s extnValue, rewritten as DER
/// ([`oxi_ssl_asn1::ber_to_der`], with `implicit` its context-specific
/// tags that stand for a universal type), as both oracles read a value:
/// whatever follows that element is ignored. `None` when the value starts
/// with no whole element, being empty or cut short; `Some(Err)` when the
/// element is BER this reader does not take.
fn first_element_der(
    extension: &Extension,
    implicit: &[(u32, Tag)],
) -> Option<Result<Vec<u8>, ()>> {
    let value = extension.value();
    let first = match ber_extent(value, 0) {
        Ok(extent) => value.get(..extent.total)?,
        Err(NoElement::CutShort) => return None,
        Err(NoElement::Refused) => return Some(Err(())),
    };
    let limit = first.len().saturating_mul(2).saturating_add(64);
    Some(
        oxi_ssl_asn1::ber_to_der(first, implicit, limit)
            .map(|der| der.to_vec())
            .map_err(|_| ()),
    )
}

/// `der`, one DER element, read as `T`.
fn decode_whole<T: ExtensionValue>(der: &[u8]) -> Result<T, Error> {
    let mut reader = Reader::new(der);
    let read = T::decode(&mut reader)?;
    reader.finish()?;
    Ok(read)
}

/// The value of `extension`, of kind `T`, as both oracles read it: the
/// first BER element of its extnValue ([`first_element_der`]), whatever
/// follows it. `None` when the value starts with no whole element, being
/// empty or cut short; `Some(Err)` when that element does not read as `T`,
/// which both oracles may read otherwise.
pub(crate) fn value_as_read<T: ExtensionValue>(
    extension: &Extension,
    implicit: &[(u32, Tag)],
) -> Option<Result<T, ()>> {
    Some(
        first_element_der(extension, implicit)?
            .and_then(|der| decode_whole::<T>(&der).map_err(|_| ())),
    )
}

/// Refuses an extension of kind `T` whose value does not start with one
/// whole BER element of `T`'s structure ([`first_element_der`]), as both
/// oracles refuse to load such a CRL, whatever follows that element. A
/// value of that structure that breaks the profile, such as a negative CRL
/// number or an IssuingDistributionPoint with two only* flags, is left for
/// revocation checking to judge. Gives the value, `None` without the
/// extension.
fn structure_as_read<T: ExtensionValue>(
    extensions: &Extensions,
    implicit: &[(u32, Tag)],
) -> Result<Option<Result<T, Error>>, Error> {
    let Some(extension) = extensions.get(&T::OID) else {
        return Ok(None);
    };
    let der = first_element_der(extension, implicit)
        .ok_or(Error::InvalidValue)?
        .map_err(|()| Error::InvalidValue)?;
    match decode_whole::<T>(&der) {
        Err(Error::Der(err)) => Err(Error::Der(err)),
        read => Ok(Some(read)),
    }
}

/// An entry as a search sees it: its serial number's INTEGER contents and
/// the entry SEQUENCE's contents.
pub(crate) struct EntryRef<'c> {
    pub(crate) serial: &'c [u8],
    contents: &'c [u8],
}

impl EntryRef<'_> {
    /// Whether the entry carries extensions: whether anything follows its
    /// serial number and revocation date.
    pub(crate) fn has_extensions(&self) -> bool {
        let mut fields = Reader::new(self.contents);
        fields.read_element().is_ok() && fields.read_element().is_ok() && !fields.is_empty()
    }

    /// The whole entry, decoded.
    pub(crate) fn decode(&self) -> Option<RevokedCertificate> {
        let mut writer = Writer::new();
        writer.element(Tag::SEQUENCE, self.contents);
        let der = writer.into_vec();
        let mut reader = Reader::new(&der);
        RevokedCertificate::decode(&mut reader).ok()
    }
}

/// Builds a TBSCertList and signs it with the issuer's private key.
///
/// The CRL is v2 when it carries a CRL or entry extension and v1
/// otherwise, as `openssl ca -gencrl` writes it. Each date is written as
/// RFC 5280 section 5.1.2.4 requires: UTCTime through 2049, GeneralizedTime
/// from 2050. With no entry the revokedCertificates field is left out
/// (section 5.1.2.6).
#[derive(Clone, Debug)]
pub struct CrlBuilder {
    issuer: Name,
    this_update: DateTime,
    next_update: Option<DateTime>,
    revoked: Vec<RevokedCertificate>,
    extensions: Vec<Extension>,
}

impl CrlBuilder {
    /// A CRL from `issuer` issued at `this_update`, listing nothing.
    pub fn new(issuer: Name, this_update: DateTime) -> Self {
        Self {
            issuer,
            this_update,
            next_update: None,
            revoked: Vec::new(),
            extensions: Vec::new(),
        }
    }

    /// Sets nextUpdate, which RFC 5280 section 5.1.2.5 asks every CRL to
    /// carry.
    pub fn next_update(mut self, next_update: DateTime) -> Self {
        self.next_update = Some(next_update);
        self
    }

    /// Lists a revoked certificate after the ones listed before.
    pub fn revoke(mut self, entry: RevokedCertificate) -> Self {
        self.revoked.push(entry);
        self
    }

    /// Adds a CRL extension after the ones added before.
    pub fn extension(mut self, extension: Extension) -> Self {
        self.extensions.push(extension);
        self
    }

    /// The TBSCertList DER that would be signed under `algorithm`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] for an empty issuer (RFC 5280 section
    /// 5.1.2.3), [`Error::DuplicateExtension`] when two CRL extensions
    /// share an identifier, and the error of the extension's view when a
    /// known CRL or entry extension holds a value its reader refuses.
    pub fn tbs_der(&self, algorithm: &SignatureAlgorithm) -> Result<Vec<u8>, Error> {
        if self.issuer.is_empty() {
            return Err(Error::InvalidValue);
        }
        let extensions = Extensions::new(self.extensions.clone())?;
        for extension in extensions.iter().chain(
            self.revoked
                .iter()
                .flat_map(|entry| entry.extensions.iter()),
        ) {
            crate::views::check_known(extension)?;
        }
        let v2 = !extensions.is_empty()
            || self
                .revoked
                .iter()
                .any(|entry| !entry.extensions.is_empty());
        let mut writer = Writer::new();
        writer.sequence(|w| {
            if v2 {
                w.write(&1u64);
            }
            algorithm.encode(w);
            self.issuer.encode(w);
            Time::new(self.this_update).encode(w);
            if let Some(next_update) = self.next_update {
                Time::new(next_update).encode(w);
            }
            if !self.revoked.is_empty() {
                w.sequence(|w| self.revoked.iter().for_each(|entry| entry.encode(w)));
            }
            if !extensions.is_empty() {
                w.explicit(0, |w| extensions.encode(w));
            }
        });
        Ok(writer.into_vec())
    }

    /// Signs with fresh randomness from `rng`, as
    /// [`CertificateBuilder::sign`](crate::CertificateBuilder::sign) does.
    ///
    /// # Errors
    ///
    /// The errors of [`CrlBuilder::tbs_der`] and of
    /// [`CertificateBuilder::sign`](crate::CertificateBuilder::sign).
    pub fn sign(
        &self,
        issuer_key: &PrivateKey,
        algorithm: impl Into<SignatureAlgorithm>,
        rng: &mut dyn Rng,
    ) -> Result<CertificateRevocationList, Error> {
        self.sign_with(issuer_key, &algorithm.into(), Randomness::Drawn(rng))
    }

    /// Signs deterministically, as
    /// [`CertificateBuilder::sign_deterministic`](crate::CertificateBuilder::sign_deterministic)
    /// does.
    ///
    /// # Errors
    ///
    /// The errors of [`CrlBuilder::tbs_der`] and of
    /// [`CertificateBuilder::sign_deterministic`](crate::CertificateBuilder::sign_deterministic).
    pub fn sign_deterministic(
        &self,
        issuer_key: &PrivateKey,
        algorithm: impl Into<SignatureAlgorithm>,
    ) -> Result<CertificateRevocationList, Error> {
        self.sign_with(issuer_key, &algorithm.into(), Randomness::Deterministic)
    }

    fn sign_with(
        &self,
        issuer_key: &PrivateKey,
        algorithm: &SignatureAlgorithm,
        randomness: Randomness<'_>,
    ) -> Result<CertificateRevocationList, Error> {
        let tbs = self.tbs_der(algorithm)?;
        let signature = algorithm.sign(issuer_key, &tbs, randomness)?;
        CertificateRevocationList::parse(assemble(&tbs, algorithm, &signature)?)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use oxi_ssl_asn1::{DateTime, GeneralizedTime};
    use oxi_ssl_pkcs::PrivateKey;
    use oxi_ssl_pkey::ed25519::SigningKey;

    use super::{
        CertificateRevocationList, CrlBuilder, CrlNumber, CrlReason, CrlScope, CrlVersion,
        DeltaCrlIndicator, DistributionPoint, DistributionPointName, FreshestCrl, InvalidityDate,
        IssuingDistributionPoint, ReasonFlags, RevokedCertificate,
    };
    use crate::name::attribute;
    use crate::tests::hex;
    use crate::{
        Algorithm, AttributeValue, CertificateIssuer, Error, Extension, ExtensionValue,
        GeneralName, Name, SerialNumber,
    };

    /// `openssl ca -gencrl` 4.1.1 with an IDP (fullname, onlysomereasons
    /// keyCompromise and cACompromise, onlyuser), an AKID and a freshestCRL,
    /// revoking serial 4 for keyCompromise.
    const ORACLE: &str = "3082012f3081e2020101300506032b6570300e310c300a06035504030c03696e74170d3236303130313030303030305a170d3336303130313030303030305a30223020020104170d3236303330313030303030305a300c300a0603551d1504030a0101a0818330818030300603551d1c0101ff04263024a01ba0198617687474703a2f2f782e6578616d706c652f63612e63726c8101ff83020560301f0603551d23041830168014c11423ffdadc35a36b5474bc8c4d280536cd8feb302b0603551d2e042430223020a01ea01c861a687474703a2f2f782e6578616d706c652f64656c74612e63726c300506032b6570034100bb60d2c91029499f914ad2db79a73242a2ef48ed169c46708ef15548a079ff0dfe7a90db42ad1a59d9171af6e4132c29961fe28ccb63f41cc3eb7cabc62cc002";

    fn name(text: &str) -> Name {
        Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
    }

    fn date(year: u16, month: u8) -> DateTime {
        DateTime::new(year, month, 1, 0, 0, 0).expect("date")
    }

    fn key() -> PrivateKey {
        PrivateKey::from(SigningKey::from_seed(&[4; 32]))
    }

    fn sign(builder: &CrlBuilder) -> Result<CertificateRevocationList, Error> {
        let key = key();
        builder.sign_deterministic(
            &key,
            Algorithm::for_key(key.algorithm(), None).expect("alg"),
        )
    }

    #[test]
    fn an_oracle_crl_reads_typed_and_writes_back() {
        let der = hex(ORACLE);
        let crl = CertificateRevocationList::from_der(&der).expect("reads");
        assert_eq!(crl.to_der(), der);
        assert_eq!(crl.version(), CrlVersion::V2);
        assert_eq!(crl.issuer(), &name("int"));
        assert_eq!(crl.revoked_count(), 1);
        let entry = crl.find(&SerialNumber::from(4)).expect("listed");
        assert_eq!(entry.reason(), Ok(Some(CrlReason::KeyCompromise)));
        assert_eq!(entry.revocation_date().date_time(), date(2026, 3));
        let uri = |text: &str| DistributionPointName::FullName(vec![GeneralName::Uri(text.into())]);
        assert_eq!(
            crl.issuing_distribution_point(),
            Ok(Some(IssuingDistributionPoint {
                distribution_point: Some(uri("http://x.example/ca.crl")),
                scope: CrlScope::UserCertificates,
                only_some_reasons: Some(
                    ReasonFlags::new(ReasonFlags::KEY_COMPROMISE | ReasonFlags::CA_COMPROMISE)
                        .expect("flags")
                ),
                indirect_crl: false,
            }))
        );
        assert_eq!(
            crl.freshest_crl(),
            Ok(Some(FreshestCrl(vec![DistributionPoint {
                distribution_point: Some(uri("http://x.example/delta.crl")),
                reasons: None,
                crl_issuer: None,
            }])))
        );
        assert!(crl.authority_key_identifier().expect("akid").is_some());
        for extension in crl.extensions() {
            let mut rebuilt = Vec::new();
            if let Ok(Some(idp)) = crl.issuing_distribution_point()
                && extension.oid() == &IssuingDistributionPoint::OID
            {
                rebuilt = Extension::from_value(true, &idp).value().to_vec();
            }
            if let Ok(Some(freshest)) = crl.freshest_crl()
                && extension.oid() == &FreshestCrl::OID
            {
                rebuilt = Extension::from_value(false, &freshest).value().to_vec();
            }
            if !rebuilt.is_empty() {
                assert_eq!(rebuilt, extension.value(), "{:?}", extension.oid());
            }
        }
    }

    #[test]
    fn the_builder_writes_v1_without_extensions_and_v2_with_them() {
        let v1 = sign(
            &CrlBuilder::new(name("ca"), date(2026, 6))
                .next_update(date(2026, 7))
                .revoke(RevokedCertificate::new(9.into(), date(2026, 5))),
        )
        .expect("sign");
        assert_eq!(v1.version(), CrlVersion::V1);
        assert_eq!(v1.verify_signature(&key().public_key()), Ok(()));
        let entry = RevokedCertificate::new(9.into(), date(2026, 5))
            .with_extensions(vec![
                Extension::from_value(false, &CrlReason::Superseded),
                Extension::from_value(false, &InvalidityDate(GeneralizedTime::new(date(2026, 4)))),
            ])
            .expect("entry");
        let v2 =
            sign(&CrlBuilder::new(name("ca"), date(2026, 6)).revoke(entry.clone())).expect("sign");
        assert_eq!(v2.version(), CrlVersion::V2);
        assert_eq!(v2.revoked().collect::<Vec<_>>(), [entry]);
        assert_eq!(v2.next_update(), None);
        let empty = sign(&CrlBuilder::new(name("ca"), date(2050, 6))).expect("sign");
        assert_eq!(empty.revoked_count(), 0);
        assert!(matches!(empty.this_update(), crate::Time::Generalized(_)));
        assert_eq!(
            sign(&CrlBuilder::new(Name::default(), date(2026, 6))).map(|_| ()),
            Err(Error::InvalidValue)
        );
    }

    /// A TBSCertList for `crl` with its CRL extensions replaced by
    /// `extensions` (the `[0]` contents) and its entries by `entries` (the
    /// revokedCertificates contents), signed again.
    fn resigned(entries: &[u8], extensions: &[u8]) -> Vec<u8> {
        let key = key();
        let algorithm: crate::SignatureAlgorithm = Algorithm::for_key(key.algorithm(), None)
            .expect("alg")
            .into();
        let mut writer = oxi_ssl_asn1::Writer::new();
        writer.sequence(|w| {
            w.write(&1u64);
            algorithm.encode(w);
            name("ca").encode(w);
            crate::Time::new(date(2026, 6)).encode(w);
            if !entries.is_empty() {
                w.element(oxi_ssl_asn1::Tag::SEQUENCE, entries);
            }
            if !extensions.is_empty() {
                w.explicit(0, |w| w.element(oxi_ssl_asn1::Tag::SEQUENCE, extensions));
            }
        });
        let tbs = writer.into_vec();
        let signature = algorithm
            .sign(&key, &tbs, crate::Randomness::Deterministic)
            .expect("sign");
        crate::signed::assemble(&tbs, &algorithm, &signature).expect("der")
    }

    #[test]
    fn a_crl_whose_known_extensions_break_their_rules_does_not_read() {
        let number = hex("300a 0603551d14 0403 020107");
        assert!(CertificateRevocationList::from_der(&resigned(&[], &number)).is_ok());
        // An IDP that is a BOOLEAN, not a SEQUENCE: DER of the wrong type,
        // which both oracles refuse to load.
        let idp_boolean = hex("300d 0603551d1c 0101ff 0403 0101ff");
        assert!(matches!(
            CertificateRevocationList::from_der(&resigned(&[], &idp_boolean)),
            Err(Error::Der(_))
        ));
        // A certificateIssuer entry needs an indirect CRL.
        let entry = RevokedCertificate::new(5.into(), date(2026, 3))
            .with_extensions(vec![Extension::from_value(
                true,
                &CertificateIssuer(vec![GeneralName::DirectoryName(name("other"))]),
            )])
            .expect("entry");
        let direct = CrlBuilder::new(name("ca"), date(2026, 6)).revoke(entry.clone());
        assert_eq!(sign(&direct).map(|_| ()), Err(Error::InvalidValue));
        let indirect = direct.extension(Extension::from_value(
            true,
            &IssuingDistributionPoint {
                distribution_point: None,
                scope: CrlScope::All,
                only_some_reasons: None,
                indirect_crl: true,
            },
        ));
        assert!(sign(&indirect).is_ok());
    }

    #[test]
    fn every_version_field_reads_as_both_oracles_read_it() {
        let v2 = sign(
            &CrlBuilder::new(name("ca"), date(2026, 6))
                .extension(Extension::from_value(false, &CrlNumber::from(3))),
        )
        .expect("sign");
        let tbs = v2.tbs_der().to_vec();
        let at = tbs
            .windows(3)
            .position(|window| window == [0x02, 0x01, 0x01])
            .expect("version");
        let signed = |tbs: &[u8]| {
            let key = key();
            let algorithm: crate::SignatureAlgorithm = Algorithm::for_key(key.algorithm(), None)
                .expect("alg")
                .into();
            let signature = algorithm
                .sign(&key, tbs, crate::Randomness::Deterministic)
                .expect("sign");
            crate::signed::assemble(tbs, &algorithm, &signature).expect("der")
        };
        // The version INTEGER 1 written as 0, 2, -1 and 0x0100; each CRL
        // carries a cRLNumber, which RFC 5280 allows in v2 only.
        for (version, expected) in [
            (&[0x02, 0x01, 0x00][..], CrlVersion::V1),
            (&[0x02, 0x01, 0x02], CrlVersion::V2),
            (&[0x02, 0x01, 0xff], CrlVersion::V2),
            (&[0x02, 0x02, 0x01, 0x00], CrlVersion::V2),
        ] {
            let mut changed = tbs.clone();
            changed.splice(at..at + 3, version.iter().copied());
            changed[1] = u8::try_from(changed.len() - 2).expect("short");
            let der = signed(&changed);
            let read = CertificateRevocationList::from_der(&der).expect("reads");
            assert_eq!(read.version(), expected, "{version:02x?}");
            assert_eq!(read.to_der(), der, "written back as read");
            assert_eq!(read.crl_number(), Ok(Some(CrlNumber::from(3))));
            assert_eq!(read.verify_signature(&key().public_key()), Ok(()));
        }
        // The same TBSCertList without its version is v1 with extensions.
        let mut v1 = tbs.clone();
        v1.drain(at..at + 3);
        v1[1] -= 3;
        let read = CertificateRevocationList::from_der(&signed(&v1)).expect("reads");
        assert_eq!(read.version(), CrlVersion::V1);
        assert_eq!(read.crl_number(), Ok(Some(CrlNumber::from(3))));
    }

    /// A TLV with a definite length, short or long form.
    fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match u8::try_from(contents.len()) {
            Ok(len) if len < 0x80 => out.push(len),
            Ok(len) => out.extend([0x81, len]),
            Err(_) => {
                out.push(0x82);
                out.extend(u16::try_from(contents.len()).expect("short").to_be_bytes());
            }
        }
        out.extend_from_slice(contents);
        out
    }

    #[test]
    fn a_ber_crl_reads_and_verifies_over_its_bytes_as_read() {
        let crl = sign(
            &CrlBuilder::new(name("ca"), date(2026, 6))
                .revoke(RevokedCertificate::new(7u64.into(), date(2026, 5)))
                .extension(Extension::from_value(false, &CrlNumber::from(3))),
        )
        .expect("sign");
        let tbs = crl.tbs_der();
        let header = if tbs[1] < 0x80 {
            2
        } else {
            2 + usize::from(tbs[1] & 0x7f)
        };
        let body = &tbs[header..];
        assert_eq!(body[..3], [0x02, 0x01, 0x01], "version 2");
        let algorithm = crl.tbs_signature_der.clone();
        let signature = |tbs: &[u8]| {
            let key = key();
            let algorithm: crate::SignatureAlgorithm = Algorithm::for_key(key.algorithm(), None)
                .expect("alg")
                .into();
            algorithm
                .sign(&key, tbs, crate::Randomness::Deterministic)
                .expect("sign")
        };
        let bits = |signature: &[u8]| {
            let mut bits = vec![0];
            bits.extend_from_slice(signature);
            tlv(0x03, &bits)
        };
        // The version with a long-form length, in a definite TBSCertList,
        // and the TBSCertList and CertificateList with indefinite lengths:
        // both oracles read each, and verify the signature over the bytes
        // as read.
        let mut long_version = vec![0x02, 0x82, 0x00, 0x01, 0x01];
        long_version.extend_from_slice(&body[3..]);
        let definite = tlv(0x30, &long_version);
        let mut indefinite = vec![0x30, 0x80];
        indefinite.extend_from_slice(body);
        indefinite.extend([0, 0]);
        for (ber_tbs, outer_indefinite) in [(definite, false), (indefinite, true)] {
            let mut contents = ber_tbs.clone();
            contents.extend_from_slice(&algorithm);
            let wrap = |contents: &[u8]| {
                if outer_indefinite {
                    let mut out = vec![0x30, 0x80];
                    out.extend_from_slice(contents);
                    out.extend([0, 0]);
                    out
                } else {
                    tlv(0x30, contents)
                }
            };
            let mut signed_as_read = contents.clone();
            signed_as_read.extend(bits(&signature(&ber_tbs)));
            let ber = wrap(&signed_as_read);
            let read = CertificateRevocationList::from_der(&ber).expect("reads");
            assert_eq!(read.version(), CrlVersion::V2);
            assert_eq!(read.to_der(), ber, "written back as read");
            assert_eq!(read.tbs_der(), ber_tbs);
            assert_eq!(read.crl_number(), Ok(Some(CrlNumber::from(3))));
            assert_eq!(read.revoked_count(), 1);
            assert_eq!(read.verify_signature(&key().public_key()), Ok(()));
            // Signed over the DER the BER rewrites to: the bytes as read
            // are not what was signed.
            let mut signed_as_der = contents;
            signed_as_der.extend(bits(&signature(tbs)));
            let read = CertificateRevocationList::from_der(&wrap(&signed_as_der)).expect("reads");
            assert!(read.verify_signature(&key().public_key()).is_err());
        }
        assert!(CertificateRevocationList::from_der(&[0x30, 0x03, 0x02, 0x01, 0x05]).is_err());
    }

    /// An Extension element: the identifier's DER in hex and the extnValue's
    /// octets.
    fn extension(oid: &str, value: &[u8]) -> Vec<u8> {
        let mut contents = hex(oid);
        contents.extend(tlv(0x04, value));
        tlv(0x30, &contents)
    }

    #[test]
    fn an_authority_key_identifier_reads_as_both_oracles_read_it() {
        let key_id = [0x5a; 20];
        let mut keyed = vec![0x80, 20];
        keyed.extend(key_id);
        let named = Some(key_id.to_vec());
        let read = |value: &[u8]| {
            let mut extensions = extension("0603551d14", &hex("020101"));
            extensions.extend(extension("0603551d23", value));
            CertificateRevocationList::from_der(&resigned(&[], &extensions)).map(|crl| {
                crl.authority_key_identifier_as_read()
                    .and_then(|akid| akid.key_identifier)
            })
        };
        let segmented = {
            let mut segments = tlv(0x04, &key_id[..10]);
            segments.extend(tlv(0x04, &key_id[10..]));
            tlv(0x30, &tlv(0xa0, &segments))
        };
        let mut indefinite = vec![0x30, 0x80];
        indefinite.extend(&keyed);
        indefinite.extend([0, 0]);
        let mut long_form = vec![0x30, 0x81, 22];
        long_form.extend(&keyed);
        let mut trailing = tlv(0x30, &keyed);
        trailing.extend([0x05, 0x00]);
        // Nine length octets, and 126, leading zeros included, which both
        // oracles read too.
        let mut nine = vec![0x30, 0x89, 0, 0, 0, 0, 0, 0, 0, 0, 22];
        nine.extend(&keyed);
        let mut most = vec![0x30, 0xfe];
        most.extend([0; 125]);
        most.push(22);
        most.extend(&keyed);
        // The first element of the value, in DER or BER, whatever follows.
        for value in [
            tlv(0x30, &keyed),
            long_form,
            indefinite,
            segmented,
            trailing,
            nine,
            most,
        ] {
            assert_eq!(read(&value), Ok(named.clone()), "{value:02x?}");
        }
        // Empty or cut short: no element, which both oracles take for none.
        assert_eq!(read(&[]), Ok(None));
        assert_eq!(read(&[0x30, 0x05, 0x80]), Ok(None));
        // An element that is no AuthorityKeyIdentifier, or one written in
        // BER this reader does not take, such as tag [0] in high-tag-number
        // form, which both oracles read as naming a key: the CRL does not
        // load, so no other CRL stands in for one they would use.
        let mut high_tag = vec![0x9f, 0x00, 20];
        high_tag.extend(key_id);
        // The reserved length octet, and a length past any memory.
        let mut reserved = vec![0x30, 0xff, 22];
        reserved.extend(&keyed);
        let mut past = vec![0x30, 0x89, 1, 0, 0, 0, 0, 0, 0, 0, 22];
        past.extend(&keyed);
        for value in [
            hex("0500"),
            tlv(0x30, &high_tag),
            hex("3003 020105"),
            reserved,
            past,
        ] {
            assert_eq!(read(&value), Err(Error::InvalidValue), "{value:02x?}");
        }
    }

    #[test]
    fn idp_and_crl_numbers_read_from_their_first_ber_element() {
        let read = |oid: &str, value: &[u8]| {
            CertificateRevocationList::from_der(&resigned(&[], &extension(oid, value)))
        };
        let idp = |value: &str| {
            read("0603551d1c", &hex(value)).map(|crl| crl.issuing_distribution_point_as_read())
        };
        let user = Ok(Ok(Some(IssuingDistributionPoint {
            distribution_point: None,
            scope: CrlScope::UserCertificates,
            only_some_reasons: None,
            indirect_crl: false,
        })));
        // A flag written 01, long-form lengths, leading zeros, nine length
        // octets, an indefinite SEQUENCE, and octets after the element,
        // even part of one, all read as both oracles read them.
        for value in [
            "30038101ff",
            "3003810101",
            "30048181 01ff",
            "3081038101ff",
            "308200038101ff",
            "3089000000000000000003 8101ff",
            "30808101ff0000",
            "30038101ff 0500",
            "30038101ff 05",
        ] {
            assert_eq!(idp(value), user, "{value}");
        }
        let reasons = Ok(Ok(Some(IssuingDistributionPoint {
            distribution_point: None,
            scope: CrlScope::All,
            only_some_reasons: ReasonFlags::new(ReasonFlags::KEY_COMPROMISE).ok(),
            indirect_crl: false,
        })));
        assert_eq!(idp("3005 8381020640"), reasons);
        assert_eq!(idp("3006 a304 03020640"), reasons);
        // A profile both oracles take for an unusable IDP loads.
        assert_eq!(idp("3000"), Ok(Err(())));
        assert_eq!(idp("3003810100"), Ok(Err(())));
        // No whole element, one of another type, or BER that is no BER:
        // the CRL does not load, as in 4.1.1.
        for value in [
            "",
            "30",
            "30058101",
            "31038101ff",
            "3f8100",
            "30038180ff0000",
            "3005a1030101ff",
        ] {
            assert!(idp(value).is_err(), "{value}");
        }
        let number = |value: &str| {
            read("0603551d14", &hex(value)).map(|crl| crl.integer_as_read(&CrlNumber::OID))
        };
        for value in [
            "020105",
            "02810105",
            "0282000105",
            "0201050500",
            "02010505",
            "02890000000000000000 0105",
        ] {
            assert_eq!(number(value), Ok(Some(vec![5])), "{value}");
        }
        assert_eq!(number("0201ff"), Ok(Some(vec![0xff])));
        for value in [
            "",
            "0201",
            "040105",
            "02020005",
            "2203020105",
            "02800500 00",
        ] {
            assert!(number(value).is_err(), "{value}");
        }
        let delta = |value: &str| {
            read("0603551d1b", &hex(value)).map(|crl| crl.integer_as_read(&DeltaCrlIndicator::OID))
        };
        assert_eq!(delta("02810101"), Ok(Some(vec![1])));
        assert_eq!(delta("0201010500"), Ok(Some(vec![1])));
        assert!(delta("0201").is_err());
    }

    #[test]
    fn a_signature_in_segments_reads_as_both_oracles_join_them() {
        let crl = sign(
            &CrlBuilder::new(name("ca"), date(2026, 6))
                .extension(Extension::from_value(false, &CrlNumber::from(3))),
        )
        .expect("sign");
        let signature = crl.signature_value().to_vec();
        assert_eq!(signature.len(), 64);
        let with = |bits: &[u8]| {
            let mut ber = vec![0x30, 0x80];
            ber.extend_from_slice(crl.tbs_der());
            ber.extend_from_slice(&crl.tbs_signature_der);
            ber.extend_from_slice(bits);
            ber.extend([0, 0]);
            CertificateRevocationList::from_der(&ber)
                .map(|read| read.verify_signature(&key().public_key()).is_ok())
        };
        let segment = |octets: &[u8]| tlv(0x03, octets);
        let whole = [&[0][..], &signature].concat();
        let first = [&[0][..], &signature[..32]].concat();
        let second = [&[0][..], &signature[32..]].concat();
        assert_eq!(with(&segment(&whole)), Ok(true));
        // One segment, or one inside another: the same octets.
        assert_eq!(with(&tlv(0x23, &segment(&whole))), Ok(true));
        assert_eq!(with(&tlv(0x23, &tlv(0x23, &segment(&whole)))), Ok(true));
        // Two whole segments join with the second's unused-bits octet in
        // the signature, which then fails (8); without that octet the two
        // join to the signature.
        let two = [segment(&first), segment(&second)].concat();
        assert_eq!(with(&tlv(0x23, &two)), Ok(false));
        let raw = [segment(&first), segment(&signature[32..])].concat();
        assert_eq!(with(&tlv(0x23, &raw)), Ok(true));
        // A segment of another type does not read.
        assert!(with(&tlv(0x23, &tlv(0x04, &whole))).is_err());
        // Seven constructed layers are past what both oracles load.
        let mut deep = segment(&whole);
        for layers in 1..=7 {
            deep = tlv(0x23, &deep);
            assert_eq!(with(&deep).is_ok(), layers <= 6, "{layers} layers");
        }
    }

    #[test]
    fn constructed_strings_nest_at_most_six_deep_and_bits_only_in_the_signature() {
        // An unknown extension whose value is NULL inside n constructed
        // OCTET STRINGs: both oracles load the CRL at six and not at seven.
        let nested = |n: usize| {
            let mut value = tlv(0x04, &[0x05, 0x00]);
            for _ in 0..n {
                value = tlv(0x24, &value);
            }
            let mut contents = hex("06042a030405");
            contents.extend(value);
            let mut extensions = extension("0603551d14", &hex("020101"));
            extensions.extend(tlv(0x30, &contents));
            CertificateRevocationList::from_der(&resigned(&[], &extensions))
        };
        for n in 1..=6 {
            assert!(nested(n).is_ok(), "{n}");
        }
        assert!(nested(7).is_err());
        // An issuer whose attribute is a BIT STRING (x500UniqueIdentifier),
        // in one primitive segment or in a constructed one, which both
        // oracles would join otherwise than the DER rewriting does.
        let algorithm = hex("300506032b6570");
        let with_issuer = |bits: &[u8]| {
            let mut attribute = hex("0603 55042d");
            attribute.extend_from_slice(bits);
            let mut tbs = hex("020101");
            tbs.extend(&algorithm);
            tbs.extend(tlv(0x30, &tlv(0x31, &tlv(0x30, &attribute))));
            tbs.extend(tlv(0x17, b"260601000000Z"));
            let mut ber = vec![0x30, 0x80];
            ber.extend(tlv(0x30, &tbs));
            ber.extend(&algorithm);
            ber.extend(tlv(0x03, &[0; 65]));
            ber.extend([0, 0]);
            CertificateRevocationList::from_der(&ber)
        };
        assert!(with_issuer(&tlv(0x03, &[0x00, 0xaa])).is_ok());
        assert!(with_issuer(&tlv(0x23, &tlv(0x03, &[0x00, 0xaa]))).is_err());
    }

    #[test]
    fn a_ber_crl_is_one_sequence_and_nothing_after_it() {
        let crl = sign(&CrlBuilder::new(name("ca"), date(2026, 6))).expect("sign");
        let body = |outer: u8| {
            let mut ber = vec![outer, 0x80];
            ber.extend_from_slice(crl.tbs_der());
            ber.extend_from_slice(&crl.tbs_signature_der);
            ber.extend(tlv(0x03, &[&[0][..], crl.signature_value()].concat()));
            ber.extend([0, 0]);
            ber
        };
        assert!(CertificateRevocationList::from_der(&body(0x30)).is_ok());
        assert!(CertificateRevocationList::from_der(&body(0x31)).is_err());
        let mut trailing = body(0x30);
        trailing.push(0);
        assert!(CertificateRevocationList::from_der(&trailing).is_err());
    }

    #[test]
    fn a_certificate_issuer_reads_as_both_oracles_read_it() {
        let directory = {
            let mut name_der = oxi_ssl_asn1::Writer::new();
            name("int").encode(&mut name_der);
            tlv(0xa4, &name_der.into_vec())
        };
        let issuer = |value: Vec<u8>| {
            let mut fields = hex("020105");
            fields.extend(tlv(0x17, b"260301000000Z"));
            fields.extend(tlv(0x30, &extension("0603551d1d", &value)));
            let der = tlv(0x30, &fields);
            RevokedCertificate::decode(&mut oxi_ssl_asn1::Reader::new(&der))
                .expect("entry")
                .certificate_issuer_as_read()
        };
        let directory_only = Ok(Some(CertificateIssuer(vec![GeneralName::DirectoryName(
            name("int"),
        )])));
        assert_eq!(issuer(tlv(0x30, &directory)), directory_only);
        let mut long_form = vec![0x30, 0x81, u8::try_from(directory.len()).expect("short")];
        long_form.extend(&directory);
        assert_eq!(issuer(long_form), directory_only);
        let mut trailing = tlv(0x30, &directory);
        trailing.extend([0x05, 0x00]);
        assert_eq!(issuer(trailing), directory_only);
        // A URI in two segments, as `[6] IMPLICIT IA5String` lets BER write
        // it, then the directory name.
        let mut names = tlv(0xa6, &[tlv(0x04, b"http://a"), tlv(0x04, b"/b")].concat());
        names.extend(&directory);
        assert_eq!(
            issuer(tlv(0x30, &names)),
            Ok(Some(CertificateIssuer(vec![
                GeneralName::Uri("http://a/b".into()),
                GeneralName::DirectoryName(name("int")),
            ])))
        );
        // Cut short, or no GeneralNames: no issuer this reader can name.
        assert_eq!(issuer(vec![0x30, 0x81, 0x40]), Err(()));
        assert_eq!(issuer(hex("3003 020105")), Err(()));
    }

    #[test]
    fn an_algorithm_with_parameters_its_rule_forbids_reads_and_never_verifies() {
        let crl = sign(
            &CrlBuilder::new(name("ca"), date(2026, 6))
                .extension(Extension::from_value(false, &CrlNumber::from(3))),
        )
        .expect("sign");
        let ed25519 = crl.tbs_signature_der.clone();
        assert_eq!(ed25519, hex("300506032b6570"));
        let with_null = hex("300706032b65700500");
        let tbs = crl.tbs_der();
        let at = tbs
            .windows(ed25519.len())
            .position(|window| window == ed25519)
            .expect("inner");
        let key = key();
        let algorithm: crate::SignatureAlgorithm = Algorithm::for_key(key.algorithm(), None)
            .expect("alg")
            .into();
        // Ed25519 with NULL parameters outside, inside, and in both: both
        // oracles read each; they fail the first two (8) and verify the
        // third, which oxi-ssl fails too.
        for (inner, outer) in [(false, true), (true, false), (true, true)] {
            let mut body = tbs.to_vec();
            if inner {
                body.splice(at..at + ed25519.len(), with_null.iter().copied());
                body[1] += 2;
            }
            let signature = algorithm
                .sign(&key, &body, crate::Randomness::Deterministic)
                .expect("sign");
            let mut contents = body;
            contents.extend(if outer { &with_null } else { &ed25519 });
            let mut bits = vec![0];
            bits.extend_from_slice(&signature);
            contents.extend(tlv(0x03, &bits));
            let der = tlv(0x30, &contents);
            let read = CertificateRevocationList::from_der(&der).expect("reads");
            assert_eq!(read.crl_number(), Ok(Some(CrlNumber::from(3))));
            assert!(
                read.verify_signature(&key.public_key()).is_err(),
                "inner {inner}, outer {outer}"
            );
        }
    }

    #[test]
    fn crl_views_refuse_what_rfc_5280_forbids() {
        fn decode<T: ExtensionValue>(der: &str) -> Result<T, Error> {
            Extension::new(T::OID, false, hex(der)).and_then(|e| e.decode_value())
        }
        assert_eq!(
            decode::<IssuingDistributionPoint>("3000"),
            Err(Error::InvalidValue)
        );
        assert_eq!(
            decode::<IssuingDistributionPoint>("3009 8101ff 8201ff 8401ff"),
            Err(Error::InvalidValue),
            "two only* flags"
        );
        assert_eq!(
            decode::<IssuingDistributionPoint>("3006 8101ff 840100"),
            Err(Error::ExplicitDefault)
        );
        assert_eq!(
            decode::<IssuingDistributionPoint>("3003 8401ff").map(|idp| idp.indirect_crl),
            Ok(true)
        );
        assert_eq!(
            decode::<CrlNumber>("0201ff"),
            Err(Error::InvalidValue),
            "negative"
        );
        assert_eq!(decode::<CrlNumber>("02020080"), Ok(CrlNumber::from(128)));
        assert!(CrlNumber::from(256) > CrlNumber::from(255));
        assert!(CrlNumber::from_unsigned(&[0, 0, 1]) == CrlNumber::from(1));
        assert_eq!(
            decode::<DeltaCrlIndicator>("020105"),
            Ok(DeltaCrlIndicator(5.into()))
        );
        assert_eq!(
            decode::<CrlReason>("0a0107"),
            Err(Error::InvalidValue),
            "7 is unused"
        );
        assert_eq!(decode::<CrlReason>("0a0108"), Ok(CrlReason::RemoveFromCrl));
        assert!(
            decode::<CrlReason>("020101").is_err(),
            "INTEGER, not ENUMERATED"
        );
        assert_eq!(
            decode::<FreshestCrl>("3006 3004 8102 0640"),
            Err(Error::InvalidValue),
            "reasons alone"
        );
        assert_eq!(decode::<FreshestCrl>("3000"), Err(Error::InvalidValue));
        assert_eq!(
            decode::<crate::CrlDistributionPoints>("3006 3004 8102 0420"),
            Err(Error::Der(oxi_ssl_asn1::Error::InvalidBitString)),
            "a trailing zero bit"
        );
        assert_eq!(
            decode::<CertificateIssuer>("3000"),
            Err(Error::InvalidValue)
        );
        assert_eq!(
            decode::<IssuingDistributionPoint>("3004 a002 a100"),
            Err(Error::InvalidValue),
            "an empty RDN"
        );
        let relative = decode::<IssuingDistributionPoint>("300e a00c a10a 3008 0603550403 0c0178")
            .expect("nameRelativeToCRLIssuer");
        assert!(matches!(
            relative.distribution_point,
            Some(DistributionPointName::RelativeToCrlIssuer(_))
        ));
        assert_eq!(
            Extension::from_value(false, &relative).value(),
            hex("300e a00c a10a 3008 0603550403 0c0178")
        );
    }
}
