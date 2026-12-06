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

use crate::sign::{Randomness, sign};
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
    der: Vec<u8>,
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
    /// # Errors
    ///
    /// [`Error::Der`] when the DER breaks X.690 or RFC 5280's structure,
    /// the issuingDistributionPoint, cRLNumber or deltaCRLIndicator
    /// included, as both oracles refuse to load such a CRL;
    /// [`Error::InvalidValue`] for a certificateIssuer entry in a CRL that
    /// is not indirect (RFC 5280 section 5.3.3), which both oracles refuse
    /// to load; and the errors of [`Extensions`]. The version field is read
    /// as [`CrlVersion`] says, whatever it holds.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let mut whole = Reader::new(der);
        whole.read_element()?;
        whole.finish()?;
        Self::parse(der.to_vec())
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
        let (envelope, mut fields) = Envelope::parse(&der)?;
        let version = match fields.peek_tag()? {
            Some(Tag::INTEGER) => match fields.read::<Integer<'_>>()?.as_bytes() {
                [0] => CrlVersion::V1,
                _ => CrlVersion::V2,
            },
            _ => CrlVersion::V1,
        };
        let tbs_signature_der = encode_element(&read_sequence_element(&mut fields)?);
        let tbs_signature =
            SignatureAlgorithm::decode_whole(fields.encapsulated(&tbs_signature_der)?)?;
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
        der_structure::<IssuingDistributionPoint>(&extensions)?;
        der_structure::<CrlNumber>(&extensions)?;
        der_structure::<DeltaCrlIndicator>(&extensions)?;
        let indirect = extensions
            .find::<IssuingDistributionPoint>()
            .is_ok_and(|idp| idp.is_some_and(|idp| idp.indirect_crl));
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
        })
    }

    /// The DER, exactly as read or as signed.
    pub fn to_der(&self) -> &[u8] {
        &self.der
    }

    /// The DER, given up.
    pub fn into_der(self) -> Vec<u8> {
        self.der
    }

    /// The DER in an `X509 CRL` PEM block, as `openssl crl` writes it.
    pub fn to_pem(&self) -> String {
        let mut pem = oxi_ssl_pem::encode(CRL_PEM_LABEL, &self.der);
        core::mem::take(&mut *pem)
    }

    /// The TBSCertList as read: the bytes the signature covers.
    pub fn tbs_der(&self) -> &[u8] {
        self.envelope.body(&self.der)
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
        self.envelope
            .verify(&self.der, Some(&self.tbs_signature_der), issuer_key)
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

/// Refuses an extension of kind `T` whose DER is not `T`'s structure, as
/// both oracles refuse to load such a CRL. A value that decodes but breaks
/// the profile, such as a negative CRL number, is left for revocation
/// checking to judge.
fn der_structure<T: ExtensionValue>(extensions: &Extensions) -> Result<(), Error> {
    match extensions.find::<T>() {
        Err(Error::Der(err)) => Err(Error::Der(err)),
        _ => Ok(()),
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
        let signature = sign(algorithm, issuer_key, &tbs, randomness)?;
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
        let signature = crate::sign::sign(
            &algorithm,
            &key,
            &tbs,
            crate::sign::Randomness::Deterministic,
        )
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
            let algorithm = Algorithm::for_key(key.algorithm(), None)
                .expect("alg")
                .into();
            let signature = crate::sign::sign(
                &algorithm,
                &key,
                tbs,
                crate::sign::Randomness::Deterministic,
            )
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
