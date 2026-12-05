//! Typed views of the CRL extensions and CRL entry extensions (RFC 5280
//! sections 5.2 and 5.3), and of the distribution points certificates and
//! CRLs name (section 4.2.1.13).

use alloc::vec::Vec;
use core::cmp::Ordering;

use oxi_ssl_asn1::{BitString, Class, GeneralizedTime, ObjectIdentifier, Reader, Tag, Writer};

use crate::general_name::{decode_all, encode_all};
use crate::{Error, ExtensionValue, GeneralName, Name, RelativeDistinguishedName};

const fn id_ce(arc: &str) -> ObjectIdentifier {
    ObjectIdentifier::from_dotted(arc)
}

/// A CRL number, `INTEGER (0..MAX)`, held as the minimal big-endian
/// magnitude. RFC 5280 section 5.2.3 lets it take up to 20 octets; a reader
/// accepts any length.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CrlNumber(Vec<u8>);

impl CrlNumber {
    /// The number whose big-endian magnitude is `magnitude`.
    pub fn from_unsigned(magnitude: &[u8]) -> Self {
        let skip = magnitude.iter().take_while(|&&octet| octet == 0).count();
        Self(magnitude.get(skip..).unwrap_or_default().to_vec())
    }

    /// The minimal big-endian magnitude: empty for zero.
    pub fn magnitude(&self) -> &[u8] {
        &self.0
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let integer: oxi_ssl_asn1::Integer<'_> = reader.read()?;
        if integer.is_negative() {
            return Err(Error::InvalidValue);
        }
        Ok(Self::from_unsigned(integer.as_bytes()))
    }

    fn encode(&self, writer: &mut Writer) {
        writer.unsigned_integer(&self.0);
    }
}

impl From<u64> for CrlNumber {
    fn from(value: u64) -> Self {
        Self::from_unsigned(&value.to_be_bytes())
    }
}

impl PartialOrd for CrlNumber {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CrlNumber {
    /// Numeric order: a longer minimal magnitude is larger.
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.cmp(&other.0))
    }
}

impl ExtensionValue for CrlNumber {
    /// cRLNumber (2.5.29.20).
    const OID: ObjectIdentifier = id_ce("2.5.29.20");

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Self::decode(reader)
    }

    fn encode(&self, writer: &mut Writer) {
        Self::encode(self, writer);
    }
}

/// The delta CRL indicator (2.5.29.27): the number of the complete CRL a
/// delta CRL updates, `BaseCRLNumber ::= CRLNumber`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeltaCrlIndicator(pub CrlNumber);

impl ExtensionValue for DeltaCrlIndicator {
    const OID: ObjectIdentifier = id_ce("2.5.29.27");

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        CrlNumber::decode(reader).map(Self)
    }

    fn encode(&self, writer: &mut Writer) {
        self.0.encode(writer);
    }
}

/// `ReasonFlags ::= BIT STRING`: bit `n` of the named bit list is `1 << n`
/// here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReasonFlags(u16);

impl ReasonFlags {
    /// unused (bit 0), which RFC 5280 names and no reason code matches;
    /// PKITS sets it in some reasons fields, and it is read and kept.
    pub const UNUSED: u16 = 1 << 0;
    /// keyCompromise.
    pub const KEY_COMPROMISE: u16 = 1 << 1;
    /// cACompromise.
    pub const CA_COMPROMISE: u16 = 1 << 2;
    /// affiliationChanged.
    pub const AFFILIATION_CHANGED: u16 = 1 << 3;
    /// superseded.
    pub const SUPERSEDED: u16 = 1 << 4;
    /// cessationOfOperation.
    pub const CESSATION_OF_OPERATION: u16 = 1 << 5;
    /// certificateHold.
    pub const CERTIFICATE_HOLD: u16 = 1 << 6;
    /// privilegeWithdrawn.
    pub const PRIVILEGE_WITHDRAWN: u16 = 1 << 7;
    /// aACompromise.
    pub const AA_COMPROMISE: u16 = 1 << 8;
    /// Every reason RFC 5280 names: the set a CRL without onlySomeReasons
    /// covers.
    pub const ALL: u16 = (1 << 9) - 2;

    /// The reasons in `bits`, the named bits above or'ed together.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] for no bit, or a bit above aACompromise.
    pub fn new(bits: u16) -> Result<Self, Error> {
        if bits == 0 || bits & !(Self::ALL | Self::UNUSED) != 0 {
            Err(Error::InvalidValue)
        } else {
            Ok(Self(bits))
        }
    }

    /// The reasons that are set.
    pub fn bits(self) -> u16 {
        self.0
    }

    /// A named bit list in DER has no trailing zero bits (X.690 11.2.2).
    fn decode(bits: &BitString<'_>) -> Result<Self, Error> {
        let bytes = bits.as_bytes();
        let last_used = bytes.last().map(|last| last >> bits.unused_bits() & 1);
        if last_used == Some(0) {
            return Err(Error::Der(oxi_ssl_asn1::Error::InvalidBitString));
        }
        let value = match bytes {
            [] => 0,
            [first] => u16::from(first.reverse_bits()),
            [first, second] => {
                u16::from(first.reverse_bits()) | u16::from(second.reverse_bits()) << 8
            }
            _ => return Err(Error::InvalidValue),
        };
        Self::new(value)
    }

    fn encode(self, writer: &mut Writer, tag: Tag) {
        let [low, high] = self.0.to_le_bytes();
        let bytes = [low.reverse_bits(), high.reverse_bits()];
        let used = u16::BITS - self.0.leading_zeros();
        let (octets, width) = if used > 8 { (2, 16) } else { (1, 8) };
        let unused = u8::try_from(width - used).unwrap_or_default();
        let mut contents = alloc::vec![unused];
        contents.extend(bytes.get(..octets).unwrap_or_default());
        writer.element(tag, &contents);
    }
}

/// `DistributionPointName ::= CHOICE { fullName [0] GeneralNames,
/// nameRelativeToCRLIssuer [1] RelativeDistinguishedName }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DistributionPointName {
    /// The names of the distribution point.
    FullName(Vec<GeneralName>),
    /// A name relative to the CRL issuer's name.
    RelativeToCrlIssuer(RelativeDistinguishedName),
}

impl DistributionPointName {
    /// Reads the `[0]` that wraps the CHOICE (a tagged CHOICE is explicit).
    fn decode_tagged(fields: &mut Reader<'_>) -> Result<Option<Self>, Error> {
        let Some(mut choice) = fields.read_optional_constructed(Tag::context_constructed(0))?
        else {
            return Ok(None);
        };
        let tag = choice.peek_tag()?.ok_or(oxi_ssl_asn1::Error::Truncated)?;
        let name = match (tag.class(), tag.number(), tag.is_constructed()) {
            (Class::ContextSpecific, 0, true) => {
                let mut names = choice.read_constructed(tag)?;
                Self::FullName(decode_all(&mut names)?)
            }
            (Class::ContextSpecific, 1, true) => {
                let set = choice.read_element()?;
                let mut name = Writer::new();
                name.sequence(|w| w.element(Tag::SET, set.contents()));
                let name = name.into_vec();
                let mut reader = choice.encapsulated(&name)?;
                let parsed = Name::decode(&mut reader)?;
                reader.finish()?;
                let rdn = parsed.rdns().first().cloned().ok_or(Error::InvalidValue)?;
                Self::RelativeToCrlIssuer(rdn)
            }
            _ => {
                return Err(Error::Der(oxi_ssl_asn1::Error::UnexpectedTag {
                    expected: Tag::context_constructed(0),
                    found: tag,
                }));
            }
        };
        choice.finish()?;
        Ok(Some(name))
    }

    fn encode_tagged(&self, writer: &mut Writer) {
        writer.constructed(Tag::context_constructed(0), |w| match self {
            Self::FullName(names) => {
                w.constructed(Tag::context_constructed(0), |w| encode_all(w, names));
            }
            Self::RelativeToCrlIssuer(rdn) => {
                let name = Name::new(alloc::vec![rdn.clone()]).to_der();
                let mut reader = Reader::new(&name);
                if let Ok(mut sequence) = reader.read_sequence()
                    && let Ok(set) = sequence.read_element()
                {
                    w.element(Tag::context_constructed(1), set.contents());
                }
            }
        });
    }
}

/// `DistributionPoint ::= SEQUENCE { distributionPoint [0]
/// DistributionPointName OPTIONAL, reasons [1] ReasonFlags OPTIONAL,
/// cRLIssuer [2] GeneralNames OPTIONAL }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistributionPoint {
    /// Where the CRL is.
    pub distribution_point: Option<DistributionPointName>,
    /// The reasons the CRL covers, or all of them.
    pub reasons: Option<ReasonFlags>,
    /// Who issues the CRL, when it is not the certificate's issuer.
    pub crl_issuer: Option<Vec<GeneralName>>,
}

impl DistributionPoint {
    /// RFC 5280 section 4.2.1.13: a point names where its CRL is or who
    /// issues it, not only reasons.
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut fields = reader.read_sequence()?;
        let distribution_point = DistributionPointName::decode_tagged(&mut fields)?;
        let reasons = fields
            .read_optional_implicit::<BitString<'_>>(1)?
            .map(|bits| ReasonFlags::decode(&bits))
            .transpose()?;
        let crl_issuer = fields
            .read_optional_constructed(Tag::context_constructed(2))?
            .map(|mut names| decode_all(&mut names))
            .transpose()?;
        fields.finish()?;
        if distribution_point.is_none() && crl_issuer.is_none() {
            return Err(Error::InvalidValue);
        }
        Ok(Self {
            distribution_point,
            reasons,
            crl_issuer,
        })
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            if let Some(name) = &self.distribution_point {
                name.encode_tagged(w);
            }
            if let Some(reasons) = self.reasons {
                reasons.encode(w, Tag::context(1));
            }
            if let Some(names) = &self.crl_issuer {
                w.constructed(Tag::context_constructed(2), |w| encode_all(w, names));
            }
        });
    }
}

fn decode_points(reader: &mut Reader<'_>) -> Result<Vec<DistributionPoint>, Error> {
    let mut sequence = reader.read_sequence()?;
    let mut points = Vec::new();
    while !sequence.is_empty() {
        points.push(DistributionPoint::decode(&mut sequence)?);
    }
    if points.is_empty() {
        return Err(Error::InvalidValue);
    }
    Ok(points)
}

fn encode_points(writer: &mut Writer, points: &[DistributionPoint]) {
    writer.sequence(|w| points.iter().for_each(|point| point.encode(w)));
}

/// cRLDistributionPoints (2.5.29.31), a certificate extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrlDistributionPoints(pub Vec<DistributionPoint>);

impl ExtensionValue for CrlDistributionPoints {
    const OID: ObjectIdentifier = id_ce("2.5.29.31");

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        decode_points(reader).map(Self)
    }

    fn encode(&self, writer: &mut Writer) {
        encode_points(writer, &self.0);
    }
}

/// freshestCRL (2.5.29.46): where the delta CRLs are, in a certificate or
/// a complete CRL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreshestCrl(pub Vec<DistributionPoint>);

impl ExtensionValue for FreshestCrl {
    const OID: ObjectIdentifier = id_ce("2.5.29.46");

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        decode_points(reader).map(Self)
    }

    fn encode(&self, writer: &mut Writer) {
        encode_points(writer, &self.0);
    }
}

/// The certificates a CRL covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrlScope {
    /// Every kind (no only* flag).
    All,
    /// End-entity certificates only (onlyContainsUserCerts).
    UserCertificates,
    /// CA certificates only (onlyContainsCACerts).
    CaCertificates,
    /// Attribute certificates only (onlyContainsAttributeCerts).
    AttributeCertificates,
}

/// `IssuingDistributionPoint` (2.5.29.28): what a CRL covers. At most one
/// of the three only* flags is set (RFC 5280 section 5.2.5), so they are
/// one [`CrlScope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuingDistributionPoint {
    /// The distribution point the CRL is for.
    pub distribution_point: Option<DistributionPointName>,
    /// The kinds of certificate it covers.
    pub scope: CrlScope,
    /// The reasons it covers, or all of them.
    pub only_some_reasons: Option<ReasonFlags>,
    /// Whether it lists certificates other CAs issued (indirectCRL).
    pub indirect_crl: bool,
}

impl IssuingDistributionPoint {
    fn flag(fields: &mut Reader<'_>, number: u32) -> Result<bool, Error> {
        match fields.read_optional_implicit::<bool>(number)? {
            Some(true) => Ok(true),
            Some(false) => Err(Error::ExplicitDefault),
            None => Ok(false),
        }
    }
}

impl ExtensionValue for IssuingDistributionPoint {
    const OID: ObjectIdentifier = id_ce("2.5.29.28");

    /// RFC 5280 section 5.2.5: an IDP is never empty and sets at most one
    /// only* flag.
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut fields = reader.read_sequence()?;
        let distribution_point = DistributionPointName::decode_tagged(&mut fields)?;
        let user = Self::flag(&mut fields, 1)?;
        let ca = Self::flag(&mut fields, 2)?;
        let only_some_reasons = fields
            .read_optional_implicit::<BitString<'_>>(3)?
            .map(|bits| ReasonFlags::decode(&bits))
            .transpose()?;
        let indirect_crl = Self::flag(&mut fields, 4)?;
        let attribute = Self::flag(&mut fields, 5)?;
        fields.finish()?;
        let scope = match (user, ca, attribute) {
            (false, false, false) => CrlScope::All,
            (true, false, false) => CrlScope::UserCertificates,
            (false, true, false) => CrlScope::CaCertificates,
            (false, false, true) => CrlScope::AttributeCertificates,
            _ => return Err(Error::InvalidValue),
        };
        let value = Self {
            distribution_point,
            scope,
            only_some_reasons,
            indirect_crl,
        };
        if value
            == (Self {
                distribution_point: None,
                scope: CrlScope::All,
                only_some_reasons: None,
                indirect_crl: false,
            })
        {
            return Err(Error::InvalidValue);
        }
        Ok(value)
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            if let Some(name) = &self.distribution_point {
                name.encode_tagged(w);
            }
            let flag = |w: &mut Writer, number: u32, set: bool| {
                if set {
                    w.write_implicit(number, &true);
                }
            };
            flag(w, 1, self.scope == CrlScope::UserCertificates);
            flag(w, 2, self.scope == CrlScope::CaCertificates);
            if let Some(reasons) = self.only_some_reasons {
                reasons.encode(w, Tag::context(3));
            }
            flag(w, 4, self.indirect_crl);
            flag(w, 5, self.scope == CrlScope::AttributeCertificates);
        });
    }
}

/// `CRLReason ::= Tag::ENUMERATED` (2.5.29.21), the reasonCode entry extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrlReason {
    /// unspecified (0).
    Unspecified,
    /// keyCompromise (1).
    KeyCompromise,
    /// cACompromise (2).
    CaCompromise,
    /// affiliationChanged (3).
    AffiliationChanged,
    /// superseded (4).
    Superseded,
    /// cessationOfOperation (5).
    CessationOfOperation,
    /// certificateHold (6).
    CertificateHold,
    /// removeFromCRL (8), which only a delta CRL uses.
    RemoveFromCrl,
    /// privilegeWithdrawn (9).
    PrivilegeWithdrawn,
    /// aACompromise (10).
    AaCompromise,
}

const REASONS: [(CrlReason, u8); 10] = [
    (CrlReason::Unspecified, 0),
    (CrlReason::KeyCompromise, 1),
    (CrlReason::CaCompromise, 2),
    (CrlReason::AffiliationChanged, 3),
    (CrlReason::Superseded, 4),
    (CrlReason::CessationOfOperation, 5),
    (CrlReason::CertificateHold, 6),
    (CrlReason::RemoveFromCrl, 8),
    (CrlReason::PrivilegeWithdrawn, 9),
    (CrlReason::AaCompromise, 10),
];

impl CrlReason {
    /// The Tag::ENUMERATED value.
    pub fn code(self) -> u8 {
        REASONS
            .iter()
            .find(|(reason, _)| *reason == self)
            .map_or(0, |(_, code)| *code)
    }

    /// The reason flag that matches it in an onlySomeReasons or a
    /// distribution point's reasons: unspecified and removeFromCRL have
    /// none, and count under every reason.
    pub fn flag(self) -> Option<u16> {
        match self {
            Self::Unspecified | Self::RemoveFromCrl => None,
            reason => Some(1 << reason.code()),
        }
    }
}

impl ExtensionValue for CrlReason {
    const OID: ObjectIdentifier = id_ce("2.5.29.21");

    /// An Tag::ENUMERATED is a minimal INTEGER; 7 is not a reason.
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let element = reader.read_element()?;
        if element.tag() != Tag::ENUMERATED {
            return Err(Error::Der(oxi_ssl_asn1::Error::UnexpectedTag {
                expected: Tag::ENUMERATED,
                found: element.tag(),
            }));
        }
        let integer = oxi_ssl_asn1::Integer::new(element.contents())?;
        let code = match integer.as_bytes() {
            [code] => *code,
            _ => return Err(Error::InvalidValue),
        };
        REASONS
            .iter()
            .find(|(_, value)| *value == code)
            .map(|(reason, _)| *reason)
            .ok_or(Error::InvalidValue)
    }

    fn encode(&self, writer: &mut Writer) {
        writer.element(Tag::ENUMERATED, &[self.code()]);
    }
}

/// invalidityDate (2.5.29.24): when the key was compromised or the
/// certificate became invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidityDate(pub GeneralizedTime);

impl ExtensionValue for InvalidityDate {
    const OID: ObjectIdentifier = id_ce("2.5.29.24");

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self(reader.read()?))
    }

    fn encode(&self, writer: &mut Writer) {
        writer.write(&self.0);
    }
}

/// certificateIssuer (2.5.29.29): in an indirect CRL, the issuer of this
/// entry's certificate and of those after it until the next such entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateIssuer(pub Vec<GeneralName>);

impl ExtensionValue for CertificateIssuer {
    const OID: ObjectIdentifier = id_ce("2.5.29.29");

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        decode_all(&mut reader.read_sequence()?).map(Self)
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| encode_all(w, &self.0));
    }
}
