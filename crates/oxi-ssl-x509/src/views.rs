//! Typed views of the extensions TLS and path validation use (RFC 5280
//! section 4.2.1 and 4.2.2.1).

use alloc::vec::Vec;

use oxi_ssl_asn1::{BitString, Ia5String, ObjectIdentifier, OctetString, Reader, Tag, Writer};
use oxi_ssl_hash::{Digest, Sha1};
use oxi_ssl_pkcs::{PublicKey, SubjectPublicKeyInfo};

use crate::general_name::{decode_all, encode_all};
use crate::{Any, Error, ExtensionValue, GeneralName, SerialNumber};

const fn id_ce(arc: &str) -> ObjectIdentifier {
    ObjectIdentifier::from_dotted(arc)
}

/// `BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
/// pathLenConstraint INTEGER (0..MAX) OPTIONAL }` (2.5.29.19).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasicConstraints {
    /// Whether the subject is a CA.
    pub ca: bool,
    /// How many non-self-issued intermediates may follow; only with `ca`
    /// (RFC 5280 section 4.2.1.9).
    pub path_len_constraint: Option<u64>,
}

impl ExtensionValue for BasicConstraints {
    const OID: ObjectIdentifier = id_ce("2.5.29.19");

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut fields = reader.read_sequence()?;
        let ca = match fields.read_optional::<bool>()? {
            Some(true) => true,
            Some(false) => return Err(Error::ExplicitDefault),
            None => false,
        };
        let path_len_constraint = fields.read_optional::<u64>()?;
        fields.finish()?;
        if path_len_constraint.is_some() && !ca {
            return Err(Error::InvalidValue);
        }
        Ok(Self {
            ca,
            path_len_constraint,
        })
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            if self.ca {
                w.write(&true);
            }
            if let Some(length) = self.path_len_constraint {
                w.write(&length);
            }
        });
    }
}

/// `KeyUsage ::= BIT STRING` (2.5.29.15): bit `n` of the named bit list is
/// `1 << n` here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyUsage(u16);

impl KeyUsage {
    /// digitalSignature (0).
    pub const DIGITAL_SIGNATURE: u16 = 1 << 0;
    /// nonRepudiation, now contentCommitment (1).
    pub const CONTENT_COMMITMENT: u16 = 1 << 1;
    /// keyEncipherment (2).
    pub const KEY_ENCIPHERMENT: u16 = 1 << 2;
    /// dataEncipherment (3).
    pub const DATA_ENCIPHERMENT: u16 = 1 << 3;
    /// keyAgreement (4).
    pub const KEY_AGREEMENT: u16 = 1 << 4;
    /// keyCertSign (5).
    pub const KEY_CERT_SIGN: u16 = 1 << 5;
    /// cRLSign (6).
    pub const CRL_SIGN: u16 = 1 << 6;
    /// encipherOnly (7).
    pub const ENCIPHER_ONLY: u16 = 1 << 7;
    /// decipherOnly (8).
    pub const DECIPHER_ONLY: u16 = 1 << 8;
    /// Every bit RFC 5280 names, 0 to 8.
    const DEFINED: u16 = (1 << 9) - 1;

    /// The usages in `bits`, the named bits above or'ed together.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] when no bit is set (RFC 5280 section 4.2.1.3
    /// requires at least one) or a bit above decipherOnly is, which RFC
    /// 5280 does not define.
    pub fn new(bits: u16) -> Result<Self, Error> {
        if bits == 0 || bits & !Self::DEFINED != 0 {
            Err(Error::InvalidValue)
        } else {
            Ok(Self(bits))
        }
    }

    /// The named bits that are set.
    pub fn bits(self) -> u16 {
        self.0
    }

    /// Whether every bit of `usage` is set.
    pub fn contains(self, usage: u16) -> bool {
        self.0 & usage == usage
    }
}

impl ExtensionValue for KeyUsage {
    const OID: ObjectIdentifier = id_ce("2.5.29.15");

    /// A named bit list in DER has no trailing zero bits (X.690 11.2.2).
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let bits: BitString = reader.read()?;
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

    /// Writes the bits up to the last one set, so the encoding is DER. A
    /// `KeyUsage` always has a bit set: [`KeyUsage::new`] and the reader
    /// refuse zero.
    fn encode(&self, writer: &mut Writer) {
        let [low, high] = self.0.to_le_bytes();
        let bytes = [low.reverse_bits(), high.reverse_bits()];
        let used = u16::BITS - self.0.leading_zeros();
        let (octets, width) = if used > 8 { (2, 16) } else { (1, 8) };
        let unused = u8::try_from(width - used).unwrap_or_default();
        if let Ok(bits) = BitString::new(unused, bytes.get(..octets).unwrap_or_default()) {
            writer.write(&bits);
        }
    }
}

/// `ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId`
/// (2.5.29.37).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedKeyUsage(pub Vec<ObjectIdentifier>);

impl ExtendedKeyUsage {
    /// id-kp-serverAuth.
    pub const SERVER_AUTH: ObjectIdentifier = id_ce("1.3.6.1.5.5.7.3.1");
    /// id-kp-clientAuth.
    pub const CLIENT_AUTH: ObjectIdentifier = id_ce("1.3.6.1.5.5.7.3.2");
    /// id-kp-codeSigning.
    pub const CODE_SIGNING: ObjectIdentifier = id_ce("1.3.6.1.5.5.7.3.3");
    /// id-kp-emailProtection.
    pub const EMAIL_PROTECTION: ObjectIdentifier = id_ce("1.3.6.1.5.5.7.3.4");
    /// id-kp-timeStamping.
    pub const TIME_STAMPING: ObjectIdentifier = id_ce("1.3.6.1.5.5.7.3.8");
    /// id-kp-OCSPSigning.
    pub const OCSP_SIGNING: ObjectIdentifier = id_ce("1.3.6.1.5.5.7.3.9");
    /// anyExtendedKeyUsage.
    pub const ANY: ObjectIdentifier = id_ce("2.5.29.37.0");
}

impl ExtensionValue for ExtendedKeyUsage {
    const OID: ObjectIdentifier = id_ce("2.5.29.37");

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut sequence = reader.read_sequence()?;
        let mut purposes = Vec::new();
        while !sequence.is_empty() {
            purposes.push(sequence.read()?);
        }
        non_empty(purposes).map(Self)
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            for purpose in &self.0 {
                w.write(purpose);
            }
        });
    }
}

/// The subject alternative name (2.5.29.17): `GeneralNames`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectAltName(pub Vec<GeneralName>);

impl ExtensionValue for SubjectAltName {
    const OID: ObjectIdentifier = id_ce("2.5.29.17");

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        decode_all(&mut reader.read_sequence()?).map(Self)
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| encode_all(w, &self.0));
    }
}

/// The issuer alternative name (2.5.29.18): `GeneralNames`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerAltName(pub Vec<GeneralName>);

impl ExtensionValue for IssuerAltName {
    const OID: ObjectIdentifier = id_ce("2.5.29.18");

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        decode_all(&mut reader.read_sequence()?).map(Self)
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| encode_all(w, &self.0));
    }
}

/// `SubjectKeyIdentifier ::= KeyIdentifier`, an OCTET STRING (2.5.29.14).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectKeyIdentifier(pub Vec<u8>);

impl SubjectKeyIdentifier {
    /// The identifier of RFC 5280 section 4.2.1.2 method (1), which OpenSSL
    /// writes for `subjectKeyIdentifier=hash`: the SHA-1 of the
    /// subjectPublicKey BIT STRING's bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when `spki` is not a SubjectPublicKeyInfo.
    pub fn from_spki(spki: &[u8]) -> Result<Self, Error> {
        let info = SubjectPublicKeyInfo::from_der(spki).map_err(crate::algorithm::der_error)?;
        Ok(Self(
            Sha1::digest(info.subject_public_key.as_bytes()).to_vec(),
        ))
    }

    /// [`SubjectKeyIdentifier::from_spki`] of the key's
    /// SubjectPublicKeyInfo.
    ///
    /// # Errors
    ///
    /// The errors of [`SubjectKeyIdentifier::from_spki`].
    pub fn from_public_key(key: &PublicKey) -> Result<Self, Error> {
        Self::from_spki(&key.to_der())
    }
}

impl ExtensionValue for SubjectKeyIdentifier {
    const OID: ObjectIdentifier = id_ce("2.5.29.14");

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self(reader.read::<OctetString>()?.as_bytes().to_vec()))
    }

    fn encode(&self, writer: &mut Writer) {
        writer.write(&OctetString::new(&self.0));
    }
}

/// `AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] KeyIdentifier
/// OPTIONAL, authorityCertIssuer [1] GeneralNames OPTIONAL,
/// authorityCertSerialNumber [2] CertificateSerialNumber OPTIONAL }`
/// (2.5.29.35), all IMPLICIT.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthorityKeyIdentifier {
    /// The issuer's subject key identifier.
    pub key_identifier: Option<Vec<u8>>,
    /// The issuer's issuer, and the issuer's serial number below. RFC 5280
    /// requires both or neither.
    pub authority_cert_issuer: Option<Vec<GeneralName>>,
    /// The issuer certificate's serial number.
    pub authority_cert_serial_number: Option<SerialNumber>,
}

impl AuthorityKeyIdentifier {
    /// The fields of the extension value `value` as given, an issuer or a
    /// serial number alone included, which [`ExtensionValue::decode`]
    /// refuses: both oracles still match issuers against such fields.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when `value` does not decode.
    pub(crate) fn read_unpaired(value: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(&[]).encapsulated(value)?;
        let fields = Self::fields(&mut reader)?;
        reader.finish()?;
        Ok(fields)
    }

    fn fields(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut fields = reader.read_sequence()?;
        let key_identifier = fields
            .read_optional_implicit::<OctetString>(0)?
            .map(|octets| octets.as_bytes().to_vec());
        let authority_cert_issuer = fields
            .read_optional_constructed(Tag::context_constructed(1))?
            .map(|mut names| decode_all(&mut names))
            .transpose()?;
        let authority_cert_serial_number = fields
            .read_optional_implicit(2)?
            .map(SerialNumber::from_integer);
        fields.finish()?;
        Ok(Self {
            key_identifier,
            authority_cert_issuer,
            authority_cert_serial_number,
        })
    }
}

impl ExtensionValue for AuthorityKeyIdentifier {
    const OID: ObjectIdentifier = id_ce("2.5.29.35");

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let fields = Self::fields(reader)?;
        if fields.authority_cert_issuer.is_some() != fields.authority_cert_serial_number.is_some() {
            return Err(Error::InvalidValue);
        }
        Ok(fields)
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            if let Some(key_identifier) = &self.key_identifier {
                w.write_implicit(0, &OctetString::new(key_identifier));
            }
            if let Some(names) = &self.authority_cert_issuer {
                w.constructed(Tag::context_constructed(1), |w| encode_all(w, names));
            }
            if let Some(serial) = &self.authority_cert_serial_number {
                w.element(Tag::context(2), serial.as_bytes());
            }
        });
    }
}

/// `GeneralSubtree ::= SEQUENCE { base GeneralName, minimum [0]
/// BaseDistance DEFAULT 0, maximum [1] BaseDistance OPTIONAL }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneralSubtree {
    /// The subtree's root name.
    pub base: GeneralName,
    /// The least distance from the base; RFC 5280 profiles it to 0, and a
    /// subtree read with another value is refused.
    pub minimum: u64,
    /// The greatest distance from the base; RFC 5280 profiles it absent, and
    /// a subtree read with one is refused.
    pub maximum: Option<u64>,
}

impl GeneralSubtree {
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut fields = reader.read_sequence()?;
        let base = GeneralName::decode(&mut fields)?;
        if let GeneralName::IpAddress(octets) = &base
            && octets.len() != 8
            && octets.len() != 32
        {
            return Err(Error::InvalidValue);
        }
        let minimum = match fields.read_optional_implicit::<u64>(0)? {
            Some(0) => return Err(Error::ExplicitDefault),
            Some(minimum) => minimum,
            None => 0,
        };
        let maximum: Option<u64> = fields.read_optional_implicit(1)?;
        fields.finish()?;
        if minimum != 0 || maximum.is_some() {
            return Err(Error::SubtreeDistance);
        }
        Ok(Self {
            base,
            minimum,
            maximum,
        })
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            self.base.encode(w);
            if self.minimum != 0 {
                w.write_implicit(0, &self.minimum);
            }
            if let Some(maximum) = self.maximum {
                w.write_implicit(1, &maximum);
            }
        });
    }
}

/// `NameConstraints ::= SEQUENCE { permittedSubtrees [0] GeneralSubtrees
/// OPTIONAL, excludedSubtrees [1] GeneralSubtrees OPTIONAL }` (2.5.29.30),
/// with an absent list held empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NameConstraints {
    /// The subtrees names must fall in.
    pub permitted: Vec<GeneralSubtree>,
    /// The subtrees names must not fall in.
    pub excluded: Vec<GeneralSubtree>,
}

impl NameConstraints {
    fn decode_subtrees(fields: &mut Reader<'_>, number: u32) -> Result<Vec<GeneralSubtree>, Error> {
        let Some(mut list) = fields.read_optional_constructed(Tag::context_constructed(number))?
        else {
            return Ok(Vec::new());
        };
        let mut subtrees = Vec::new();
        while !list.is_empty() {
            subtrees.push(GeneralSubtree::decode(&mut list)?);
        }
        non_empty(subtrees)
    }

    fn encode_subtrees(writer: &mut Writer, number: u32, subtrees: &[GeneralSubtree]) {
        if !subtrees.is_empty() {
            writer.constructed(Tag::context_constructed(number), |w| {
                for subtree in subtrees {
                    subtree.encode(w);
                }
            });
        }
    }
}

impl ExtensionValue for NameConstraints {
    const OID: ObjectIdentifier = id_ce("2.5.29.30");

    /// RFC 5280 section 4.2.1.10 forbids an empty sequence.
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut fields = reader.read_sequence()?;
        let permitted = Self::decode_subtrees(&mut fields, 0)?;
        let excluded = Self::decode_subtrees(&mut fields, 1)?;
        fields.finish()?;
        if permitted.is_empty() && excluded.is_empty() {
            return Err(Error::InvalidValue);
        }
        Ok(Self {
            permitted,
            excluded,
        })
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            Self::encode_subtrees(w, 0, &self.permitted);
            Self::encode_subtrees(w, 1, &self.excluded);
        });
    }
}

/// `PolicyQualifierInfo ::= SEQUENCE { policyQualifierId OBJECT IDENTIFIER,
/// qualifier ANY }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyQualifier {
    /// The qualifier's type: id-qt-cps or id-qt-unotice in RFC 5280.
    pub id: ObjectIdentifier,
    /// The qualifier element.
    pub qualifier: Any,
}

impl PolicyQualifier {
    /// id-qt-cps: the qualifier is a CPS URI, an IA5String.
    pub const CPS: ObjectIdentifier = id_ce("1.3.6.1.5.5.7.2.1");
    /// id-qt-unotice: the qualifier is a UserNotice.
    pub const USER_NOTICE: ObjectIdentifier = id_ce("1.3.6.1.5.5.7.2.2");

    /// The CPS URI of an id-qt-cps qualifier.
    pub fn cps_uri(&self) -> Option<&str> {
        if self.id != Self::CPS || self.qualifier.tag() != Tag::IA5_STRING {
            return None;
        }
        core::str::from_utf8(self.qualifier.contents())
            .ok()
            .and_then(|text| Ia5String::new(text).ok())
            .map(|text| text.as_str())
    }
}

/// `PolicyInformation ::= SEQUENCE { policyIdentifier CertPolicyId,
/// policyQualifiers SEQUENCE SIZE (1..MAX) OF PolicyQualifierInfo OPTIONAL }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyInformation {
    /// The policy.
    pub policy: ObjectIdentifier,
    /// Its qualifiers; empty when absent.
    pub qualifiers: Vec<PolicyQualifier>,
}

/// `certificatePolicies ::= SEQUENCE SIZE (1..MAX) OF PolicyInformation`
/// (2.5.29.32).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificatePolicies(pub Vec<PolicyInformation>);

impl CertificatePolicies {
    /// anyPolicy (2.5.29.32.0).
    pub const ANY_POLICY: ObjectIdentifier = id_ce("2.5.29.32.0");
}

impl ExtensionValue for CertificatePolicies {
    const OID: ObjectIdentifier = id_ce("2.5.29.32");

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut sequence = reader.read_sequence()?;
        let mut policies = Vec::new();
        let mut seen = alloc::collections::BTreeSet::new();
        while !sequence.is_empty() {
            let mut fields = sequence.read_sequence()?;
            let policy: ObjectIdentifier = fields.read()?;
            let mut qualifiers = Vec::new();
            if let Some(mut list) = fields.read_optional_constructed(Tag::SEQUENCE)? {
                while !list.is_empty() {
                    let mut info = list.read_sequence()?;
                    let id = info.read()?;
                    let qualifier = Any::decode(&mut info)?;
                    info.finish()?;
                    qualifiers.push(PolicyQualifier { id, qualifier });
                }
                qualifiers = non_empty(qualifiers)?;
            }
            fields.finish()?;
            if !seen.insert(policy.as_bytes().to_vec()) {
                return Err(Error::InvalidValue);
            }
            policies.push(PolicyInformation { policy, qualifiers });
        }
        non_empty(policies).map(Self)
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            for information in &self.0 {
                w.sequence(|w| {
                    w.write(&information.policy);
                    if !information.qualifiers.is_empty() {
                        w.sequence(|w| {
                            for qualifier in &information.qualifiers {
                                w.sequence(|w| {
                                    w.write(&qualifier.id);
                                    qualifier.qualifier.encode(w);
                                });
                            }
                        });
                    }
                });
            }
        });
    }
}

/// One `PolicyMappings` entry: `SEQUENCE { issuerDomainPolicy CertPolicyId,
/// subjectDomainPolicy CertPolicyId }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyMapping {
    /// The policy in the issuing CA's domain.
    pub issuer_domain_policy: ObjectIdentifier,
    /// The policy the subject CA's domain takes as equivalent.
    pub subject_domain_policy: ObjectIdentifier,
}

/// `PolicyMappings ::= SEQUENCE SIZE (1..MAX) OF PolicyMapping`
/// (2.5.29.33).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyMappings(pub Vec<PolicyMapping>);

impl ExtensionValue for PolicyMappings {
    const OID: ObjectIdentifier = id_ce("2.5.29.33");

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut sequence = reader.read_sequence()?;
        let mut mappings = Vec::new();
        while !sequence.is_empty() {
            let mut fields = sequence.read_sequence()?;
            let issuer_domain_policy = fields.read()?;
            let subject_domain_policy = fields.read()?;
            fields.finish()?;
            mappings.push(PolicyMapping {
                issuer_domain_policy,
                subject_domain_policy,
            });
        }
        non_empty(mappings).map(Self)
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            for mapping in &self.0 {
                w.sequence(|w| {
                    w.write(&mapping.issuer_domain_policy);
                    w.write(&mapping.subject_domain_policy);
                });
            }
        });
    }
}

/// `PolicyConstraints ::= SEQUENCE { requireExplicitPolicy [0] SkipCerts
/// OPTIONAL, inhibitPolicyMapping [1] SkipCerts OPTIONAL }` (2.5.29.36),
/// both IMPLICIT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyConstraints {
    /// How many more certificates may follow before an explicit policy is
    /// required.
    pub require_explicit_policy: Option<u64>,
    /// How many more certificates may follow before policy mapping stops.
    pub inhibit_policy_mapping: Option<u64>,
}

impl ExtensionValue for PolicyConstraints {
    const OID: ObjectIdentifier = id_ce("2.5.29.36");

    /// RFC 5280 section 4.2.1.11 forbids an empty sequence.
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut fields = reader.read_sequence()?;
        let require_explicit_policy = fields.read_optional_implicit(0)?;
        let inhibit_policy_mapping = fields.read_optional_implicit(1)?;
        fields.finish()?;
        if require_explicit_policy.is_none() && inhibit_policy_mapping.is_none() {
            return Err(Error::InvalidValue);
        }
        Ok(Self {
            require_explicit_policy,
            inhibit_policy_mapping,
        })
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            if let Some(skip) = self.require_explicit_policy {
                w.write_implicit(0, &skip);
            }
            if let Some(skip) = self.inhibit_policy_mapping {
                w.write_implicit(1, &skip);
            }
        });
    }
}

/// `InhibitAnyPolicy ::= SkipCerts`, an INTEGER (2.5.29.54): how many more
/// certificates may follow before anyPolicy stops matching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InhibitAnyPolicy(pub u64);

impl ExtensionValue for InhibitAnyPolicy {
    const OID: ObjectIdentifier = id_ce("2.5.29.54");

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self(reader.read()?))
    }

    fn encode(&self, writer: &mut Writer) {
        writer.write(&self.0);
    }
}

/// `AccessDescription ::= SEQUENCE { accessMethod OBJECT IDENTIFIER,
/// accessLocation GeneralName }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessDescription {
    /// How to reach the information: [`AuthorityInfoAccess::OCSP`] or
    /// [`AuthorityInfoAccess::CA_ISSUERS`].
    pub method: ObjectIdentifier,
    /// Where it is.
    pub location: GeneralName,
}

/// `AuthorityInfoAccessSyntax ::= SEQUENCE SIZE (1..MAX) OF
/// AccessDescription` (1.3.6.1.5.5.7.1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityInfoAccess(pub Vec<AccessDescription>);

impl AuthorityInfoAccess {
    /// id-ad-ocsp.
    pub const OCSP: ObjectIdentifier = id_ce("1.3.6.1.5.5.7.48.1");
    /// id-ad-caIssuers.
    pub const CA_ISSUERS: ObjectIdentifier = id_ce("1.3.6.1.5.5.7.48.2");
}

impl ExtensionValue for AuthorityInfoAccess {
    const OID: ObjectIdentifier = id_ce("1.3.6.1.5.5.7.1.1");

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut sequence = reader.read_sequence()?;
        let mut descriptions = Vec::new();
        while !sequence.is_empty() {
            let mut fields = sequence.read_sequence()?;
            let method = fields.read()?;
            let location = crate::general_name::address(GeneralName::decode(&mut fields)?)?;
            fields.finish()?;
            descriptions.push(AccessDescription { method, location });
        }
        non_empty(descriptions).map(Self)
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            for description in &self.0 {
                w.sequence(|w| {
                    w.write(&description.method);
                    description.location.encode(w);
                });
            }
        });
    }
}

/// Checks the value of an extension that has a view by decoding it, so a
/// certificate being built never holds a value its own reader refuses.
/// Extensions without a view pass.
pub(crate) fn check_known(extension: &crate::Extension) -> Result<(), Error> {
    type Check = fn(&crate::Extension) -> Result<(), Error>;
    fn check<T: ExtensionValue>(extension: &crate::Extension) -> Result<(), Error> {
        extension.decode_value::<T>().map(|_| ())
    }
    let checks: [(ObjectIdentifier, Check); 21] = [
        (crate::CrlNumber::OID, check::<crate::CrlNumber>),
        (
            crate::DeltaCrlIndicator::OID,
            check::<crate::DeltaCrlIndicator>,
        ),
        (
            crate::IssuingDistributionPoint::OID,
            check::<crate::IssuingDistributionPoint>,
        ),
        (crate::FreshestCrl::OID, check::<crate::FreshestCrl>),
        (
            crate::CrlDistributionPoints::OID,
            check::<crate::CrlDistributionPoints>,
        ),
        (crate::CrlReason::OID, check::<crate::CrlReason>),
        (crate::InvalidityDate::OID, check::<crate::InvalidityDate>),
        (
            crate::CertificateIssuer::OID,
            check::<crate::CertificateIssuer>,
        ),
        (
            crate::AuthorityKeyIdentifier::OID,
            check::<AuthorityKeyIdentifier>,
        ),
        (BasicConstraints::OID, check::<BasicConstraints>),
        (KeyUsage::OID, check::<KeyUsage>),
        (ExtendedKeyUsage::OID, check::<ExtendedKeyUsage>),
        (SubjectAltName::OID, check::<SubjectAltName>),
        (IssuerAltName::OID, check::<IssuerAltName>),
        (SubjectKeyIdentifier::OID, check::<SubjectKeyIdentifier>),
        (NameConstraints::OID, check::<NameConstraints>),
        (CertificatePolicies::OID, check::<CertificatePolicies>),
        (PolicyMappings::OID, check::<PolicyMappings>),
        (PolicyConstraints::OID, check::<PolicyConstraints>),
        (InhibitAnyPolicy::OID, check::<InhibitAnyPolicy>),
        (AuthorityInfoAccess::OID, check::<AuthorityInfoAccess>),
    ];
    checks
        .iter()
        .find(|(oid, _)| oid == extension.oid())
        .map_or(Ok(()), |(_, check)| check(extension))
}

/// A SIZE (1..MAX) list.
fn non_empty<T>(list: Vec<T>) -> Result<Vec<T>, Error> {
    if list.is_empty() {
        Err(Error::InvalidValue)
    } else {
        Ok(list)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use oxi_ssl_asn1::{Reader, Writer};

    use super::{
        AuthorityInfoAccess, AuthorityKeyIdentifier, BasicConstraints, CertificatePolicies,
        ExtendedKeyUsage, KeyUsage, NameConstraints, SubjectAltName, SubjectKeyIdentifier,
    };
    use crate::tests::hex;
    use crate::{Error, ExtensionValue};

    fn decode<T: ExtensionValue>(der: &str) -> Result<T, Error> {
        let bytes = hex(der);
        let mut reader = Reader::new(&bytes);
        let value = T::decode(&mut reader)?;
        reader.finish()?;
        Ok(value)
    }

    fn encode<T: ExtensionValue>(value: &T) -> Vec<u8> {
        let mut writer = Writer::new();
        value.encode(&mut writer);
        writer.into_vec()
    }

    #[test]
    fn key_usage_writes_the_bits_up_to_the_last_set() {
        for (bits, der) in [
            (
                KeyUsage::DIGITAL_SIGNATURE | KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN,
                "03020186",
            ),
            (KeyUsage::DIGITAL_SIGNATURE, "03020780"),
            (KeyUsage::ENCIPHER_ONLY, "03020001"),
            (KeyUsage::DECIPHER_ONLY, "0303070080"),
            (
                KeyUsage::KEY_AGREEMENT | KeyUsage::DECIPHER_ONLY,
                "0303070880",
            ),
        ] {
            let usage = KeyUsage::new(bits).expect("a bit is set");
            assert_eq!(encode(&usage), hex(der), "{bits:#x}");
            assert_eq!(decode::<KeyUsage>(der), Ok(usage), "{der}");
        }
    }

    #[test]
    fn key_usage_refuses_what_der_or_rfc_5280_forbids() {
        assert_eq!(KeyUsage::new(0), Err(Error::InvalidValue));
        let trailing_zero = Err(Error::Der(oxi_ssl_asn1::Error::InvalidBitString));
        assert_eq!(decode::<KeyUsage>("03020080"), trailing_zero);
        assert_eq!(decode::<KeyUsage>("0303000100"), trailing_zero);
        assert_eq!(decode::<KeyUsage>("030100"), Err(Error::InvalidValue));
        assert_eq!(decode::<KeyUsage>("030400010101"), Err(Error::InvalidValue));
        // decipherOnly (8) and bit 9, and bits 14 and 15, which RFC 5280
        // does not define.
        assert_eq!(decode::<KeyUsage>("03030680c0"), Err(Error::InvalidValue));
        assert_eq!(decode::<KeyUsage>("0303008003"), Err(Error::InvalidValue));
        assert_eq!(KeyUsage::new(1 << 9), Err(Error::InvalidValue));
    }

    #[test]
    fn basic_constraints_leave_out_their_defaults() {
        let leaf = BasicConstraints {
            ca: false,
            path_len_constraint: None,
        };
        assert_eq!(encode(&leaf), hex("3000"));
        assert_eq!(decode::<BasicConstraints>("3000"), Ok(leaf));
        assert_eq!(
            decode::<BasicConstraints>("30030101ff").map(|bc| bc.ca),
            Ok(true)
        );
        assert_eq!(
            decode::<BasicConstraints>("3003010100"),
            Err(Error::ExplicitDefault)
        );
        assert_eq!(
            decode::<BasicConstraints>("30060101ff020100").map(|bc| bc.path_len_constraint),
            Ok(Some(0))
        );
    }

    #[test]
    fn lists_of_one_or_more_refuse_an_empty_list() {
        assert_eq!(decode::<ExtendedKeyUsage>("3000"), Err(Error::InvalidValue));
        assert_eq!(decode::<SubjectAltName>("3000"), Err(Error::InvalidValue));
        assert_eq!(decode::<NameConstraints>("3000"), Err(Error::InvalidValue));
        assert_eq!(
            decode::<CertificatePolicies>("3000"),
            Err(Error::InvalidValue)
        );
        assert_eq!(
            decode::<AuthorityInfoAccess>("3000"),
            Err(Error::InvalidValue)
        );
        // One policy whose policyQualifiers list is empty.
        assert_eq!(
            decode::<CertificatePolicies>("3008 3006 06022a03 3000"),
            Err(Error::InvalidValue)
        );
        assert!(decode::<CertificatePolicies>("3006 3004 06022a03").is_ok());
    }

    /// Values RFC 5280 forbids, refused before path validation reads them.
    #[test]
    fn values_rfc_5280_forbids_are_refused() {
        // iPAddress of 5 and of 0 octets in a subjectAltName (4.2.1.6).
        assert_eq!(
            decode::<SubjectAltName>("3007 87050102030405"),
            Err(Error::InvalidValue)
        );
        assert_eq!(
            decode::<SubjectAltName>("3002 8700"),
            Err(Error::InvalidValue)
        );
        assert!(decode::<SubjectAltName>("3006 8704c0000201").is_ok());
        // A four-octet iPAddress as a name constraint, which needs a mask (4.2.1.10).
        assert_eq!(
            decode::<NameConstraints>("300a a008 3006 8704c0000200"),
            Err(Error::InvalidValue)
        );
        assert!(decode::<NameConstraints>("300e a00c 300a 8708c0000200ffffff00").is_ok());
        // A subtree with minimum 1 and maximum 2, and with a maximum alone.
        assert_eq!(
            decode::<NameConstraints>("300d a00b 3009 820161 800101 810102"),
            Err(Error::SubtreeDistance)
        );
        assert_eq!(
            decode::<NameConstraints>("300a a008 3006 820161 810102"),
            Err(Error::SubtreeDistance)
        );
        // The same policy twice (4.2.1.4).
        assert_eq!(
            decode::<CertificatePolicies>("300c 3004 06022a03 3004 06022a03"),
            Err(Error::InvalidValue)
        );
        // pathLenConstraint without cA (4.2.1.9).
        assert_eq!(
            decode::<BasicConstraints>("3003 020100"),
            Err(Error::InvalidValue)
        );
        // An access location of 3 octets.
        assert_eq!(
            decode::<AuthorityInfoAccess>("3011 300f 06082b06010505073001 8703010203"),
            Err(Error::InvalidValue)
        );
    }

    #[test]
    fn authority_key_identifier_needs_issuer_and_serial_together() {
        let key_only = decode::<AuthorityKeyIdentifier>("30048002abcd").expect("key only");
        assert_eq!(key_only.key_identifier, Some(hex("abcd")));
        assert_eq!(encode(&key_only), hex("30048002abcd"));
        assert_eq!(
            decode::<AuthorityKeyIdentifier>("30038201 01"),
            Err(Error::InvalidValue)
        );
    }

    #[test]
    fn name_constraints_refuse_a_minimum_written_out() {
        // permittedSubtrees { { dNSName "a", minimum 0 } }
        assert_eq!(
            decode::<NameConstraints>("300aa0083006820161800100"),
            Err(Error::ExplicitDefault)
        );
        let permitted = decode::<NameConstraints>("3007a0053003820161").expect("one subtree");
        assert_eq!(permitted.permitted.len(), 1);
        assert_eq!(encode(&permitted), hex("3007a0053003820161"));
    }

    #[test]
    fn subject_key_identifier_is_sha1_of_the_key_bits() {
        // An Ed25519 SubjectPublicKeyInfo of 32 zero octets.
        let spki = hex(
            "302a300506032b6570032100 0000000000000000000000000000000000000000000000000000000000000000",
        );
        let skid = SubjectKeyIdentifier::from_spki(&spki).expect("SPKI");
        // SHA-1 of 32 zero octets.
        assert_eq!(skid.0, hex("de8a847bff8c343d69b853a215e6ee775ef2ef96"));
        assert_eq!(
            SubjectKeyIdentifier::from_spki(&hex("3000")).map(|skid| skid.0),
            Err(Error::Der(oxi_ssl_asn1::Error::Truncated))
        );
    }
}
