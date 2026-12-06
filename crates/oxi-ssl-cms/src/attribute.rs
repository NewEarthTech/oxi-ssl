//! Attributes (RFC 5652 section 5.3): a SET OF Attribute, each an object
//! identifier and a SET OF values, and typed views of the ones CMS
//! defines.

use alloc::vec::Vec;

use oxi_ssl_asn1::{
    DateTime, GeneralizedTime, ObjectIdentifier, OctetString, Primitive, Reader, Tag, UtcTime,
    Writer,
};
use oxi_ssl_hash::Algorithm as Digest;
use oxi_ssl_x509::{Certificate, Name};

use crate::algorithm::{self, AlgorithmIdentifier};
use crate::ber::BerReader;
use crate::{Error, Limits, oid};

/// One attribute: its type and its values, each the DER of one value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    oid: ObjectIdentifier,
    values: Vec<Vec<u8>>,
}

impl Attribute {
    /// An attribute of type `oid` with `values`, each one DER element.
    pub fn new(oid: ObjectIdentifier, values: Vec<Vec<u8>>) -> Self {
        Self { oid, values }
    }

    /// An attribute with one value.
    pub fn single(oid: ObjectIdentifier, value: Vec<u8>) -> Self {
        Self::new(oid, alloc::vec![value])
    }

    /// The attribute's type.
    pub fn oid(&self) -> &ObjectIdentifier {
        &self.oid
    }

    /// The values, each the DER of one element.
    pub fn values(&self) -> &[Vec<u8>] {
        &self.values
    }

    /// The one value of a single-valued attribute.
    fn only_value(&self) -> Option<&[u8]> {
        match self.values.as_slice() {
            [value] => Some(value),
            _ => None,
        }
    }

    /// Writes `Attribute ::= SEQUENCE { attrType, attrValues SET OF }`,
    /// the values in DER order.
    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&self.oid);
            w.set_of(|w| {
                for value in &self.values {
                    crate::ber::write_der(w, value);
                }
            });
        });
    }
}

/// A SET OF Attribute, in the order read or given.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attributes {
    list: Vec<Attribute>,
}

impl Attributes {
    /// The attributes `list`.
    pub fn new(list: Vec<Attribute>) -> Self {
        Self { list }
    }

    /// Every attribute, in the order read.
    pub fn iter(&self) -> impl Iterator<Item = &Attribute> {
        self.list.iter()
    }

    /// How many there are.
    pub fn len(&self) -> usize {
        self.list.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// The first attribute of type `oid`.
    pub fn get(&self, oid: &ObjectIdentifier) -> Option<&Attribute> {
        self.list.iter().find(|attribute| attribute.oid == *oid)
    }

    /// The one value of the one attribute of type `oid`: `None` when the
    /// attribute is missing, repeated, or has other than one value, as
    /// OpenSSL reads the content type, message digest, and signing time.
    fn single_value(&self, oid: &ObjectIdentifier) -> Option<&[u8]> {
        let mut matching = self.list.iter().filter(|attribute| attribute.oid == *oid);
        let attribute = matching.next()?;
        if matching.next().is_some() {
            return None;
        }
        attribute.only_value()
    }

    /// Adds an attribute.
    pub fn push(&mut self, attribute: Attribute) {
        self.list.push(attribute);
    }

    /// The DER of the SET OF, its attributes and their values in DER order:
    /// the bytes a signature over signed attributes covers (RFC 5652
    /// section 5.4). OpenSSL checks a signature over this re-encoding, not
    /// over the bytes as sent, so attributes sent unsorted or in BER still
    /// verify.
    pub fn to_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        self.encode_tagged(&mut writer, Tag::SET);
        writer.into_vec()
    }

    /// Writes the SET OF under `tag`, sorted as DER sorts a SET OF.
    pub(crate) fn encode_tagged(&self, writer: &mut Writer, tag: Tag) {
        let mut encodings: Vec<Vec<u8>> = self
            .list
            .iter()
            .map(|attribute| {
                let mut w = Writer::new();
                attribute.encode(&mut w);
                w.into_vec()
            })
            .collect();
        encodings.sort();
        writer.constructed(tag, |w| {
            for encoding in &encodings {
                crate::ber::write_der(w, encoding);
            }
        });
    }

    /// Reads the attributes inside a SET OF or an IMPLICIT tag over one.
    pub(crate) fn decode(reader: &mut BerReader<'_>, limits: &Limits) -> Result<Self, Error> {
        let mut list = Vec::new();
        while !reader.is_empty() {
            if list.len() >= limits.max_attributes {
                return Err(Error::TooManyAttributes);
            }
            let mut fields = reader.sequence()?;
            let oid: ObjectIdentifier = fields.primitive()?;
            let mut set = fields.set()?;
            let mut values = Vec::new();
            while !set.is_empty() {
                if values.len() >= limits.max_attributes {
                    return Err(Error::TooManyAttributes);
                }
                values.push(algorithm::to_der(&set.read_any()?, limits.max_len)?);
            }
            fields.finish()?;
            list.push(Attribute { oid, values });
        }
        Ok(Self { list })
    }

    /// The content-type attribute's value.
    pub fn content_type(&self) -> Option<ObjectIdentifier> {
        let value = self.single_value(&oid::CONTENT_TYPE)?;
        Reader::new(value).read().ok()
    }

    /// The message-digest attribute's value.
    pub fn message_digest(&self) -> Option<&[u8]> {
        let value = self.single_value(&oid::MESSAGE_DIGEST)?;
        let mut reader = Reader::new(value);
        let octets: OctetString<'_> = reader.read().ok()?;
        reader.finish().ok()?;
        Some(octets.as_bytes())
    }

    /// The signing-time attribute's value, a UTCTime or GeneralizedTime.
    pub fn signing_time(&self) -> Option<DateTime> {
        let value = self.single_value(&oid::SIGNING_TIME)?;
        let mut reader = Reader::new(value);
        match reader.peek_tag().ok()? {
            Some(Tag::UTC_TIME) => reader.read::<UtcTime>().ok().map(|t| t.date_time()),
            Some(Tag::GENERALIZED_TIME) => {
                reader.read::<GeneralizedTime>().ok().map(|t| t.date_time())
            }
            _ => None,
        }
    }

    /// The CMS algorithm protection attribute (RFC 6211), if present.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when its value is not a CMSAlgorithmProtection.
    pub fn algorithm_protection(&self) -> Result<Option<AlgorithmProtection>, Error> {
        let Some(attribute) = self.get(&oid::CMS_ALGORITHM_PROTECTION) else {
            return Ok(None);
        };
        let value = attribute
            .only_value()
            .ok_or(Error::Der(oxi_ssl_asn1::Error::InvalidTag))?;
        AlgorithmProtection::from_der(value).map(Some)
    }

    /// The ESS signing-certificate attribute, version 2 (RFC 5035) or
    /// version 1 (RFC 2634), if present; version 2 first.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when its value does not parse.
    pub fn signing_certificate(&self) -> Result<Option<SigningCertificate>, Error> {
        for (oid, version) in [
            (oid::SIGNING_CERTIFICATE_V2, 2),
            (oid::SIGNING_CERTIFICATE, 1),
        ] {
            if let Some(attribute) = self.get(&oid) {
                let value = attribute
                    .only_value()
                    .ok_or(Error::Der(oxi_ssl_asn1::Error::InvalidTag))?;
                return SigningCertificate::from_der(value, version).map(Some);
            }
        }
        Ok(None)
    }

    /// Whether the attributes keep RFC 5652 section 11's rules as OpenSSL
    /// 4.1.1 checks them, and RFC 6211 section 2's, which it does not
    /// check, as signed attributes when `signed` is set and unsigned ones
    /// otherwise. Signed attributes carry exactly one content type and one
    /// message digest, each with one value, at most one signing time and
    /// one CMS algorithm protection, each with one value, and no
    /// countersignature; unsigned ones carry none of those four.
    pub(crate) fn follows_rules(&self, signed: bool) -> bool {
        let rules: [(&ObjectIdentifier, Occurs); 5] = if signed {
            [
                (&oid::CONTENT_TYPE, Occurs::Once),
                (&oid::MESSAGE_DIGEST, Occurs::Once),
                (&oid::SIGNING_TIME, Occurs::AtMostOnce),
                (&oid::CMS_ALGORITHM_PROTECTION, Occurs::AtMostOnce),
                (&oid::COUNTERSIGNATURE, Occurs::Never),
            ]
        } else {
            [
                (&oid::CONTENT_TYPE, Occurs::Never),
                (&oid::MESSAGE_DIGEST, Occurs::Never),
                (&oid::SIGNING_TIME, Occurs::Never),
                (&oid::CMS_ALGORITHM_PROTECTION, Occurs::Never),
                (&oid::COUNTERSIGNATURE, Occurs::Any),
            ]
        };
        rules.iter().all(|(oid, occurs)| {
            let mut matching = self.list.iter().filter(|a| a.oid == **oid);
            let count = matching.clone().count();
            let single_valued = matching.all(|a| a.values.len() == 1);
            match occurs {
                Occurs::Once => count == 1 && single_valued,
                Occurs::AtMostOnce => count <= 1 && single_valued,
                Occurs::Never => count == 0,
                Occurs::Any => true,
            }
        })
    }
}

/// How often an attribute may appear.
#[derive(Clone, Copy)]
enum Occurs {
    Once,
    AtMostOnce,
    Never,
    Any,
}

/// The value of a content-type attribute.
pub(crate) fn content_type_value(content_type: &ObjectIdentifier) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.write(content_type);
    writer.into_vec()
}

/// The value of a message-digest attribute.
pub(crate) fn message_digest_value(digest: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.write(&OctetString::new(digest));
    writer.into_vec()
}

/// The value of a signing-time attribute: UTCTime from 1950 through 2049,
/// GeneralizedTime otherwise (RFC 5652 section 11.3).
pub(crate) fn signing_time_value(time: DateTime) -> Vec<u8> {
    let mut writer = Writer::new();
    match UtcTime::new(time) {
        Ok(utc) => writer.write(&utc),
        Err(_) => writer.write(&GeneralizedTime::new(time)),
    }
    writer.into_vec()
}

/// The value of OpenSSL 4.1.1's default S/MIME capabilities attribute.
pub(crate) fn smime_capabilities_value() -> Vec<u8> {
    let mut writer = Writer::new();
    writer.sequence(|w| {
        for capability in &oid::DEFAULT_CAPABILITIES {
            w.sequence(|w| w.write(capability));
        }
    });
    writer.into_vec()
}

/// The CMSAlgorithmProtection attribute's value (RFC 6211 section 2): the
/// digest and signature algorithms the signer used, which must equal the
/// SignerInfo's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgorithmProtection {
    /// The digestAlgorithm.
    pub digest_algorithm: AlgorithmIdentifier,
    /// The signatureAlgorithm, `[1] IMPLICIT`.
    pub signature_algorithm: Option<AlgorithmIdentifier>,
    /// The macAlgorithm, `[2] IMPLICIT`, which AuthenticatedData uses.
    pub mac_algorithm: Option<AlgorithmIdentifier>,
}

impl AlgorithmProtection {
    /// Whether the attribute protects a SignerInfo's `digest_algorithm`
    /// and `signature_algorithm` (RFC 6211 section 3.1): it names the same
    /// two, modulo encoding, and no MAC algorithm.
    pub fn protects(
        &self,
        digest_algorithm: &AlgorithmIdentifier,
        signature_algorithm: &AlgorithmIdentifier,
    ) -> bool {
        self.mac_algorithm.is_none()
            && self.digest_algorithm.same_as(digest_algorithm)
            && self
                .signature_algorithm
                .as_ref()
                .is_some_and(|protected| protected.same_as(signature_algorithm))
    }

    /// Parses the attribute's value.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when it is not a CMSAlgorithmProtection.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let limits = Limits::default();
        let mut top = BerReader::new(der, limits.max_depth);
        let mut fields = top.sequence()?;
        top.finish()?;
        let digest_algorithm = AlgorithmIdentifier::decode(&mut fields, der.len())?;
        let implicit = |number: u32, fields: &mut BerReader<'_>| -> Result<_, Error> {
            let Some(tlv) = fields.read_optional(Tag::context_constructed(number))? else {
                return Ok(None);
            };
            let mut sequence = Writer::new();
            sequence.element(Tag::SEQUENCE, tlv.contents());
            let der = sequence.into_vec();
            let mut reader = BerReader::new(&der, limits.max_depth);
            AlgorithmIdentifier::decode(&mut reader, der.len()).map(Some)
        };
        let signature_algorithm = implicit(1, &mut fields)?;
        let mac_algorithm = implicit(2, &mut fields)?;
        fields.finish()?;
        Ok(Self {
            digest_algorithm,
            signature_algorithm,
            mac_algorithm,
        })
    }

    /// The DER of the value.
    pub fn to_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.sequence(|w| {
            self.digest_algorithm.encode(w);
            for (number, algorithm) in [(1, &self.signature_algorithm), (2, &self.mac_algorithm)] {
                if let Some(algorithm) = algorithm {
                    let der = algorithm.to_der();
                    if let Ok(element) = Reader::new(&der).read_element() {
                        w.element(Tag::context_constructed(number), element.contents());
                    }
                }
            }
        });
        writer.into_vec()
    }
}

/// An ESS signing-certificate attribute's value: version 2's
/// SigningCertificateV2 (RFC 5035 section 5.4.1.1) or version 1's
/// SigningCertificate (RFC 2634 section 5.4), which names its hashes
/// SHA-1. The policies are not read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningCertificate {
    /// 1 or 2.
    pub version: u8,
    /// The ESSCertIDs, the signer's certificate first.
    pub certs: Vec<EssCertId>,
}

/// An ESSCertID or ESSCertIDv2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EssCertId {
    /// The hash, SHA-256 when an ESSCertIDv2 leaves it out and SHA-1 in
    /// an ESSCertID.
    pub hash_algorithm: Digest,
    /// The hash of the certificate's DER.
    pub hash: Vec<u8>,
    /// The issuer's directory name and the serial number, if given.
    pub issuer_serial: Option<(Name, Vec<u8>)>,
}

impl EssCertId {
    /// Whether this names `certificate`: its hash matches, and so do the
    /// issuer and serial number when given.
    pub fn matches(&self, certificate: &Certificate) -> bool {
        if algorithm::digest(self.hash_algorithm, certificate.to_der()) != self.hash {
            return false;
        }
        self.issuer_serial.as_ref().is_none_or(|(issuer, serial)| {
            issuer == certificate.issuer() && serial == certificate.serial_number().as_bytes()
        })
    }
}

impl SigningCertificate {
    /// Parses a value of the given version.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when it does not parse, and
    /// [`Error::UnsupportedAlgorithm`] for a hash oxi-ssl lacks.
    pub fn from_der(der: &[u8], version: u8) -> Result<Self, Error> {
        let mut top = Reader::new(der);
        let mut fields = top.read_sequence()?;
        top.finish()?;
        let mut list = fields.read_sequence()?;
        let mut certs = Vec::new();
        while !list.is_empty() {
            let mut id = list.read_sequence()?;
            let hash_algorithm = if version == 2 && id.peek_tag()? == Some(Tag::SEQUENCE) {
                let element = id.read_element()?;
                let mut w = Writer::new();
                w.element(element.tag(), element.contents());
                let der = w.into_vec();
                let mut reader = BerReader::new(&der, 4);
                AlgorithmIdentifier::decode(&mut reader, der.len())?
                    .digest()
                    .ok_or(Error::UnsupportedAlgorithm)?
            } else if version == 2 {
                Digest::Sha256
            } else {
                Digest::Sha1
            };
            let hash: OctetString<'_> = id.read()?;
            let issuer_serial = match id.read_optional_constructed(Tag::SEQUENCE)? {
                Some(issuer_serial) => Some(read_issuer_serial(issuer_serial)?),
                None => None,
            };
            id.finish()?;
            certs.push(EssCertId {
                hash_algorithm,
                hash: hash.as_bytes().to_vec(),
                issuer_serial,
            });
        }
        Ok(Self { version, certs })
    }

    /// The value for `certificate`, hashed with `hash`: version 1 for
    /// SHA-1, version 2 otherwise, whose hash algorithm is left out when it
    /// is SHA-256, its DEFAULT.
    pub(crate) fn value_for(
        certificate: &Certificate,
        hash: Digest,
    ) -> Result<(ObjectIdentifier, Vec<u8>), Error> {
        let version2 = hash != Digest::Sha1;
        let algorithm = AlgorithmIdentifier::for_digest(hash).ok_or(Error::UnsupportedAlgorithm)?;
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.sequence(|w| {
                w.sequence(|w| {
                    if version2 && hash != Digest::Sha256 {
                        algorithm.encode(w);
                    }
                    w.write(&OctetString::new(&algorithm::digest(
                        hash,
                        certificate.to_der(),
                    )));
                    w.sequence(|w| {
                        w.sequence(|w| {
                            w.explicit(4, |w| certificate.issuer().encode(w));
                        });
                        w.element(Tag::INTEGER, certificate.serial_number().as_bytes());
                    });
                });
            });
        });
        let oid = if version2 {
            oid::SIGNING_CERTIFICATE_V2
        } else {
            oid::SIGNING_CERTIFICATE
        };
        Ok((oid, writer.into_vec()))
    }
}

/// Reads `IssuerSerial ::= SEQUENCE { issuer GeneralNames, serialNumber }`,
/// keeping the first directoryName.
fn read_issuer_serial(mut fields: Reader<'_>) -> Result<(Name, Vec<u8>), Error> {
    let mut names = fields.read_sequence()?;
    let mut issuer = None;
    while !names.is_empty() {
        let element = names.read_element()?;
        if element.tag() == Tag::context_constructed(4) && issuer.is_none() {
            issuer = Some(Name::from_der(element.contents())?);
        }
    }
    let serial = fields.read_element()?;
    if serial.tag() != Tag::INTEGER {
        return Err(Error::Der(oxi_ssl_asn1::Error::UnexpectedTag {
            expected: Tag::INTEGER,
            found: serial.tag(),
        }));
    }
    oxi_ssl_asn1::Integer::decode(serial.contents())?;
    fields.finish()?;
    let issuer = issuer.ok_or(Error::Der(oxi_ssl_asn1::Error::InvalidTag))?;
    Ok((issuer, serial.contents().to_vec()))
}
