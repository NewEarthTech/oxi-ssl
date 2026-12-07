//! SignedData (RFC 5652 section 5, RFC 2315 section 9): the content, the
//! certificates and CRLs that come with it, and one SignerInfo per signer.

use alloc::boxed::Box;
use alloc::vec::Vec;

use oxi_ssl_asn1::{Integer, ObjectIdentifier, Tag, Writer};
use oxi_ssl_x509::{Certificate, CertificateRevocationList, Name, SubjectKeyIdentifier};

use crate::algorithm::AlgorithmIdentifier;
use crate::attribute::Attributes;
use crate::ber::BerReader;
use crate::{Error, Limits, oid};

/// A SignerIdentifier or RecipientIdentifier (RFC 5652 sections 5.3 and
/// 6.2.1): the certificate a signer or recipient uses, by issuer and
/// serial number or by subject key identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateIdentifier {
    /// `IssuerAndSerialNumber`; the serial number is the INTEGER's
    /// contents octets.
    IssuerAndSerialNumber {
        /// The issuer's name.
        issuer: Name,
        /// The serial number's contents octets.
        serial_number: Vec<u8>,
    },
    /// `[0] SubjectKeyIdentifier`.
    SubjectKeyIdentifier(Vec<u8>),
}

impl CertificateIdentifier {
    /// The identifier of `certificate`: its subject key identifier when
    /// `by_key_id` asks for it (`-keyid`), else its issuer and serial.
    ///
    /// # Errors
    ///
    /// [`Error::NoSubjectKeyIdentifier`] when `by_key_id` is set and the
    /// certificate has none, and [`Error::X509`] when the extension does
    /// not parse.
    pub fn for_certificate(certificate: &Certificate, by_key_id: bool) -> Result<Self, Error> {
        if by_key_id {
            let key_id = certificate
                .extensions()
                .find::<SubjectKeyIdentifier>()?
                .ok_or(Error::NoSubjectKeyIdentifier)?;
            return Ok(Self::SubjectKeyIdentifier(key_id.0));
        }
        Ok(Self::IssuerAndSerialNumber {
            issuer: certificate.issuer().clone(),
            serial_number: certificate.serial_number().as_bytes().to_vec(),
        })
    }

    /// Whether `certificate` is the one this identifies.
    pub fn matches(&self, certificate: &Certificate) -> bool {
        match self {
            Self::IssuerAndSerialNumber {
                issuer,
                serial_number,
            } => {
                certificate.serial_number().as_bytes() == serial_number.as_slice()
                    && certificate.issuer().canonical() == issuer.canonical()
            }
            Self::SubjectKeyIdentifier(key_id) => certificate
                .extensions()
                .find::<SubjectKeyIdentifier>()
                .ok()
                .flatten()
                .is_some_and(|found| found.0 == *key_id),
        }
    }

    /// Writes the identifier.
    pub(crate) fn encode(&self, writer: &mut Writer) {
        match self {
            Self::IssuerAndSerialNumber {
                issuer,
                serial_number,
            } => writer.sequence(|w| {
                issuer.encode(w);
                w.element(Tag::INTEGER, serial_number);
            }),
            Self::SubjectKeyIdentifier(key_id) => writer.element(Tag::context(0), key_id),
        }
    }

    pub(crate) fn decode(reader: &mut BerReader<'_>, limits: &Limits) -> Result<Self, Error> {
        if reader.peek_tag()? == Some(Tag::SEQUENCE) {
            let tlv = reader.read(Tag::SEQUENCE)?;
            let mut fields = reader.enter(&tlv)?;
            let name = fields.read_any()?;
            let issuer = Name::from_der(&crate::algorithm::to_der(&name, limits.max_len)?)?;
            let serial = fields.read(Tag::INTEGER)?;
            Integer::new(serial.contents())?;
            fields.finish()?;
            return Ok(Self::IssuerAndSerialNumber {
                issuer,
                serial_number: serial.contents().to_vec(),
            });
        }
        Ok(Self::SubjectKeyIdentifier(reader.octets(Some(0))?))
    }
}

/// EncapsulatedContentInfo (RFC 5652 section 5.2), or the inner
/// ContentInfo of a PKCS #7 SignedData (RFC 2315 section 9.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncapsulatedContentInfo {
    content_type: ObjectIdentifier,
    content: Option<Vec<u8>>,
}

impl EncapsulatedContentInfo {
    /// `content` of type `content_type`, or a detached one.
    pub fn new(content_type: ObjectIdentifier, content: Option<Vec<u8>>) -> Self {
        Self {
            content_type,
            content,
        }
    }

    /// The eContentType.
    pub fn content_type(&self) -> &ObjectIdentifier {
        &self.content_type
    }

    /// The content the digest covers: the eContent OCTET STRING's octets,
    /// its segments joined, or for a PKCS #7 content of another type its
    /// contents octets (RFC 2315 section 9.3). `None` when detached.
    pub fn content(&self) -> Option<&[u8]> {
        self.content.as_deref()
    }

    pub(crate) fn decode(reader: &mut BerReader<'_>) -> Result<Self, Error> {
        let mut fields = reader.sequence()?;
        let content_type: ObjectIdentifier = fields.primitive()?;
        let content = match fields.read_optional(Tag::context_constructed(0))? {
            Some(wrapper) => {
                let mut inner = fields.enter(&wrapper)?;
                let content = match inner.peek_tag()? {
                    Some(tag)
                        if tag.number() == 4 && tag.class() == oxi_ssl_asn1::Class::Universal =>
                    {
                        inner.octets(None)?
                    }
                    _ => inner.read_any()?.contents().to_vec(),
                };
                inner.finish()?;
                Some(content)
            }
            None => None,
        };
        fields.finish()?;
        Ok(Self {
            content_type,
            content,
        })
    }

    pub(crate) fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&self.content_type);
            if let Some(content) = &self.content {
                w.explicit(0, |w| w.element(Tag::OCTET_STRING, content));
            }
        });
    }
}

/// One of the CertificateChoices (RFC 5652 section 10.2.2).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateChoice {
    /// An X.509 certificate.
    Certificate(Box<Certificate>),
    /// An extended certificate, an attribute certificate, or another
    /// format, `[0]` to `[3]`: its encoding as read.
    Other(Vec<u8>),
}

/// One of the RevocationInfoChoices (RFC 5652 section 10.2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RevocationInfoChoice {
    /// An X.509 CRL.
    Crl(Box<CertificateRevocationList>),
    /// `[1] OtherRevocationInfoFormat`: its encoding as read.
    Other(Vec<u8>),
}

/// Reads `[number] IMPLICIT CertificateSet` when present.
pub(crate) fn decode_certificates(
    reader: &mut BerReader<'_>,
    number: u32,
    limits: &Limits,
) -> Result<Option<Vec<CertificateChoice>>, Error> {
    let Some(tlv) = reader.read_optional(Tag::context_constructed(number))? else {
        return Ok(None);
    };
    let mut set = reader.enter(&tlv)?;
    let mut certificates = Vec::new();
    while !set.is_empty() {
        if certificates.len() >= limits.max_certificates {
            return Err(Error::TooManyCertificates);
        }
        let element = set.read_any()?;
        certificates.push(if element.tag() == Tag::SEQUENCE {
            CertificateChoice::Certificate(Box::new(Certificate::from_der(element.encoding())?))
        } else {
            CertificateChoice::Other(element.encoding().to_vec())
        });
    }
    Ok(Some(certificates))
}

/// Reads `[number] IMPLICIT RevocationInfoChoices` when present.
pub(crate) fn decode_crls(
    reader: &mut BerReader<'_>,
    number: u32,
    limits: &Limits,
) -> Result<Option<Vec<RevocationInfoChoice>>, Error> {
    let Some(tlv) = reader.read_optional(Tag::context_constructed(number))? else {
        return Ok(None);
    };
    let mut set = reader.enter(&tlv)?;
    let mut crls = Vec::new();
    while !set.is_empty() {
        if crls.len() >= limits.max_certificates {
            return Err(Error::TooManyCertificates);
        }
        let element = set.read_any()?;
        crls.push(if element.tag() == Tag::SEQUENCE {
            RevocationInfoChoice::Crl(Box::new(CertificateRevocationList::from_der(
                element.encoding(),
            )?))
        } else {
            RevocationInfoChoice::Other(element.encoding().to_vec())
        });
    }
    Ok(Some(crls))
}

/// One signer (RFC 5652 section 5.3, RFC 2315 section 9.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerInfo {
    version: u64,
    sid: CertificateIdentifier,
    digest_algorithm: AlgorithmIdentifier,
    signed_attributes: Option<Attributes>,
    signature_algorithm: AlgorithmIdentifier,
    signature: Vec<u8>,
    unsigned_attributes: Option<Attributes>,
}

impl SignerInfo {
    pub(crate) fn new(
        sid: CertificateIdentifier,
        digest_algorithm: AlgorithmIdentifier,
        signed_attributes: Option<Attributes>,
        signature_algorithm: AlgorithmIdentifier,
        signature: Vec<u8>,
        unsigned_attributes: Option<Attributes>,
    ) -> Self {
        let version = match sid {
            CertificateIdentifier::SubjectKeyIdentifier(_) => 3,
            CertificateIdentifier::IssuerAndSerialNumber { .. } => 1,
        };
        Self {
            version,
            sid,
            digest_algorithm,
            signed_attributes,
            signature_algorithm,
            signature,
            unsigned_attributes,
        }
    }

    /// The version: 1 with an issuer and serial number, 3 with a subject
    /// key identifier.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Which certificate signed.
    pub fn sid(&self) -> &CertificateIdentifier {
        &self.sid
    }

    /// The digestAlgorithm.
    pub fn digest_algorithm(&self) -> &AlgorithmIdentifier {
        &self.digest_algorithm
    }

    /// The signed attributes, if any.
    pub fn signed_attributes(&self) -> Option<&Attributes> {
        self.signed_attributes.as_ref()
    }

    /// The signatureAlgorithm.
    pub fn signature_algorithm(&self) -> &AlgorithmIdentifier {
        &self.signature_algorithm
    }

    /// The signature's bytes.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// The unsigned attributes, if any.
    pub fn unsigned_attributes(&self) -> Option<&Attributes> {
        self.unsigned_attributes.as_ref()
    }

    pub(crate) fn decode(reader: &mut BerReader<'_>, limits: &Limits) -> Result<Self, Error> {
        let mut fields = reader.sequence()?;
        let version = fields.small_integer()?;
        let sid = CertificateIdentifier::decode(&mut fields, limits)?;
        let digest_algorithm = AlgorithmIdentifier::decode(&mut fields, limits.max_len)?;
        let signed_attributes = match fields.read_optional(Tag::context_constructed(0))? {
            Some(tlv) => Some(Attributes::decode(&mut fields.enter(&tlv)?, limits)?),
            None => None,
        };
        let signature_algorithm = AlgorithmIdentifier::decode(&mut fields, limits.max_len)?;
        let signature = fields.octets(None)?;
        let unsigned_attributes = match fields.read_optional(Tag::context_constructed(1))? {
            Some(tlv) => Some(Attributes::decode(&mut fields.enter(&tlv)?, limits)?),
            None => None,
        };
        fields.finish()?;
        Ok(Self {
            version,
            sid,
            digest_algorithm,
            signed_attributes,
            signature_algorithm,
            signature,
            unsigned_attributes,
        })
    }

    pub(crate) fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&self.version);
            self.sid.encode(w);
            self.digest_algorithm.encode(w);
            if let Some(attributes) = &self.signed_attributes {
                attributes.encode_tagged(w, Tag::context_constructed(0));
            }
            self.signature_algorithm.encode(w);
            w.element(Tag::OCTET_STRING, &self.signature);
            if let Some(attributes) = &self.unsigned_attributes {
                attributes.encode_tagged(w, Tag::context_constructed(1));
            }
        });
    }
}

/// SignedData (RFC 5652 section 5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedData {
    version: u64,
    digest_algorithms: Vec<AlgorithmIdentifier>,
    encapsulated: EncapsulatedContentInfo,
    certificates: Option<Vec<CertificateChoice>>,
    crls: Option<Vec<RevocationInfoChoice>>,
    signer_infos: Vec<SignerInfo>,
}

impl SignedData {
    /// The version.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The digestAlgorithms.
    pub fn digest_algorithms(&self) -> &[AlgorithmIdentifier] {
        &self.digest_algorithms
    }

    /// The encapsulated content.
    pub fn encapsulated_content(&self) -> &EncapsulatedContentInfo {
        &self.encapsulated
    }

    /// The certificates field, `None` when it is absent.
    pub fn certificate_choices(&self) -> Option<&[CertificateChoice]> {
        self.certificates.as_deref()
    }

    /// The X.509 certificates the message carries, in the order read.
    pub fn certificates(&self) -> impl Iterator<Item = &Certificate> {
        self.certificates
            .iter()
            .flatten()
            .filter_map(|choice| match choice {
                CertificateChoice::Certificate(certificate) => Some(&**certificate),
                CertificateChoice::Other(_) => None,
            })
    }

    /// The crls field, `None` when it is absent.
    pub fn crl_choices(&self) -> Option<&[RevocationInfoChoice]> {
        self.crls.as_deref()
    }

    /// The X.509 CRLs the message carries, in the order read.
    pub fn crls(&self) -> impl Iterator<Item = &CertificateRevocationList> {
        self.crls
            .iter()
            .flatten()
            .filter_map(|choice| match choice {
                RevocationInfoChoice::Crl(crl) => Some(&**crl),
                RevocationInfoChoice::Other(_) => None,
            })
    }

    /// The signers.
    pub fn signer_infos(&self) -> &[SignerInfo] {
        &self.signer_infos
    }

    pub(crate) fn decode(reader: &mut BerReader<'_>, limits: &Limits) -> Result<Self, Error> {
        let mut fields = reader.sequence()?;
        let version = fields.small_integer()?;
        let mut digests = fields.set()?;
        let mut digest_algorithms = Vec::new();
        while !digests.is_empty() {
            if digest_algorithms.len() >= limits.max_signers {
                return Err(Error::TooManySigners);
            }
            digest_algorithms.push(AlgorithmIdentifier::decode(&mut digests, limits.max_len)?);
        }
        let encapsulated = EncapsulatedContentInfo::decode(&mut fields)?;
        let certificates = decode_certificates(&mut fields, 0, limits)?;
        let crls = decode_crls(&mut fields, 1, limits)?;
        let mut signers = fields.set()?;
        let mut signer_infos = Vec::new();
        while !signers.is_empty() {
            if signer_infos.len() >= limits.max_signers {
                return Err(Error::TooManySigners);
            }
            signer_infos.push(SignerInfo::decode(&mut signers, limits)?);
        }
        fields.finish()?;
        Ok(Self {
            version,
            digest_algorithms,
            encapsulated,
            certificates,
            crls,
            signer_infos,
        })
    }

    /// The SignedData of a message built here: the digest algorithms and
    /// signers in DER order, and the version RFC 5652 section 5.1 gives it.
    /// A SignedData of these fields, its digest algorithms sorted and
    /// without repeats and its version the lowest RFC 5652 section 5.1
    /// allows; `key_id_signers` counts as a SignerInfo of version 3, for a
    /// message whose signers have yet to sign.
    pub(crate) fn assemble(
        mut digest_algorithms: Vec<AlgorithmIdentifier>,
        encapsulated: EncapsulatedContentInfo,
        certificates: Option<Vec<CertificateChoice>>,
        crls: Option<Vec<RevocationInfoChoice>>,
        signer_infos: Vec<SignerInfo>,
        key_id_signers: bool,
    ) -> Self {
        digest_algorithms.sort_by_key(AlgorithmIdentifier::to_der);
        digest_algorithms.dedup();
        let other = |choice: &CertificateChoice, number: u8| matches!(choice, CertificateChoice::Other(der) if der.first() == Some(&(0xa0 | number)));
        let certs = certificates.iter().flatten();
        let version = if certs.clone().any(|c| other(c, 3))
            || crls
                .iter()
                .flatten()
                .any(|c| matches!(c, RevocationInfoChoice::Other(_)))
        {
            5
        } else if certs.clone().any(|c| other(c, 2)) {
            4
        } else if certs.clone().any(|c| other(c, 1))
            || key_id_signers
            || signer_infos.iter().any(|s| s.version == 3)
            || encapsulated.content_type != oid::DATA
        {
            3
        } else {
            1
        };
        Self {
            version,
            digest_algorithms,
            encapsulated,
            certificates,
            crls,
            signer_infos,
        }
    }

    pub(crate) fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&self.version);
            w.set_of(|w| {
                for algorithm in &self.digest_algorithms {
                    algorithm.encode(w);
                }
            });
            self.encapsulated.encode(w);
            if let Some(certificates) = &self.certificates {
                write_sorted(
                    w,
                    0,
                    certificates.iter().map(|choice| match choice {
                        CertificateChoice::Certificate(certificate) => certificate.to_der(),
                        CertificateChoice::Other(der) => der,
                    }),
                );
            }
            if let Some(crls) = &self.crls {
                write_sorted(
                    w,
                    1,
                    crls.iter().map(|choice| match choice {
                        RevocationInfoChoice::Crl(crl) => crl.to_der(),
                        RevocationInfoChoice::Other(der) => der,
                    }),
                );
            }
            let mut signers: Vec<Vec<u8>> = self
                .signer_infos
                .iter()
                .map(|signer| {
                    let mut w = Writer::new();
                    signer.encode(&mut w);
                    w.into_vec()
                })
                .collect();
            signers.sort();
            w.constructed(Tag::SET, |w| {
                for signer in &signers {
                    crate::ber::write_der(w, signer);
                }
            });
        });
    }
}

/// Writes `[number] IMPLICIT SET OF` the DER elements `elements`, in DER
/// order, as OpenSSL writes the certificates and CRLs.
fn write_sorted<'a>(writer: &mut Writer, number: u32, elements: impl Iterator<Item = &'a [u8]>) {
    let mut sorted: Vec<&[u8]> = elements.collect();
    sorted.sort();
    writer.constructed(Tag::context_constructed(number), |w| {
        for element in sorted {
            crate::ber::write_der(w, element);
        }
    });
}
