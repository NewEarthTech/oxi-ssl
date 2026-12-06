//! DigestedData, EncryptedData, and EnvelopedData (RFC 5652 sections 6 to
//! 8, RFC 2315 sections 10 to 13). DigestedData builds and verifies here;
//! the other two are read and built as structure, and their decryption
//! comes with the recipient kinds.

use alloc::boxed::Box;
use alloc::vec::Vec;

use oxi_ssl_asn1::{ObjectIdentifier, Tag, Writer};
use oxi_ssl_hash::Algorithm as Digest;

use crate::algorithm::{self, AlgorithmIdentifier};
use crate::attribute::Attributes;
use crate::ber::BerReader;
use crate::signed_data::{
    CertificateChoice, CertificateIdentifier, EncapsulatedContentInfo, RevocationInfoChoice,
    decode_certificates, decode_crls,
};
use crate::{ContentInfo, Error, Limits, oid};

/// DigestedData (RFC 5652 section 7): content and its digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestedData {
    version: u64,
    digest_algorithm: AlgorithmIdentifier,
    encapsulated: EncapsulatedContentInfo,
    digest: Vec<u8>,
}

impl DigestedData {
    /// The version: 0 for `data` content, 2 otherwise.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The digestAlgorithm.
    pub fn digest_algorithm(&self) -> &AlgorithmIdentifier {
        &self.digest_algorithm
    }

    /// The content.
    pub fn encapsulated_content(&self) -> &EncapsulatedContentInfo {
        &self.encapsulated
    }

    /// The digest as sent.
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }

    /// A DigestedData message over `content` of type `content_type`
    /// (`openssl cms -digest_create`).
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedAlgorithm`] for a digest CMS names no
    /// identifier for.
    pub fn build(
        content_type: ObjectIdentifier,
        content: &[u8],
        digest: Digest,
    ) -> Result<ContentInfo, Error> {
        let digest_algorithm =
            AlgorithmIdentifier::for_digest(digest).ok_or(Error::UnsupportedAlgorithm)?;
        let version = if content_type == oid::DATA { 0 } else { 2 };
        let value = Self {
            version,
            digest_algorithm,
            digest: algorithm::digest(digest, content),
            encapsulated: EncapsulatedContentInfo::new(content_type, Some(content.to_vec())),
        };
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.write(&value.version);
            value.digest_algorithm.encode(w);
            value.encapsulated.encode(w);
            w.element(Tag::OCTET_STRING, &value.digest);
        });
        ContentInfo::wrap(&oid::DIGESTED_DATA, &writer.into_vec())
    }

    /// Checks the digest against the content, or against `detached` when
    /// the message holds none (`openssl cms -digest_verify`), and gives the
    /// content.
    ///
    /// # Errors
    ///
    /// [`Error::NoContent`] without content, [`Error::UnsupportedAlgorithm`]
    /// for an unknown digest, and [`Error::DigestMismatch`] when it differs.
    pub fn verify<'a>(&'a self, detached: Option<&'a [u8]>) -> Result<&'a [u8], Error> {
        let content = self
            .encapsulated
            .content()
            .or(detached)
            .ok_or(Error::NoContent)?;
        let digest = self
            .digest_algorithm
            .digest()
            .ok_or(Error::UnsupportedAlgorithm)?;
        if algorithm::digest(digest, content) == self.digest {
            Ok(content)
        } else {
            Err(Error::DigestMismatch)
        }
    }

    pub(crate) fn decode(reader: &mut BerReader<'_>, limits: &Limits) -> Result<Self, Error> {
        let mut fields = reader.sequence()?;
        let version = fields.small_integer()?;
        let digest_algorithm = AlgorithmIdentifier::decode(&mut fields, limits.max_len)?;
        let encapsulated = EncapsulatedContentInfo::decode(&mut fields)?;
        let digest = fields.octets(None)?;
        fields.finish()?;
        Ok(Self {
            version,
            digest_algorithm,
            encapsulated,
            digest,
        })
    }
}

/// EncryptedContentInfo (RFC 5652 section 6.1): the type of the content,
/// how it was encrypted, and the ciphertext, which may be detached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedContentInfo {
    content_type: ObjectIdentifier,
    content_encryption_algorithm: AlgorithmIdentifier,
    encrypted_content: Option<Vec<u8>>,
}

impl EncryptedContentInfo {
    /// `encrypted_content` of type `content_type` under `algorithm`.
    pub fn new(
        content_type: ObjectIdentifier,
        algorithm: AlgorithmIdentifier,
        encrypted_content: Option<Vec<u8>>,
    ) -> Self {
        Self {
            content_type,
            content_encryption_algorithm: algorithm,
            encrypted_content,
        }
    }

    /// The type of the plaintext.
    pub fn content_type(&self) -> &ObjectIdentifier {
        &self.content_type
    }

    /// The contentEncryptionAlgorithm, its parameters the IV or nonce.
    pub fn content_encryption_algorithm(&self) -> &AlgorithmIdentifier {
        &self.content_encryption_algorithm
    }

    /// The ciphertext, segments joined; `None` when detached.
    pub fn encrypted_content(&self) -> Option<&[u8]> {
        self.encrypted_content.as_deref()
    }

    pub(crate) fn decode(reader: &mut BerReader<'_>, limits: &Limits) -> Result<Self, Error> {
        let mut fields = reader.sequence()?;
        let content_type: ObjectIdentifier = fields.primitive()?;
        let content_encryption_algorithm =
            AlgorithmIdentifier::decode(&mut fields, limits.max_len)?;
        let encrypted_content = fields.optional_octets(Some(0))?;
        fields.finish()?;
        Ok(Self {
            content_type,
            content_encryption_algorithm,
            encrypted_content,
        })
    }

    pub(crate) fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&self.content_type);
            self.content_encryption_algorithm.encode(w);
            if let Some(content) = &self.encrypted_content {
                w.element(Tag::context(0), content);
            }
        });
    }
}

/// EncryptedData (RFC 5652 section 8): content encrypted under a key the
/// parties share by other means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedData {
    version: u64,
    encrypted_content_info: EncryptedContentInfo,
    unprotected_attributes: Option<Attributes>,
}

impl EncryptedData {
    /// The version: 0, or 2 with unprotected attributes.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The encrypted content.
    pub fn encrypted_content_info(&self) -> &EncryptedContentInfo {
        &self.encrypted_content_info
    }

    /// The unprotectedAttrs, if any.
    pub fn unprotected_attributes(&self) -> Option<&Attributes> {
        self.unprotected_attributes.as_ref()
    }

    /// An EncryptedData message around `encrypted_content_info`, whose
    /// ciphertext the caller made.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] only when a parameter or attribute given is not DER.
    pub fn build(
        encrypted_content_info: EncryptedContentInfo,
        unprotected_attributes: Option<Attributes>,
    ) -> Result<ContentInfo, Error> {
        let value = Self {
            version: if unprotected_attributes.is_some() {
                2
            } else {
                0
            },
            encrypted_content_info,
            unprotected_attributes,
        };
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.write(&value.version);
            value.encrypted_content_info.encode(w);
            if let Some(attributes) = &value.unprotected_attributes {
                attributes.encode_tagged(w, Tag::context_constructed(1));
            }
        });
        ContentInfo::wrap(&oid::ENCRYPTED_DATA, &writer.into_vec())
    }

    pub(crate) fn decode(reader: &mut BerReader<'_>, limits: &Limits) -> Result<Self, Error> {
        let mut fields = reader.sequence()?;
        let version = fields.small_integer()?;
        let encrypted_content_info = EncryptedContentInfo::decode(&mut fields, limits)?;
        let unprotected_attributes = decode_attributes(&mut fields, 1, limits)?;
        fields.finish()?;
        Ok(Self {
            version,
            encrypted_content_info,
            unprotected_attributes,
        })
    }
}

/// Reads `[number] IMPLICIT Attributes` when present.
fn decode_attributes(
    reader: &mut BerReader<'_>,
    number: u32,
    limits: &Limits,
) -> Result<Option<Attributes>, Error> {
    match reader.read_optional(Tag::context_constructed(number))? {
        Some(tlv) => Ok(Some(Attributes::decode(&mut reader.enter(&tlv)?, limits)?)),
        None => Ok(None),
    }
}

/// KeyTransRecipientInfo (RFC 5652 section 6.2.1, RFC 2315 section 10.2):
/// the content-encryption key encrypted to a recipient's public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyTransRecipientInfo {
    version: u64,
    rid: CertificateIdentifier,
    key_encryption_algorithm: AlgorithmIdentifier,
    encrypted_key: Vec<u8>,
}

impl KeyTransRecipientInfo {
    /// The version: 0 with an issuer and serial number, 2 with a subject
    /// key identifier.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The recipient's certificate.
    pub fn rid(&self) -> &CertificateIdentifier {
        &self.rid
    }

    /// The keyEncryptionAlgorithm.
    pub fn key_encryption_algorithm(&self) -> &AlgorithmIdentifier {
        &self.key_encryption_algorithm
    }

    /// The encrypted content-encryption key.
    pub fn encrypted_key(&self) -> &[u8] {
        &self.encrypted_key
    }
}

/// A RecipientInfo (RFC 5652 section 6.2): how one recipient recovers the
/// content-encryption key. Key transport reads into its fields; key
/// agreement, KEK, password, and other recipients (KEMRecipientInfo for
/// ML-KEM among them, RFC 9629) keep their encoding as read until their
/// types come.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecipientInfo {
    /// `ktri`.
    KeyTransport(Box<KeyTransRecipientInfo>),
    /// `kari [1]`, `kekri [2]`, `pwri [3]`, or `ori [4]`: its tag number
    /// and its encoding as read.
    Other {
        /// The CHOICE's tag number.
        tag_number: u32,
        /// The element as read.
        encoding: Vec<u8>,
    },
}

impl RecipientInfo {
    fn decode(reader: &mut BerReader<'_>, limits: &Limits) -> Result<Self, Error> {
        let tlv = reader.read_any()?;
        if tlv.tag() != Tag::SEQUENCE {
            if tlv.tag().class() != oxi_ssl_asn1::Class::ContextSpecific
                || !tlv.tag().is_constructed()
                || !(1..=4).contains(&tlv.tag().number())
            {
                return Err(Error::Der(oxi_ssl_asn1::Error::UnexpectedTag {
                    expected: Tag::SEQUENCE,
                    found: tlv.tag(),
                }));
            }
            return Ok(Self::Other {
                tag_number: tlv.tag().number(),
                encoding: tlv.encoding().to_vec(),
            });
        }
        let mut fields = reader.enter(&tlv)?;
        let version = fields.small_integer()?;
        let rid = CertificateIdentifier::decode(&mut fields, limits)?;
        let key_encryption_algorithm = AlgorithmIdentifier::decode(&mut fields, limits.max_len)?;
        let encrypted_key = fields.octets(None)?;
        fields.finish()?;
        Ok(Self::KeyTransport(Box::new(KeyTransRecipientInfo {
            version,
            rid,
            key_encryption_algorithm,
            encrypted_key,
        })))
    }
}

/// OriginatorInfo (RFC 5652 section 6.1): certificates and CRLs the
/// originator sends along.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OriginatorInfo {
    /// The certificates, `[0] IMPLICIT`.
    pub certificates: Option<Vec<CertificateChoice>>,
    /// The CRLs, `[1] IMPLICIT`.
    pub crls: Option<Vec<RevocationInfoChoice>>,
}

/// EnvelopedData (RFC 5652 section 6.1, RFC 2315 section 10.1), read as
/// structure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopedData {
    version: u64,
    originator_info: Option<OriginatorInfo>,
    recipient_infos: Vec<RecipientInfo>,
    encrypted_content_info: EncryptedContentInfo,
    unprotected_attributes: Option<Attributes>,
}

impl EnvelopedData {
    /// The version.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The originatorInfo, if any.
    pub fn originator_info(&self) -> Option<&OriginatorInfo> {
        self.originator_info.as_ref()
    }

    /// The recipients.
    pub fn recipient_infos(&self) -> &[RecipientInfo] {
        &self.recipient_infos
    }

    /// The encrypted content.
    pub fn encrypted_content_info(&self) -> &EncryptedContentInfo {
        &self.encrypted_content_info
    }

    /// The unprotectedAttrs, if any.
    pub fn unprotected_attributes(&self) -> Option<&Attributes> {
        self.unprotected_attributes.as_ref()
    }

    pub(crate) fn decode(reader: &mut BerReader<'_>, limits: &Limits) -> Result<Self, Error> {
        let mut fields = reader.sequence()?;
        let version = fields.small_integer()?;
        let originator_info = match fields.read_optional(Tag::context_constructed(0))? {
            Some(tlv) => {
                let mut inner = fields.enter(&tlv)?;
                let certificates = decode_certificates(&mut inner, 0, limits)?;
                let crls = decode_crls(&mut inner, 1, limits)?;
                inner.finish()?;
                Some(OriginatorInfo { certificates, crls })
            }
            None => None,
        };
        let mut set = fields.set()?;
        let mut recipient_infos = Vec::new();
        while !set.is_empty() {
            if recipient_infos.len() >= limits.max_signers {
                return Err(Error::TooManySigners);
            }
            recipient_infos.push(RecipientInfo::decode(&mut set, limits)?);
        }
        let encrypted_content_info = EncryptedContentInfo::decode(&mut fields, limits)?;
        let unprotected_attributes = decode_attributes(&mut fields, 1, limits)?;
        fields.finish()?;
        Ok(Self {
            version,
            originator_info,
            recipient_infos,
            encrypted_content_info,
            unprotected_attributes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Content;

    #[test]
    fn a_digested_message_verifies_its_own_content_only() {
        let message = DigestedData::build(oid::DATA, b"abc", Digest::Sha256).expect("built");
        let Content::DigestedData(digested) = message.content() else {
            panic!("not DigestedData");
        };
        assert_eq!(digested.verify(None), Ok(&b"abc"[..]));
        let mut changed = message.to_ber().to_vec();
        let at = changed
            .windows(3)
            .position(|window| window == b"abc")
            .expect("content");
        changed[at] ^= 1;
        let changed = ContentInfo::from_ber(&changed).expect("parses");
        let Content::DigestedData(digested) = changed.content() else {
            panic!("not DigestedData");
        };
        assert_eq!(digested.verify(None), Err(Error::DigestMismatch));
    }
}
