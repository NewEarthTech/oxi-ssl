//! DigestedData, EncryptedData, EnvelopedData, and AuthEnvelopedData (RFC
//! 5652 sections 6 to 8, RFC 5083, RFC 2315 sections 10 to 13).
//! DigestedData builds and verifies here, EncryptedData is read and built
//! as structure, and the enveloped types decrypt through
//! [`crate::decrypt`].

use alloc::vec::Vec;

use oxi_ssl_asn1::{ObjectIdentifier, Tag, Writer};
use oxi_ssl_hash::Algorithm as Digest;
use oxi_ssl_rand::Rng;
use zeroize::Zeroizing;

use crate::algorithm::{self, AlgorithmIdentifier};
use crate::attribute::Attributes;
use crate::ber::BerReader;
use crate::decrypt::{DecryptOptions, DecryptionKey, Envelope};
use crate::signed_data::{
    CertificateChoice, EncapsulatedContentInfo, RevocationInfoChoice, decode_certificates,
    decode_crls,
};
use crate::{ContentInfo, Error, Limits, RecipientInfo, oid};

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

/// OriginatorInfo (RFC 5652 section 6.1): certificates and CRLs the
/// originator sends along.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OriginatorInfo {
    /// The certificates, `[0] IMPLICIT`.
    pub certificates: Option<Vec<CertificateChoice>>,
    /// The CRLs, `[1] IMPLICIT`.
    pub crls: Option<Vec<RevocationInfoChoice>>,
}

/// EnvelopedData (RFC 5652 section 6.1, RFC 2315 section 10.1): content
/// encrypted under a content-encryption key, and that key for each
/// recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopedData {
    pub(crate) version: u64,
    pub(crate) originator_info: Option<OriginatorInfo>,
    pub(crate) recipient_infos: Vec<RecipientInfo>,
    pub(crate) encrypted_content_info: EncryptedContentInfo,
    pub(crate) unprotected_attributes: Option<Attributes>,
}

impl EnvelopedData {
    /// The version (RFC 5652 section 6.1): 0, 2, 3, or 4.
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

    /// Decrypts the content with `key`, as `openssl cms -decrypt` and
    /// `smime -decrypt` do (see [`DecryptionKey`] for how the recipient is
    /// found). `rng` blinds the RSA private operation and draws the random
    /// key of OpenSSL's countermeasure to the million message attack. The
    /// content comes back in a buffer wiped when it is dropped.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedAlgorithm`] and [`Error::InvalidParameters`] for
    /// a content cipher oxi-ssl does not decrypt or parameters it does not
    /// take, [`Error::NoContent`] for detached content not given,
    /// [`Error::NoMatchingRecipient`] when no recipient fits the key, the
    /// recipient's failure when none opens (or, with
    /// [`DecryptOptions::debug`], when a key transport recipient fails),
    /// and [`Error::BadDecrypt`] when the content's padding does not check.
    pub fn decrypt(
        &self,
        key: &DecryptionKey<'_>,
        options: &DecryptOptions<'_>,
        rng: &mut dyn Rng,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        Envelope {
            recipients: &self.recipient_infos,
            content: &self.encrypted_content_info,
            authenticated: None,
        }
        .decrypt(key, options, rng)
    }

    pub(crate) fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&self.version);
            encode_recipients(w, &self.recipient_infos);
            self.encrypted_content_info.encode(w);
            if let Some(attributes) = &self.unprotected_attributes {
                attributes.encode_tagged(w, Tag::context_constructed(1));
            }
        });
    }

    pub(crate) fn decode(reader: &mut BerReader<'_>, limits: &Limits) -> Result<Self, Error> {
        let mut fields = reader.sequence()?;
        let version = fields.small_integer()?;
        let originator_info = decode_originator_info(&mut fields, limits)?;
        let recipient_infos = decode_recipients(&mut fields, limits)?;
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

/// AuthEnvelopedData (RFC 5083): EnvelopedData whose content an
/// authenticated cipher encrypts, with the associated data and the tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthEnvelopedData {
    pub(crate) version: u64,
    pub(crate) originator_info: Option<OriginatorInfo>,
    pub(crate) recipient_infos: Vec<RecipientInfo>,
    pub(crate) auth_encrypted_content_info: EncryptedContentInfo,
    pub(crate) auth_attributes: Option<Attributes>,
    pub(crate) mac: Vec<u8>,
    pub(crate) unauth_attributes: Option<Attributes>,
}

impl AuthEnvelopedData {
    /// The version: always 0.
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
    pub fn auth_encrypted_content_info(&self) -> &EncryptedContentInfo {
        &self.auth_encrypted_content_info
    }

    /// The authAttrs, which the tag covers, if any.
    pub fn auth_attributes(&self) -> Option<&Attributes> {
        self.auth_attributes.as_ref()
    }

    /// The tag.
    pub fn mac(&self) -> &[u8] {
        &self.mac
    }

    /// The unauthAttrs, if any.
    pub fn unauth_attributes(&self) -> Option<&Attributes> {
        self.unauth_attributes.as_ref()
    }

    /// Decrypts the content with `key` and checks its tag, over the DER of
    /// the authAttrs when there are any (RFC 5083 section 2.2), as
    /// [`EnvelopedData::decrypt`] does; a tag that does not check is
    /// [`Error::BadDecrypt`].
    ///
    /// # Errors
    ///
    /// Those of [`EnvelopedData::decrypt`].
    pub fn decrypt(
        &self,
        key: &DecryptionKey<'_>,
        options: &DecryptOptions<'_>,
        rng: &mut dyn Rng,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        Envelope {
            recipients: &self.recipient_infos,
            content: &self.auth_encrypted_content_info,
            authenticated: Some((self.aad(), &self.mac)),
        }
        .decrypt(key, options, rng)
    }

    /// The associated data: the DER of the authAttrs as a SET OF, or none.
    pub(crate) fn aad(&self) -> Vec<u8> {
        self.auth_attributes
            .as_ref()
            .map(Attributes::to_der)
            .unwrap_or_default()
    }

    pub(crate) fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&self.version);
            encode_recipients(w, &self.recipient_infos);
            self.auth_encrypted_content_info.encode(w);
            if let Some(attributes) = &self.auth_attributes {
                attributes.encode_tagged(w, Tag::context_constructed(1));
            }
            w.element(Tag::OCTET_STRING, &self.mac);
            if let Some(attributes) = &self.unauth_attributes {
                attributes.encode_tagged(w, Tag::context_constructed(2));
            }
        });
    }

    pub(crate) fn decode(reader: &mut BerReader<'_>, limits: &Limits) -> Result<Self, Error> {
        let mut fields = reader.sequence()?;
        let version = fields.small_integer()?;
        let originator_info = decode_originator_info(&mut fields, limits)?;
        let recipient_infos = decode_recipients(&mut fields, limits)?;
        let auth_encrypted_content_info = EncryptedContentInfo::decode(&mut fields, limits)?;
        let auth_attributes = decode_attributes(&mut fields, 1, limits)?;
        let mac = fields.octets(None)?;
        let unauth_attributes = decode_attributes(&mut fields, 2, limits)?;
        fields.finish()?;
        Ok(Self {
            version,
            originator_info,
            recipient_infos,
            auth_encrypted_content_info,
            auth_attributes,
            mac,
            unauth_attributes,
        })
    }
}

fn decode_originator_info(
    fields: &mut BerReader<'_>,
    limits: &Limits,
) -> Result<Option<OriginatorInfo>, Error> {
    match fields.read_optional(Tag::context_constructed(0))? {
        Some(tlv) => {
            let mut inner = fields.enter(&tlv)?;
            let certificates = decode_certificates(&mut inner, 0, limits)?;
            let crls = decode_crls(&mut inner, 1, limits)?;
            inner.finish()?;
            Ok(Some(OriginatorInfo { certificates, crls }))
        }
        None => Ok(None),
    }
}

fn decode_recipients(
    fields: &mut BerReader<'_>,
    limits: &Limits,
) -> Result<Vec<RecipientInfo>, Error> {
    let mut set = fields.set()?;
    let mut recipient_infos = Vec::new();
    while !set.is_empty() {
        if recipient_infos.len() >= limits.max_signers {
            return Err(Error::TooManySigners);
        }
        recipient_infos.push(RecipientInfo::decode(&mut set, limits)?);
    }
    Ok(recipient_infos)
}

/// Writes the RecipientInfos as DER sorts a SET OF.
fn encode_recipients(writer: &mut Writer, recipient_infos: &[RecipientInfo]) {
    let mut encodings: Vec<Vec<u8>> = recipient_infos.iter().map(RecipientInfo::to_der).collect();
    encodings.sort();
    writer.set_of(|w| {
        for encoding in &encodings {
            crate::ber::write_der(w, encoding);
        }
    });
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
