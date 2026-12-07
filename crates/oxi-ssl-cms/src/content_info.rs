//! ContentInfo (RFC 5652 section 3, RFC 2315 section 7): a content type
//! and its content, the outer layer of every CMS and PKCS #7 message.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use oxi_ssl_asn1::{Class, ObjectIdentifier, Tag, Writer};
use oxi_ssl_rand::Rng;
use zeroize::Zeroizing;

use crate::ber::BerReader;
use crate::enveloped::{AuthEnvelopedData, DigestedData, EncryptedData, EnvelopedData};
use crate::{DecryptOptions, DecryptionKey, Error, Limits, SignedData, oid};

/// The PEM label `openssl cms -outform PEM` writes.
pub const CMS_PEM_LABEL: &str = "CMS";
/// The PEM label `openssl pkcs7`, `smime`, and `crl2pkcs7` write.
pub const PKCS7_PEM_LABEL: &str = "PKCS7";

/// A ContentInfo's content, by its content type.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Content {
    /// `id-data`: the OCTET STRING's octets, segments joined.
    Data(Vec<u8>),
    /// `id-signedData`.
    SignedData(Box<SignedData>),
    /// `id-envelopedData`.
    EnvelopedData(Box<EnvelopedData>),
    /// `id-ct-authEnvelopedData` (RFC 5083).
    AuthEnvelopedData(Box<AuthEnvelopedData>),
    /// `id-digestedData`.
    DigestedData(Box<DigestedData>),
    /// `id-encryptedData`, read as structure.
    EncryptedData(Box<EncryptedData>),
    /// Any other type: the content element's encoding as read, if present.
    Other {
        /// The content type.
        content_type: ObjectIdentifier,
        /// The content element, as read.
        content: Option<Vec<u8>>,
    },
}

impl Content {
    /// Decrypts EnvelopedData or AuthEnvelopedData content with `key`, as
    /// [`ContentInfo::decrypt`] does.
    ///
    /// # Errors
    ///
    /// Those of [`ContentInfo::decrypt`].
    pub fn decrypt(
        &self,
        key: &DecryptionKey<'_>,
        options: &DecryptOptions<'_>,
        rng: &mut dyn Rng,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        match self {
            Self::EnvelopedData(enveloped) => enveloped.decrypt(key, options, rng),
            Self::AuthEnvelopedData(enveloped) => enveloped.decrypt(key, options, rng),
            _ => Err(Error::NotEnveloped),
        }
    }
}

/// A CMS or PKCS #7 message.
///
/// It keeps the bytes it was read from, or that it was built as, and
/// [`ContentInfo::to_ber`] gives them back unchanged, so a message read in
/// BER with indefinite lengths writes back byte for byte. The parsed
/// [`Content`] holds copies of the fields.
///
/// ```
/// use oxi_ssl_cms::{Content, ContentInfo};
///
/// // ContentInfo { id-data, [0] OCTET STRING "hi" }, the shape of
/// // `openssl cms -data_create`, with the OCTET STRING in two segments.
/// let ber = [
///     0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
///     0xa0, 0x80, 0x24, 0x80, 0x04, 0x01, b'h', 0x04, 0x01, b'i', 0x00, 0x00,
///     0x00, 0x00, 0x00, 0x00,
/// ];
/// let message = ContentInfo::from_ber(&ber)?;
/// assert_eq!(message.content(), &Content::Data(b"hi".to_vec()));
/// assert_eq!(message.to_ber(), ber);
/// # Ok::<(), oxi_ssl_cms::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentInfo {
    encoding: Vec<u8>,
    content: Content,
}

impl ContentInfo {
    /// Parses one message, BER or DER, under the default [`Limits`].
    ///
    /// # Errors
    ///
    /// The errors of [`ContentInfo::from_ber_with`].
    pub fn from_ber(ber: &[u8]) -> Result<Self, Error> {
        Self::from_ber_with(ber, &Limits::default())
    }

    /// Parses one message under `limits`. Bytes after the message are
    /// refused.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] past `limits.max_len`,
    /// [`Error::TooManySigners`] and [`Error::TooManyAttributes`] past
    /// their limits, [`Error::Der`] for input that is not the structure, a
    /// nesting past `limits.max_depth` included, and [`Error::X509`] for a
    /// certificate or CRL inside that does not parse.
    pub fn from_ber_with(ber: &[u8], limits: &Limits) -> Result<Self, Error> {
        if ber.len() > limits.max_len {
            return Err(Error::TooLarge);
        }
        Ok(Self {
            content: Self::decode(ber, limits)?,
            encoding: ber.to_vec(),
        })
    }

    /// Parses one message under `limits`, as
    /// [`ContentInfo::from_ber_with`] does, keeping `ber` as the bytes it
    /// was read from rather than a copy of them.
    ///
    /// # Errors
    ///
    /// The errors of [`ContentInfo::from_ber_with`].
    pub fn from_vec_with(ber: Vec<u8>, limits: &Limits) -> Result<Self, Error> {
        if ber.len() > limits.max_len {
            return Err(Error::TooLarge);
        }
        Ok(Self {
            content: Self::decode(&ber, limits)?,
            encoding: ber,
        })
    }

    /// The content of the one message `ber` holds.
    fn decode(ber: &[u8], limits: &Limits) -> Result<Content, Error> {
        let mut top = BerReader::new(ber, limits.max_depth);
        let mut fields = top.sequence()?;
        top.finish()?;
        let content_type: ObjectIdentifier = fields.primitive()?;
        let content = match fields.read_optional(Tag::context_constructed(0))? {
            Some(wrapper) => {
                let mut inner = fields.enter(&wrapper)?;
                let content = decode_content(&content_type, &mut inner, limits)?;
                inner.finish()?;
                content
            }
            None => Content::Other {
                content_type,
                content: None,
            },
        };
        fields.finish()?;
        Ok(content)
    }

    /// Parses the first PEM block labeled `CMS` or `PKCS7`.
    ///
    /// # Errors
    ///
    /// [`Error::Pem`] when there is no such block or it does not decode,
    /// and the errors of [`ContentInfo::from_ber`].
    pub fn from_pem(text: &[u8]) -> Result<Self, Error> {
        let block = [CMS_PEM_LABEL, PKCS7_PEM_LABEL]
            .iter()
            .filter_map(|label| {
                let begin = alloc::format!("-----BEGIN {label}-----");
                text.windows(begin.len())
                    .position(|window| window == begin.as_bytes())
                    .map(|at| (at, *label))
            })
            .min();
        let (_, label) = block.ok_or(Error::Pem(oxi_ssl_pem::Error::NoBlock))?;
        let pem = oxi_ssl_pem::decode_labeled(text, label)?;
        Self::from_ber(pem.contents())
    }

    /// The message as read or built.
    pub fn to_ber(&self) -> &[u8] {
        &self.encoding
    }

    /// The message rewritten as DER, as `openssl cms -cmsout -outform DER`
    /// writes a message it read in BER: every length definite and every
    /// constructed string joined.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when the rewrite fails, which a parsed message never
    /// makes it do.
    pub fn to_der(&self) -> Result<Vec<u8>, Error> {
        Ok(
            oxi_ssl_asn1::ber_to_der(&self.encoding, &[], self.encoding.len().saturating_mul(2))?
                .to_vec(),
        )
    }

    /// The message as PEM under `label`, [`CMS_PEM_LABEL`] or
    /// [`PKCS7_PEM_LABEL`].
    pub fn to_pem(&self, label: &str) -> String {
        String::from(oxi_ssl_pem::encode(label, &self.encoding).as_str())
    }

    /// The content type.
    pub fn content_type(&self) -> ObjectIdentifier {
        match &self.content {
            Content::Data(_) => oid::DATA,
            Content::SignedData(_) => oid::SIGNED_DATA,
            Content::EnvelopedData(_) => oid::ENVELOPED_DATA,
            Content::AuthEnvelopedData(_) => oid::AUTH_ENVELOPED_DATA,
            Content::DigestedData(_) => oid::DIGESTED_DATA,
            Content::EncryptedData(_) => oid::ENCRYPTED_DATA,
            Content::Other { content_type, .. } => content_type.clone(),
        }
    }

    /// The content.
    pub fn content(&self) -> &Content {
        &self.content
    }

    /// The content, the bytes it was read from let go: for a caller that
    /// needs no more than the content of a large message.
    pub fn into_content(self) -> Content {
        self.content
    }

    /// The SignedData, when that is the content.
    pub fn signed_data(&self) -> Option<&SignedData> {
        match &self.content {
            Content::SignedData(signed) => Some(signed),
            _ => None,
        }
    }

    /// Decrypts an EnvelopedData or AuthEnvelopedData message with `key`,
    /// as `openssl cms -decrypt` does: [`EnvelopedData::decrypt`] and
    /// [`AuthEnvelopedData::decrypt`].
    ///
    /// # Errors
    ///
    /// [`Error::NotEnveloped`] for another content type, and the errors of
    /// [`EnvelopedData::decrypt`].
    pub fn decrypt(
        &self,
        key: &DecryptionKey<'_>,
        options: &DecryptOptions<'_>,
        rng: &mut dyn Rng,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.content.decrypt(key, options, rng)
    }

    /// A `data` message holding `content` (`openssl cms -data_create`).
    pub fn data(content: &[u8]) -> Self {
        let mut writer = Writer::new();
        writer.element(Tag::OCTET_STRING, content);
        Self {
            encoding: wrap(&oid::DATA, &writer.into_vec()),
            content: Content::Data(content.to_vec()),
        }
    }

    /// Reads back a message this crate wrote.
    pub(crate) fn from_built(der: Vec<u8>) -> Result<Self, Error> {
        Self::from_vec_with(der, &Limits::unbounded())
    }

    /// The message of type `content_type` around the DER of its content.
    pub(crate) fn wrap(content_type: &ObjectIdentifier, der: &[u8]) -> Result<Self, Error> {
        Self::from_built(wrap(content_type, der))
    }
}

/// The DER of a ContentInfo of type `content_type` around `der`.
fn wrap(content_type: &ObjectIdentifier, der: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.sequence(|w| {
        w.write(content_type);
        w.explicit(0, |w| crate::ber::write_der(w, der));
    });
    writer.into_vec()
}

fn decode_content(
    content_type: &ObjectIdentifier,
    inner: &mut BerReader<'_>,
    limits: &Limits,
) -> Result<Content, Error> {
    Ok(match content_type {
        t if *t == oid::DATA => Content::Data(inner.octets(None)?),
        t if *t == oid::SIGNED_DATA => {
            Content::SignedData(Box::new(SignedData::decode(inner, limits)?))
        }
        t if *t == oid::ENVELOPED_DATA => {
            Content::EnvelopedData(Box::new(EnvelopedData::decode(inner, limits)?))
        }
        t if *t == oid::AUTH_ENVELOPED_DATA => {
            Content::AuthEnvelopedData(Box::new(AuthEnvelopedData::decode(inner, limits)?))
        }
        t if *t == oid::DIGESTED_DATA => {
            Content::DigestedData(Box::new(DigestedData::decode(inner, limits)?))
        }
        t if *t == oid::ENCRYPTED_DATA => {
            Content::EncryptedData(Box::new(EncryptedData::decode(inner, limits)?))
        }
        _ => {
            let element = inner.read_any()?;
            if element.tag().class() == Class::Universal && element.tag().number() == 0 {
                return Err(Error::Der(oxi_ssl_asn1::Error::InvalidTag));
            }
            Content::Other {
                content_type: content_type.clone(),
                content: Some(element.encoding().to_vec()),
            }
        }
    })
}
