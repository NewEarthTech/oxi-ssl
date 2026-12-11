//! SafeBags (RFC 7292, section 4.2) and their attributes.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_asn1::{Class, Element, ObjectIdentifier, OctetString, Reader, Tag, Writer};
use oxi_ssl_rand::Rng;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::Error;
use super::scheme::EncryptionScheme;
use crate::encrypted::Padding;
use crate::{
    AlgorithmIdentifier, DecodeOptions, EncryptedPrivateKeyInfo, PrivateKey, PrivateKeyInfo,
};

const fn bag_oid(number: u8) -> ObjectIdentifier {
    match number {
        1 => ObjectIdentifier::from_dotted("1.2.840.113549.1.12.10.1.1"),
        2 => ObjectIdentifier::from_dotted("1.2.840.113549.1.12.10.1.2"),
        3 => ObjectIdentifier::from_dotted("1.2.840.113549.1.12.10.1.3"),
        4 => ObjectIdentifier::from_dotted("1.2.840.113549.1.12.10.1.4"),
        5 => ObjectIdentifier::from_dotted("1.2.840.113549.1.12.10.1.5"),
        _ => ObjectIdentifier::from_dotted("1.2.840.113549.1.12.10.1.6"),
    }
}

/// `keyBag`.
const KEY_BAG: ObjectIdentifier = bag_oid(1);
/// `pkcs8ShroudedKeyBag`.
const SHROUDED_KEY_BAG: ObjectIdentifier = bag_oid(2);
/// `certBag`.
const CERT_BAG: ObjectIdentifier = bag_oid(3);
/// `crlBag`.
const CRL_BAG: ObjectIdentifier = bag_oid(4);
/// `secretBag`.
const SECRET_BAG: ObjectIdentifier = bag_oid(5);
/// `safeContentsBag`.
const SAFE_CONTENTS_BAG: ObjectIdentifier = bag_oid(6);

/// `x509Certificate` (PKCS #9).
pub const X509_CERTIFICATE: ObjectIdentifier =
    ObjectIdentifier::from_dotted("1.2.840.113549.1.9.22.1");
/// `x509CRL` (PKCS #9).
pub const X509_CRL: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.9.23.1");
/// `friendlyName` (PKCS #9): a BMPString.
pub const FRIENDLY_NAME: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.9.20");
/// `localKeyId` (PKCS #9): an OCTET STRING.
pub const LOCAL_KEY_ID: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.9.21");
/// Java's trusted key usage attribute, which `-jdktrust` writes: the object
/// identifiers of the uses a certificate is trusted for.
pub const TRUSTED_KEY_USAGE: ObjectIdentifier =
    ObjectIdentifier::from_dotted("2.16.840.1.113894.746875.1.1");
/// Microsoft's CSP name attribute, which `-CSP` writes: a BMPString.
pub const CSP_NAME: ObjectIdentifier = ObjectIdentifier::from_dotted("1.3.6.1.4.1.311.17.1");
/// Microsoft's local machine keyset attribute, which `-LMK` writes with no
/// values.
pub const LOCAL_MACHINE_KEYSET: ObjectIdentifier =
    ObjectIdentifier::from_dotted("1.3.6.1.4.1.311.17.2");
/// The X.509 key usage, which `-keyex` and `-keysig` write among a key's
/// PKCS #8 attributes.
pub const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::from_dotted("2.5.29.15");

/// The longest PrivateKeyInfo a shrouded key may decrypt to, as for an
/// encrypted PKCS #8 key.
const MAX_KEY_DER: usize = 1 << 20;

/// BMPString, universal 30.
const BMP_STRING: Tag = Tag::new(Class::Universal, false, 30);
/// `[0] EXPLICIT`.
const EXPLICIT_0: Tag = Tag::context_constructed(0);

/// The DER of one element.
fn element_der(element: &Element<'_>) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.element(element.tag(), element.contents());
    writer.into_vec()
}

/// A text as a BMPString's contents: UTF-16, big-endian.
fn bmp_contents(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

/// A BMPString's contents as text, or `None` for an odd length or a
/// surrogate, paired or not: a BMPString holds UCS-2, and OpenSSL gives no
/// name for either.
fn bmp_text(contents: &[u8]) -> Option<String> {
    let (units, rest) = contents.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    units
        .iter()
        .map(|&unit| char::from_u32(u32::from(u16::from_be_bytes(unit))))
        .collect()
}

/// One attribute of a bag:
///
/// ```text
/// PKCS12Attribute ::= SEQUENCE {
///   attrId      ATTRIBUTE.&id ({PKCS12AttrSet}),
///   attrValues  SET OF ATTRIBUTE.&Type ({PKCS12AttrSet}{@attrId}) }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute<'a> {
    /// The attribute's type.
    pub oid: ObjectIdentifier,
    values: &'a [u8],
}

impl<'a> Attribute<'a> {
    /// The values, each one DER element, in the order read.
    pub fn values(&self) -> impl Iterator<Item = Element<'a>> + use<'a> {
        let mut reader = Reader::new(self.values);
        core::iter::from_fn(move || reader.read_element().ok())
    }
}

/// The attributes of a bag, kept as the DER read, in the order read, and
/// written back in the order DER gives a SET OF, the order they are kept in
/// once one is added. A bag read without the SET has none and is written
/// without one; a bag read with an empty SET writes it back.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Attributes {
    /// The contents of the SET OF, or `None` when the bag has none.
    der: Option<Vec<u8>>,
}

impl fmt::Debug for Attributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl Attributes {
    /// Whether the bag has a SET of attributes, even an empty one.
    pub fn is_present(&self) -> bool {
        self.der.is_some()
    }

    /// Every attribute, in order.
    pub fn iter(&self) -> impl Iterator<Item = Attribute<'_>> {
        let mut reader = Reader::new(self.der.as_deref().unwrap_or_default());
        core::iter::from_fn(move || {
            let mut attribute = reader.read_sequence().ok()?;
            let oid = attribute.read::<ObjectIdentifier>().ok()?;
            let values = attribute.read_element().ok()?;
            Some(Attribute {
                oid,
                values: values.contents(),
            })
        })
    }

    /// The first value of the first attribute of type `oid`.
    pub fn first(&self, oid: &ObjectIdentifier) -> Option<Element<'_>> {
        self.iter()
            .find(|attribute| attribute.oid == *oid)
            .and_then(|attribute| attribute.values().next())
    }

    /// The friendly name: the first `friendlyName` value, when it is a
    /// BMPString of whole characters, none a surrogate, as text.
    pub fn friendly_name(&self) -> Option<String> {
        self.first(&FRIENDLY_NAME)
            .filter(|value| value.tag() == BMP_STRING)
            .and_then(|value| bmp_text(value.contents()))
    }

    /// The local key identifier: the first `localKeyId` value, when it is
    /// an OCTET STRING.
    pub fn local_key_id(&self) -> Option<&[u8]> {
        self.first(&LOCAL_KEY_ID)
            .filter(|value| value.tag() == Tag::OCTET_STRING)
            .map(|value| value.contents())
    }

    /// Adds an attribute of type `oid` whose values are the DER elements
    /// `values`, each one whole element, and sorts the attributes.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when a value is not exactly one DER element.
    pub fn push(&mut self, oid: &ObjectIdentifier, values: &[&[u8]]) -> Result<(), Error> {
        for value in values {
            let mut reader = Reader::new(value);
            reader.read_element()?;
            reader.finish()?;
        }
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.write(oid);
            w.set_of(|w| {
                for value in values {
                    let mut reader = Reader::new(value);
                    if let Ok(element) = reader.read_element() {
                        w.element(element.tag(), element.contents());
                    }
                }
            });
        });
        let mut der = self.der.take().unwrap_or_default();
        der.extend_from_slice(&writer.into_vec());
        // Kept in the order DER gives a SET OF, so that attributes read
        // back from a file equal the ones it was written from.
        let mut sorted = Writer::new();
        sorted.set_of(|w| raw(w, &der));
        let sorted = sorted.into_vec();
        let mut reader = Reader::new(&sorted);
        self.der = Some(reader.read_element()?.contents().to_vec());
        Ok(())
    }

    /// Adds a `friendlyName`, written as a BMPString of `name`, as OpenSSL
    /// writes `-name` and `-caname`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidName`] when `name` holds a character outside the
    /// Basic Multilingual Plane, which a BMPString cannot hold and OpenSSL
    /// refuses ("illegal characters").
    pub fn push_friendly_name(&mut self, name: &str) -> Result<(), Error> {
        if name.chars().any(|c| u32::from(c) > 0xffff) {
            return Err(Error::InvalidName);
        }
        let mut writer = Writer::new();
        writer.element(BMP_STRING, &bmp_contents(name));
        self.push(&FRIENDLY_NAME, &[&writer.into_vec()])
    }

    /// Adds a `localKeyId` holding `id`.
    pub fn push_local_key_id(&mut self, id: &[u8]) {
        let mut writer = Writer::new();
        writer.write(&OctetString::new(id));
        let _ = self.push(&LOCAL_KEY_ID, &[&writer.into_vec()]);
    }

    /// Adds Java's trusted key usage with the uses `usages`.
    pub fn push_trusted_key_usage(&mut self, usages: &[ObjectIdentifier]) {
        let values: Vec<Vec<u8>> = usages
            .iter()
            .map(|usage| {
                let mut writer = Writer::new();
                writer.write(usage);
                writer.into_vec()
            })
            .collect();
        let values: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
        let _ = self.push(&TRUSTED_KEY_USAGE, &values);
    }

    /// Adds Microsoft's CSP name attribute: a BMPString of `name`'s bytes,
    /// each one character, as OpenSSL writes `-CSP`.
    pub fn push_csp_name(&mut self, name: &[u8]) {
        let contents: Vec<u8> = name.iter().flat_map(|&byte| [0, byte]).collect();
        let mut writer = Writer::new();
        writer.element(BMP_STRING, &contents);
        let _ = self.push(&CSP_NAME, &[&writer.into_vec()]);
    }

    /// Adds Microsoft's local machine keyset attribute, which has no values.
    pub fn push_local_machine_keyset(&mut self) {
        let _ = self.push(&LOCAL_MACHINE_KEYSET, &[]);
    }

    /// Reads the contents of a bag's SET of attributes, checking each
    /// one's shape. Attributes out of DER order are read, as OpenSSL reads
    /// them. A BMPString value of an odd length is refused, as OpenSSL
    /// refuses the bag.
    fn decode(contents: &[u8]) -> Result<Self, Error> {
        let mut attributes = Reader::new(contents);
        while !attributes.is_empty() {
            let mut attribute = attributes.read_sequence()?;
            attribute.read::<ObjectIdentifier>()?;
            let mut values = attribute.read_set()?;
            attribute.finish()?;
            while !values.is_empty() {
                let value = values.read_element()?;
                if value.tag() == BMP_STRING && value.contents().len() % 2 != 0 {
                    return Err(Error::Der(oxi_ssl_asn1::Error::InvalidString));
                }
            }
        }
        Ok(Self {
            der: Some(contents.to_vec()),
        })
    }

    /// The contents of the SET OF in DER order, or `None` when there is no
    /// SET.
    fn sorted_contents(&self) -> Option<Zeroizing<Vec<u8>>> {
        let mut writer = Writer::new();
        self.encode(&mut writer);
        let set = Zeroizing::new(writer.into_vec());
        let mut reader = Reader::new(&set);
        let element = reader.read_element().ok()?;
        Some(Zeroizing::new(element.contents().to_vec()))
    }

    fn encode(&self, writer: &mut Writer) {
        let Some(der) = &self.der else { return };
        writer.set_of(|w| raw(w, der));
    }
}

/// A keyBag: a PrivateKeyInfo, in the clear. The DER is wiped on drop, and
/// two bags compare in constant time over their bytes.
#[derive(Clone)]
pub struct KeyBag {
    der: Zeroizing<Vec<u8>>,
}

impl PartialEq for KeyBag {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.der.as_slice().ct_eq(other.der.as_slice()))
    }
}

impl Eq for KeyBag {}

impl fmt::Debug for KeyBag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyBag").finish_non_exhaustive()
    }
}

impl KeyBag {
    /// A bag holding the PrivateKeyInfo `der`.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKeyInfo::from_der`].
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        PrivateKeyInfo::from_der(der)?;
        Ok(Self {
            der: Zeroizing::new(der.to_vec()),
        })
    }

    /// A bag holding `key` in its default PKCS #8 encoding.
    pub fn from_key(key: &PrivateKey) -> Self {
        Self { der: key.to_der() }
    }

    /// The PrivateKeyInfo's DER.
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// The PrivateKeyInfo.
    ///
    /// # Errors
    ///
    /// None in practice: the bag was checked when it was made.
    pub fn info(&self) -> Result<PrivateKeyInfo<'_>, Error> {
        Ok(PrivateKeyInfo::from_der(&self.der)?)
    }

    /// The key, read as [`PrivateKey::from_der_with`] reads PKCS #8.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKey::from_der_with`].
    pub fn private_key_with(
        &self,
        options: &DecodeOptions,
        rng: &mut impl Rng,
    ) -> Result<PrivateKey, crate::Error> {
        PrivateKey::from_der_with(&self.der, options, rng)
    }

    /// The key with the default [`DecodeOptions`] and the operating
    /// system's generator.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKey::from_der`].
    #[cfg(feature = "std")]
    pub fn private_key(&self) -> Result<PrivateKey, crate::Error> {
        PrivateKey::from_der(&self.der)
    }

    /// The bag with the PrivateKeyInfo's `[0]` attributes replaced by
    /// `attributes`, as `-keyex` and `-keysig` add the key usage.
    ///
    /// # Errors
    ///
    /// None in practice: the bag was checked when it was made.
    pub fn with_key_attributes(&self, attributes: &Attributes) -> Result<Self, Error> {
        let mut info = self.info()?;
        let contents = attributes.sorted_contents();
        info.attributes = contents.as_deref().map(Vec::as_slice);
        Ok(Self { der: info.to_der() })
    }
}

/// A pkcs8ShroudedKeyBag: an EncryptedPrivateKeyInfo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShroudedKeyBag {
    der: Vec<u8>,
}

impl ShroudedKeyBag {
    /// A bag holding the EncryptedPrivateKeyInfo `der`.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when `der` is not an EncryptedPrivateKeyInfo.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        EncryptedPrivateKeyInfo::from_der(der)?;
        Ok(Self { der: der.to_vec() })
    }

    /// The EncryptedPrivateKeyInfo's DER.
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// The encryption scheme.
    ///
    /// # Errors
    ///
    /// The errors of [`EncryptionScheme::from_algorithm`].
    pub fn scheme(&self) -> Result<EncryptionScheme, Error> {
        let info = EncryptedPrivateKeyInfo::from_der(&self.der)?;
        EncryptionScheme::from_algorithm(&info.algorithm)
    }

    /// `key` encrypted under `password` with `scheme`, with no randomness
    /// of its own.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] for an iteration count above 2^31 − 1.
    pub fn encrypt(
        key: &KeyBag,
        password: Option<&[u8]>,
        scheme: &EncryptionScheme,
    ) -> Result<Self, Error> {
        if scheme.iterations().get() > super::scheme::MAX_ITERATIONS {
            return Err(Error::InvalidParameters);
        }
        let ciphertext = scheme.encrypt(key.as_der(), password)?;
        let algorithm = scheme.to_der();
        let mut reader = Reader::new(&algorithm);
        let info = EncryptedPrivateKeyInfo {
            algorithm: AlgorithmIdentifier::decode(&mut reader)?,
            encrypted_data: &ciphertext,
        };
        Ok(Self { der: info.to_der() })
    }

    /// The key, decrypted with `password`, refusing more than
    /// `max_iterations` iterations, or of scrypt's N r p, before anything is
    /// derived. A wrong password, padding that does not check, and decrypted
    /// bytes that are not a PrivateKeyInfo give one error; the decrypted
    /// bytes are read either way, so the time taken does not tell them
    /// apart.
    ///
    /// # Errors
    ///
    /// The errors of [`ShroudedKeyBag::scheme`],
    /// [`Error::TooManyIterations`], and [`Error::DecryptionFailed`].
    pub fn decrypt(&self, password: Option<&[u8]>, max_iterations: u32) -> Result<KeyBag, Error> {
        let info = EncryptedPrivateKeyInfo::from_der(&self.der)?;
        let scheme = EncryptionScheme::from_algorithm(&info.algorithm)?;
        open_key(&info, &scheme, password, max_iterations)
    }
}

/// The key `info` holds, its algorithm being `scheme`, decrypted with
/// `password` and read: the part of [`ShroudedKeyBag::decrypt`] that a
/// secret reaches. Kept out of line, after the reading of the bag's bytes,
/// so that a constant-time scan can start at it.
#[inline(never)]
fn open_key(
    info: &EncryptedPrivateKeyInfo<'_>,
    scheme: &EncryptionScheme,
    password: Option<&[u8]>,
    max_iterations: u32,
) -> Result<KeyBag, Error> {
    scheme.check(info.encrypted_data, max_iterations)?;
    let (plaintext, padding) = scheme.decrypt(info.encrypted_data, password);
    key_from_plaintext(plaintext, padding)
}

/// The decrypted bytes of a shrouded key read as a PrivateKeyInfo as far as
/// their own encoding goes, never as far as the padding says, then refused
/// unless the padding checks and ends them there: a wrong password, bad
/// padding, and bytes of the wrong structure give one error, after the same
/// reading. The DER's tags and lengths decide how far the reading goes, as
/// in every PKCS #8 reader; the key's bytes are copied and not looked at.
/// This is the one place the padding's verdict decides anything, and
/// `scripts/ct-scans/pkcs12.scan` names it public. It takes the plaintext's
/// buffer and wipes it on the way out.
#[inline(never)]
fn key_from_plaintext(plaintext: Zeroizing<Vec<u8>>, padding: Padding) -> Result<KeyBag, Error> {
    let read =
        oxi_ssl_asn1::ber_to_der_prefix(&plaintext, &[(1, Tag::BIT_STRING)], MAX_KEY_DER).ok();
    let ends = padding.ends_at(read.as_ref().map_or(0, |(_, len)| *len));
    let checked = read
        .map(|(der, _)| der)
        .filter(|der| PrivateKeyInfo::from_der(der).is_ok());
    match checked {
        Some(der) if bool::from(ends) => Ok(KeyBag { der }),
        _ => Err(Error::DecryptionFailed),
    }
}

/// A certBag or a crlBag: the type of what it holds and the element that
/// holds it.
///
/// ```text
/// CertBag ::= SEQUENCE {
///   certId     BAG-TYPE.&id ({CertTypes}),
///   certValue  [0] EXPLICIT BAG-TYPE.&Type ({CertTypes}{@certId}) }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertBag {
    /// The type: `x509Certificate` or `sdsiCertificate`, or `x509CRL` in a
    /// crlBag.
    pub cert_type: ObjectIdentifier,
    /// The DER of the element inside `[0]`: for an X.509 certificate or
    /// CRL, an OCTET STRING holding its DER.
    pub value: Vec<u8>,
}

impl CertBag {
    /// A bag holding the X.509 certificate `der`, as an OCTET STRING.
    pub fn x509_certificate(der: &[u8]) -> Self {
        Self::octets(X509_CERTIFICATE, der)
    }

    /// A crlBag's contents holding the X.509 CRL `der`, as an OCTET STRING.
    pub fn x509_crl(der: &[u8]) -> Self {
        Self::octets(X509_CRL, der)
    }

    fn octets(cert_type: ObjectIdentifier, der: &[u8]) -> Self {
        let mut writer = Writer::new();
        writer.write(&OctetString::new(der));
        Self {
            cert_type,
            value: writer.into_vec(),
        }
    }

    /// The DER of the certificate or CRL, when the type is X.509 and the
    /// value an OCTET STRING. The DER is not checked here.
    pub fn x509_der(&self) -> Option<&[u8]> {
        if self.cert_type != X509_CERTIFICATE && self.cert_type != X509_CRL {
            return None;
        }
        let mut reader = Reader::new(&self.value);
        let octets = reader.read::<OctetString>().ok()?;
        reader.finish().ok()?;
        Some(octets.as_bytes())
    }

    fn decode(contents: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(contents);
        let mut fields = reader.read_sequence()?;
        reader.finish()?;
        let cert_type = fields.read::<ObjectIdentifier>()?;
        let mut value = fields.read_explicit(0)?;
        let element = value.read_element()?;
        value.finish()?;
        fields.finish()?;
        Ok(Self {
            cert_type,
            value: element_der(&element),
        })
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&self.cert_type);
            w.constructed(EXPLICIT_0, |w| raw(w, &self.value));
        });
    }
}

/// A secretBag: a secret of any type, wiped on drop.
///
/// ```text
/// SecretBag ::= SEQUENCE {
///   secretTypeId  BAG-TYPE.&id ({SecretTypes}),
///   secretValue   [0] EXPLICIT BAG-TYPE.&Type ({SecretTypes}{@secretTypeId}) }
/// ```
#[derive(Clone)]
pub struct SecretBag {
    /// The secret's type.
    pub secret_type: ObjectIdentifier,
    /// The DER of the element inside `[0]`.
    pub value: Zeroizing<Vec<u8>>,
}

/// Two secrets compare in constant time over their values.
impl PartialEq for SecretBag {
    fn eq(&self, other: &Self) -> bool {
        self.secret_type == other.secret_type
            && bool::from(self.value.as_slice().ct_eq(other.value.as_slice()))
    }
}

impl Eq for SecretBag {}

impl fmt::Debug for SecretBag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBag")
            .field("secret_type", &self.secret_type)
            .finish_non_exhaustive()
    }
}

/// A bag of a type oxi-ssl does not know, kept as read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtherBag {
    /// The bag's type.
    pub bag_id: ObjectIdentifier,
    /// The DER of the element inside `[0]`.
    pub value: Vec<u8>,
}

/// What a bag holds.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BagValue {
    /// A keyBag.
    Key(KeyBag),
    /// A pkcs8ShroudedKeyBag.
    ShroudedKey(ShroudedKeyBag),
    /// A certBag.
    Cert(CertBag),
    /// A crlBag.
    Crl(CertBag),
    /// A secretBag.
    Secret(SecretBag),
    /// A safeContentsBag: bags nested inside this one.
    SafeContents(Vec<SafeBag>),
    /// A bag of another type.
    Other(OtherBag),
}

/// One bag of a SafeContents:
///
/// ```text
/// SafeBag ::= SEQUENCE {
///   bagId          BAG-TYPE.&id ({PKCS12BagSet}),
///   bagValue       [0] EXPLICIT BAG-TYPE.&Type({PKCS12BagSet}{@bagId}),
///   bagAttributes  SET OF PKCS12Attribute OPTIONAL }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeBag {
    /// What the bag holds.
    pub value: BagValue,
    /// The bag's attributes.
    pub attributes: Attributes,
}

impl SafeBag {
    /// A bag holding `value` with no attributes.
    pub fn new(value: BagValue) -> Self {
        Self {
            value,
            attributes: Attributes::default(),
        }
    }

    /// The bag's type.
    pub fn bag_id(&self) -> ObjectIdentifier {
        match &self.value {
            BagValue::Key(_) => KEY_BAG,
            BagValue::ShroudedKey(_) => SHROUDED_KEY_BAG,
            BagValue::Cert(_) => CERT_BAG,
            BagValue::Crl(_) => CRL_BAG,
            BagValue::Secret(_) => SECRET_BAG,
            BagValue::SafeContents(_) => SAFE_CONTENTS_BAG,
            BagValue::Other(other) => other.bag_id.clone(),
        }
    }

    pub(crate) fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&self.bag_id());
            w.constructed(EXPLICIT_0, |w| match &self.value {
                BagValue::Key(key) => raw(w, key.as_der()),
                BagValue::ShroudedKey(key) => raw(w, key.as_der()),
                BagValue::Cert(cert) | BagValue::Crl(cert) => cert.encode(w),
                BagValue::Secret(secret) => w.sequence(|w| {
                    w.write(&secret.secret_type);
                    w.constructed(EXPLICIT_0, |w| raw(w, &secret.value));
                }),
                BagValue::SafeContents(bags) => encode_safe_contents(bags, w),
                BagValue::Other(other) => raw(w, &other.value),
            });
            self.attributes.encode(w);
        });
    }
}

/// Writes `der`, one or more whole elements, as they are.
fn raw(writer: &mut Writer, der: &[u8]) {
    let mut reader = Reader::new(der);
    while let Ok(element) = reader.read_element() {
        writer.element(element.tag(), element.contents());
    }
}

/// Writes a SafeContents: `SEQUENCE OF SafeBag`.
pub(crate) fn encode_safe_contents(bags: &[SafeBag], writer: &mut Writer) {
    writer.sequence(|w| {
        for bag in bags {
            bag.encode(w);
        }
    });
}

/// What reading a SafeContents may still use: bags left in the file's
/// budget, and how deep safeContentsBags may still nest.
pub(crate) struct BagBudget<'b> {
    pub(crate) bags_left: &'b mut usize,
    pub(crate) nesting_left: usize,
}

/// Reads a SafeContents from the DER `der`.
pub(crate) fn decode_safe_contents(
    der: &[u8],
    budget: &mut BagBudget<'_>,
) -> Result<Vec<SafeBag>, Error> {
    let mut reader = Reader::new(der);
    let bags = reader.read_sequence()?;
    reader.finish()?;
    decode_bags(bags, budget)
}

fn decode_bags(mut bags: Reader<'_>, budget: &mut BagBudget<'_>) -> Result<Vec<SafeBag>, Error> {
    let mut out = Vec::new();
    while !bags.is_empty() {
        *budget.bags_left = budget.bags_left.checked_sub(1).ok_or(Error::TooManyBags)?;
        let mut fields = bags.read_sequence()?;
        let bag_id = fields.read::<ObjectIdentifier>()?;
        let mut wrapper = fields.read_explicit(0)?;
        let value = if bag_id == SAFE_CONTENTS_BAG {
            let nested = wrapper.read_sequence()?;
            let nesting_left = budget
                .nesting_left
                .checked_sub(1)
                .ok_or(Error::NestingTooDeep)?;
            let mut inner = BagBudget {
                bags_left: budget.bags_left,
                nesting_left,
            };
            BagValue::SafeContents(decode_bags(nested, &mut inner)?)
        } else {
            let element = wrapper.read_element()?;
            decode_value(&bag_id, &element)?
        };
        wrapper.finish()?;
        let attributes = if fields.peek_tag()? == Some(Tag::SET) {
            Attributes::decode(fields.read_element()?.contents())?
        } else {
            Attributes::default()
        };
        fields.finish()?;
        out.push(SafeBag { value, attributes });
    }
    Ok(out)
}

fn decode_value(bag_id: &ObjectIdentifier, element: &Element<'_>) -> Result<BagValue, Error> {
    let der = Zeroizing::new(element_der(element));
    Ok(if *bag_id == KEY_BAG {
        BagValue::Key(KeyBag::from_der(&der)?)
    } else if *bag_id == SHROUDED_KEY_BAG {
        BagValue::ShroudedKey(ShroudedKeyBag::from_der(&der)?)
    } else if *bag_id == CERT_BAG {
        BagValue::Cert(CertBag::decode(&der)?)
    } else if *bag_id == CRL_BAG {
        BagValue::Crl(CertBag::decode(&der)?)
    } else if *bag_id == SECRET_BAG {
        let mut reader = Reader::new(&der);
        let mut fields = reader.read_sequence()?;
        reader.finish()?;
        let secret_type = fields.read::<ObjectIdentifier>()?;
        let mut value = fields.read_explicit(0)?;
        let inner = value.read_element()?;
        value.finish()?;
        fields.finish()?;
        BagValue::Secret(SecretBag {
            secret_type,
            value: Zeroizing::new(element_der(&inner)),
        })
    } else {
        BagValue::Other(OtherBag {
            bag_id: bag_id.clone(),
            value: der.to_vec(),
        })
    })
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::num::NonZeroU32;

    use oxi_ssl_asn1::{Reader, Writer};

    use super::{Attributes, FRIENDLY_NAME, KeyBag, ShroudedKeyBag};
    use crate::pkcs12::{EncryptionScheme, Error as Pkcs12Error};
    use crate::{EncryptedPrivateKeyInfo, Pbes2Cipher, Pbes2Parameters, Pbkdf2Prf, PrivateKey};
    use oxi_ssl_pkey::ed25519::SigningKey;

    /// A shrouded key whose decrypted bytes are a whole PrivateKeyInfo but
    /// end in padding that does not check is refused, as a wrong password
    /// is: an Ed25519 key of 48 bytes, whose seed ends in a zero byte,
    /// encrypted with a block more and cut back to its own three blocks.
    #[test]
    fn a_key_with_bad_padding_is_refused_whatever_it_holds() {
        let mut seed = [7u8; 32];
        seed[31] = 0;
        let key = KeyBag::from_key(&PrivateKey::from(SigningKey::from_seed(&seed)));
        assert_eq!((key.as_der().len(), key.as_der().last()), (48, Some(&0)));
        let scheme = EncryptionScheme::Pbes2(Pbes2Parameters {
            salt: vec![1; 16],
            iterations: NonZeroU32::MIN,
            prf: Pbkdf2Prf::HMAC_SHA256,
            cipher: Pbes2Cipher::Aes128Cbc,
            iv: vec![2; 16],
        });
        let mut extended = key.as_der().to_vec();
        extended.extend_from_slice(&[0; 16]);
        let ciphertext = scheme.encrypt(&extended, Some(b"pw")).expect("encrypts");
        let algorithm = scheme.to_der();
        let mut reader = oxi_ssl_asn1::Reader::new(&algorithm);
        let info = EncryptedPrivateKeyInfo {
            algorithm: crate::AlgorithmIdentifier::decode(&mut reader).expect("algorithm"),
            encrypted_data: &ciphertext[..48],
        };
        let bag = ShroudedKeyBag::from_der(&info.to_der()).expect("a bag");
        assert_eq!(
            bag.decrypt(Some(b"pw"), 1).err(),
            Some(Pkcs12Error::DecryptionFailed)
        );
        let whole = ShroudedKeyBag::encrypt(&key, Some(b"pw"), &scheme).expect("encrypts");
        assert_eq!(whole.decrypt(Some(b"pw"), 1), Ok(key));
    }

    /// A friendly name outside the Basic Multilingual Plane is refused, as
    /// OpenSSL refuses `-name` with one ("illegal characters"); one inside
    /// it is written as a BMPString.
    #[test]
    fn friendly_names_must_fit_a_bmp_string() {
        let mut attributes = Attributes::default();
        assert_eq!(
            attributes.push_friendly_name("key \u{1f511}"),
            Err(Pkcs12Error::InvalidName)
        );
        assert!(!attributes.is_present());
        attributes
            .push_friendly_name("cl\u{e9} \u{2713}")
            .expect("a BMP name");
        assert_eq!(
            attributes.friendly_name().as_deref(),
            Some("cl\u{e9} \u{2713}")
        );
    }

    /// A friendly name with a surrogate, paired or not, is no name, as
    /// OpenSSL exports the certificate without one; an odd-length
    /// BMPString refuses the bag, as OpenSSL refuses the file.
    #[test]
    fn a_bmp_string_holds_whole_ucs2_characters() {
        let named = |value: &[u8]| {
            let mut attributes = Attributes::default();
            attributes
                .push(&FRIENDLY_NAME, &[value])
                .expect("one element");
            attributes
        };
        for (value, name) in [
            (
                &[0x1e, 0x04, 0xff, 0xfd, 0x00, 0xe9][..],
                Some("\u{fffd}\u{e9}"),
            ),
            (&[0x1e, 0x04, 0x00, 0x61, 0x00, 0x00], Some("a\0")),
            (&[0x1e, 0x06, 0x00, 0x61, 0xd8, 0x00, 0x00, 0x62], None),
            (&[0x1e, 0x04, 0xdc, 0x00, 0x00, 0x7a], None),
            (&[0x1e, 0x04, 0xd8, 0x3d, 0xdd, 0x11], None),
            (&[0x1e, 0x03, 0x00, 0x61, 0x00], None),
        ] {
            let attributes = named(value);
            assert_eq!(attributes.friendly_name().as_deref(), name, "{value:02x?}");
            let mut der = Writer::new();
            attributes.encode(&mut der);
            let der = der.into_vec();
            let contents = Reader::new(&der)
                .read_element()
                .expect("a SET")
                .contents()
                .to_vec();
            assert_eq!(
                Attributes::decode(&contents).is_ok(),
                value.len() % 2 == 0,
                "{value:02x?}"
            );
        }
    }
}
