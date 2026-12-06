//! RecipientInfo (RFC 5652 section 6.2) and its five kinds: key transport,
//! key agreement, KEK, password, and other, KEMRecipientInfo among the
//! others (RFC 9629). Each reads from BER into its fields and writes back
//! as the DER it was read as.

use alloc::boxed::Box;
use alloc::vec::Vec;

use oxi_ssl_asn1::{Class, ObjectIdentifier, Tag, Writer};

use crate::ber::{BerReader, Tlv};
use crate::{AlgorithmIdentifier, CertificateIdentifier, Error, Limits, oid};

/// KeyTransRecipientInfo (RFC 5652 section 6.2.1, RFC 2315 section 10.2):
/// the content-encryption key encrypted to a recipient's RSA key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyTransRecipientInfo {
    pub(crate) version: u64,
    pub(crate) rid: CertificateIdentifier,
    pub(crate) key_encryption_algorithm: AlgorithmIdentifier,
    pub(crate) encrypted_key: Vec<u8>,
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

    /// The keyEncryptionAlgorithm: rsaEncryption or RSAES-OAEP.
    pub fn key_encryption_algorithm(&self) -> &AlgorithmIdentifier {
        &self.key_encryption_algorithm
    }

    /// The encrypted content-encryption key.
    pub fn encrypted_key(&self) -> &[u8] {
        &self.encrypted_key
    }
}

/// The originator's key in a KeyAgreeRecipientInfo (RFC 5652 section
/// 6.2.2): its certificate, or the ephemeral public key the originator
/// generated, which is what ephemeral-static agreement (RFC 5753, RFC
/// 8418) and OpenSSL use.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Originator {
    /// The originator's certificate, by issuer and serial number or by
    /// subject key identifier.
    Certificate(CertificateIdentifier),
    /// `originatorKey [1]`: the public key's algorithm and the BIT STRING's
    /// contents, its unused-bits octet first.
    PublicKey {
        /// The public key's algorithm.
        algorithm: AlgorithmIdentifier,
        /// The BIT STRING's contents octets.
        bits: Vec<u8>,
    },
}

impl Originator {
    /// The ephemeral public key's bytes, when the originator sent one with
    /// no unused bits.
    pub fn public_key(&self) -> Option<&[u8]> {
        match self {
            Self::PublicKey { bits, .. } => match bits.split_first() {
                Some((0, key)) => Some(key),
                _ => None,
            },
            Self::Certificate(_) => None,
        }
    }
}

/// RecipientEncryptedKey (RFC 5652 section 6.2.2): one recipient of a key
/// agreement and the content-encryption key wrapped for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientEncryptedKey {
    pub(crate) rid: CertificateIdentifier,
    pub(crate) key_attributes: Vec<u8>,
    pub(crate) encrypted_key: Vec<u8>,
}

impl RecipientEncryptedKey {
    /// The recipient's certificate: `issuerAndSerialNumber`, or the subject
    /// key identifier of `rKeyId`.
    pub fn rid(&self) -> &CertificateIdentifier {
        &self.rid
    }

    /// The date and other key attribute of an `rKeyId`, as their DER, empty
    /// when it has neither.
    pub fn key_attributes(&self) -> &[u8] {
        &self.key_attributes
    }

    /// The wrapped content-encryption key.
    pub fn encrypted_key(&self) -> &[u8] {
        &self.encrypted_key
    }
}

/// KeyAgreeRecipientInfo (RFC 5652 section 6.2.2): a key-encryption key
/// agreed between the originator's key and each recipient's, which wraps
/// the content-encryption key for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyAgreeRecipientInfo {
    pub(crate) version: u64,
    pub(crate) originator: Originator,
    pub(crate) ukm: Option<Vec<u8>>,
    pub(crate) key_encryption_algorithm: AlgorithmIdentifier,
    pub(crate) recipient_encrypted_keys: Vec<RecipientEncryptedKey>,
}

impl KeyAgreeRecipientInfo {
    /// The version: always 3.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The originator's key.
    pub fn originator(&self) -> &Originator {
        &self.originator
    }

    /// The user keying material, `ukm [1]`, if any.
    pub fn ukm(&self) -> Option<&[u8]> {
        self.ukm.as_deref()
    }

    /// The keyEncryptionAlgorithm: the agreement and KDF scheme, its
    /// parameters the key-wrap algorithm.
    pub fn key_encryption_algorithm(&self) -> &AlgorithmIdentifier {
        &self.key_encryption_algorithm
    }

    /// The recipients and their wrapped keys.
    pub fn recipient_encrypted_keys(&self) -> &[RecipientEncryptedKey] {
        &self.recipient_encrypted_keys
    }
}

/// KEKRecipientInfo (RFC 5652 section 6.2.3): the content-encryption key
/// wrapped under a symmetric key the parties already share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KekRecipientInfo {
    pub(crate) version: u64,
    pub(crate) key_identifier: Vec<u8>,
    pub(crate) key_attributes: Vec<u8>,
    pub(crate) key_encryption_algorithm: AlgorithmIdentifier,
    pub(crate) encrypted_key: Vec<u8>,
}

impl KekRecipientInfo {
    /// The version: always 4.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The KEKIdentifier's keyIdentifier.
    pub fn key_identifier(&self) -> &[u8] {
        &self.key_identifier
    }

    /// The KEKIdentifier's date and other key attribute, as their DER,
    /// empty when it has neither.
    pub fn key_attributes(&self) -> &[u8] {
        &self.key_attributes
    }

    /// The keyEncryptionAlgorithm: an AES key wrap.
    pub fn key_encryption_algorithm(&self) -> &AlgorithmIdentifier {
        &self.key_encryption_algorithm
    }

    /// The wrapped content-encryption key.
    pub fn encrypted_key(&self) -> &[u8] {
        &self.encrypted_key
    }
}

/// PasswordRecipientInfo (RFC 5652 section 6.2.4, RFC 3211): the
/// content-encryption key wrapped under a key derived from a password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordRecipientInfo {
    pub(crate) version: u64,
    pub(crate) key_derivation_algorithm: Option<AlgorithmIdentifier>,
    pub(crate) key_encryption_algorithm: AlgorithmIdentifier,
    pub(crate) encrypted_key: Vec<u8>,
}

impl PasswordRecipientInfo {
    /// The version: always 0.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The keyDerivationAlgorithm, `[0]`: PBKDF2 with its parameters.
    pub fn key_derivation_algorithm(&self) -> Option<&AlgorithmIdentifier> {
        self.key_derivation_algorithm.as_ref()
    }

    /// The keyEncryptionAlgorithm: `id-alg-PWRI-KEK` around a CBC cipher.
    pub fn key_encryption_algorithm(&self) -> &AlgorithmIdentifier {
        &self.key_encryption_algorithm
    }

    /// The wrapped content-encryption key.
    pub fn encrypted_key(&self) -> &[u8] {
        &self.encrypted_key
    }
}

/// KEMRecipientInfo (RFC 9629 section 3): the content-encryption key
/// wrapped under a key derived from a KEM's shared secret, which is how CMS
/// carries ML-KEM (RFC 9936).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemRecipientInfo {
    pub(crate) version: u64,
    pub(crate) rid: CertificateIdentifier,
    pub(crate) kem: AlgorithmIdentifier,
    pub(crate) kem_ciphertext: Vec<u8>,
    pub(crate) kdf: AlgorithmIdentifier,
    pub(crate) kek_length: u64,
    pub(crate) ukm: Option<Vec<u8>>,
    pub(crate) wrap: AlgorithmIdentifier,
    pub(crate) encrypted_key: Vec<u8>,
}

impl KemRecipientInfo {
    /// The version: always 0.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The recipient's certificate.
    pub fn rid(&self) -> &CertificateIdentifier {
        &self.rid
    }

    /// The KEM algorithm.
    pub fn kem(&self) -> &AlgorithmIdentifier {
        &self.kem
    }

    /// The KEM ciphertext, `kemct`.
    pub fn kem_ciphertext(&self) -> &[u8] {
        &self.kem_ciphertext
    }

    /// The key-derivation function.
    pub fn kdf(&self) -> &AlgorithmIdentifier {
        &self.kdf
    }

    /// The key-encryption key's length in bytes.
    pub fn kek_length(&self) -> u64 {
        self.kek_length
    }

    /// The user keying material, `ukm [0]`, if any.
    pub fn ukm(&self) -> Option<&[u8]> {
        self.ukm.as_deref()
    }

    /// The key-wrap algorithm.
    pub fn wrap(&self) -> &AlgorithmIdentifier {
        &self.wrap
    }

    /// The wrapped content-encryption key.
    pub fn encrypted_key(&self) -> &[u8] {
        &self.encrypted_key
    }

    /// The DER of CMSORIforKEMOtherInfo (RFC 9629 section 5), the KDF's
    /// info input.
    pub(crate) fn kdf_info(&self) -> Vec<u8> {
        kem_kdf_info(&self.wrap, self.kek_length, self.ukm.as_deref())
    }
}

/// The DER of CMSORIforKEMOtherInfo for `wrap`, `kek_length`, and `ukm`.
pub(crate) fn kem_kdf_info(
    wrap: &AlgorithmIdentifier,
    kek_length: u64,
    ukm: Option<&[u8]>,
) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.sequence(|w| {
        wrap.encode(w);
        w.write(&kek_length);
        if let Some(ukm) = ukm {
            w.explicit(0, |w| w.element(Tag::OCTET_STRING, ukm));
        }
    });
    writer.into_vec()
}

/// A RecipientInfo (RFC 5652 section 6.2): how one recipient recovers the
/// content-encryption key.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecipientInfo {
    /// `ktri`.
    KeyTransport(Box<KeyTransRecipientInfo>),
    /// `kari [1]`.
    KeyAgreement(Box<KeyAgreeRecipientInfo>),
    /// `kekri [2]`.
    Kek(Box<KekRecipientInfo>),
    /// `pwri [3]`.
    Password(Box<PasswordRecipientInfo>),
    /// `ori [4]` of type `id-ori-kem`.
    Kem(Box<KemRecipientInfo>),
    /// `ori [4]` of another type: the type and the DER of its value.
    Other {
        /// The oriType.
        ori_type: ObjectIdentifier,
        /// The DER of the oriValue.
        value: Vec<u8>,
    },
}

impl RecipientInfo {
    /// The version RFC 5652 section 6.1's version rule reads: each kind's
    /// own, and 0 for another `ori`, which the rule counts by kind.
    pub(crate) fn version(&self) -> u64 {
        match self {
            Self::KeyTransport(ktri) => ktri.version,
            Self::KeyAgreement(kari) => kari.version,
            Self::Kek(kekri) => kekri.version,
            Self::Password(pwri) => pwri.version,
            Self::Kem(kemri) => kemri.version,
            Self::Other { .. } => 0,
        }
    }

    /// The DER of the RecipientInfo.
    pub fn to_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        self.encode(&mut writer);
        writer.into_vec()
    }

    pub(crate) fn encode(&self, writer: &mut Writer) {
        match self {
            Self::KeyTransport(ktri) => writer.sequence(|w| {
                w.write(&ktri.version);
                ktri.rid.encode(w);
                ktri.key_encryption_algorithm.encode(w);
                w.element(Tag::OCTET_STRING, &ktri.encrypted_key);
            }),
            Self::KeyAgreement(kari) => writer.constructed(Tag::context_constructed(1), |w| {
                w.write(&kari.version);
                w.explicit(0, |w| match &kari.originator {
                    Originator::Certificate(id) => id.encode(w),
                    Originator::PublicKey { algorithm, bits } => {
                        w.constructed(Tag::context_constructed(1), |w| {
                            algorithm.encode(w);
                            w.element(Tag::BIT_STRING, bits);
                        });
                    }
                });
                if let Some(ukm) = &kari.ukm {
                    w.explicit(1, |w| w.element(Tag::OCTET_STRING, ukm));
                }
                kari.key_encryption_algorithm.encode(w);
                w.sequence(|w| {
                    for key in &kari.recipient_encrypted_keys {
                        w.sequence(|w| {
                            match &key.rid {
                                CertificateIdentifier::SubjectKeyIdentifier(id) => {
                                    w.constructed(Tag::context_constructed(0), |w| {
                                        w.element(Tag::OCTET_STRING, id);
                                        crate::ber::write_der(w, &key.key_attributes);
                                    });
                                }
                                rid => rid.encode(w),
                            }
                            w.element(Tag::OCTET_STRING, &key.encrypted_key);
                        });
                    }
                });
            }),
            Self::Kek(kekri) => writer.constructed(Tag::context_constructed(2), |w| {
                w.write(&kekri.version);
                w.sequence(|w| {
                    w.element(Tag::OCTET_STRING, &kekri.key_identifier);
                    crate::ber::write_der(w, &kekri.key_attributes);
                });
                kekri.key_encryption_algorithm.encode(w);
                w.element(Tag::OCTET_STRING, &kekri.encrypted_key);
            }),
            Self::Password(pwri) => writer.constructed(Tag::context_constructed(3), |w| {
                w.write(&pwri.version);
                if let Some(kdf) = &pwri.key_derivation_algorithm {
                    let der = kdf.to_der();
                    let inner = BerReader::new(&der, 2)
                        .read(Tag::SEQUENCE)
                        .map(|tlv| tlv.contents().to_vec())
                        .unwrap_or_default();
                    w.element(Tag::context_constructed(0), &inner);
                }
                pwri.key_encryption_algorithm.encode(w);
                w.element(Tag::OCTET_STRING, &pwri.encrypted_key);
            }),
            Self::Kem(kemri) => writer.constructed(Tag::context_constructed(4), |w| {
                w.write(&oid::ORI_KEM);
                w.sequence(|w| {
                    w.write(&kemri.version);
                    kemri.rid.encode(w);
                    kemri.kem.encode(w);
                    w.element(Tag::OCTET_STRING, &kemri.kem_ciphertext);
                    kemri.kdf.encode(w);
                    w.write(&kemri.kek_length);
                    if let Some(ukm) = &kemri.ukm {
                        w.explicit(0, |w| w.element(Tag::OCTET_STRING, ukm));
                    }
                    kemri.wrap.encode(w);
                    w.element(Tag::OCTET_STRING, &kemri.encrypted_key);
                });
            }),
            Self::Other { ori_type, value } => {
                writer.constructed(Tag::context_constructed(4), |w| {
                    w.write(ori_type);
                    crate::ber::write_der(w, value);
                });
            }
        }
    }

    pub(crate) fn decode(reader: &mut BerReader<'_>, limits: &Limits) -> Result<Self, Error> {
        let tlv = reader.read_any()?;
        let tag = tlv.tag();
        if tag == Tag::SEQUENCE {
            let mut fields = reader.enter(&tlv)?;
            let info = decode_ktri(&mut fields, limits)?;
            fields.finish()?;
            return Ok(info);
        }
        if tag.class() != Class::ContextSpecific || !tag.is_constructed() {
            return Err(Error::Der(oxi_ssl_asn1::Error::UnexpectedTag {
                expected: Tag::SEQUENCE,
                found: tag,
            }));
        }
        let mut fields = reader.enter(&tlv)?;
        let info = match tag.number() {
            1 => decode_kari(&mut fields, limits)?,
            2 => decode_kekri(&mut fields, limits)?,
            3 => decode_pwri(&mut fields, limits)?,
            4 => decode_ori(&mut fields, limits)?,
            _ => {
                return Err(Error::Der(oxi_ssl_asn1::Error::UnexpectedTag {
                    expected: Tag::SEQUENCE,
                    found: tag,
                }));
            }
        };
        fields.finish()?;
        Ok(info)
    }
}

fn decode_ktri(fields: &mut BerReader<'_>, limits: &Limits) -> Result<RecipientInfo, Error> {
    let version = fields.small_integer()?;
    let rid = CertificateIdentifier::decode(fields, limits)?;
    let key_encryption_algorithm = AlgorithmIdentifier::decode(fields, limits.max_len)?;
    let encrypted_key = fields.octets(None)?;
    Ok(RecipientInfo::KeyTransport(Box::new(
        KeyTransRecipientInfo {
            version,
            rid,
            key_encryption_algorithm,
            encrypted_key,
        },
    )))
}

fn decode_kari(fields: &mut BerReader<'_>, limits: &Limits) -> Result<RecipientInfo, Error> {
    let version = fields.small_integer()?;
    let wrapper = fields.read(Tag::context_constructed(0))?;
    let mut inner = fields.enter(&wrapper)?;
    let originator = if inner.peek_tag()? == Some(Tag::context_constructed(1)) {
        let key = inner.read(Tag::context_constructed(1))?;
        let mut key_fields = inner.enter(&key)?;
        let algorithm = AlgorithmIdentifier::decode(&mut key_fields, limits.max_len)?;
        let bits = key_fields.read(Tag::BIT_STRING)?.contents().to_vec();
        if bits.is_empty() {
            return Err(Error::Der(oxi_ssl_asn1::Error::InvalidBitString));
        }
        key_fields.finish()?;
        Originator::PublicKey { algorithm, bits }
    } else {
        Originator::Certificate(CertificateIdentifier::decode(&mut inner, limits)?)
    };
    inner.finish()?;
    let ukm = match fields.read_optional(Tag::context_constructed(1))? {
        Some(tlv) => Some(explicit_octets(fields, &tlv)?),
        None => None,
    };
    let key_encryption_algorithm = AlgorithmIdentifier::decode(fields, limits.max_len)?;
    let mut keys = fields.sequence()?;
    let mut recipient_encrypted_keys = Vec::new();
    while !keys.is_empty() {
        if recipient_encrypted_keys.len() >= limits.max_signers {
            return Err(Error::TooManySigners);
        }
        let mut key = keys.sequence()?;
        let (rid, key_attributes) = if key.peek_tag()? == Some(Tag::context_constructed(0)) {
            let tlv = key.read(Tag::context_constructed(0))?;
            let mut id = key.enter(&tlv)?;
            let ski = id.octets(None)?;
            (
                CertificateIdentifier::SubjectKeyIdentifier(ski),
                rest_as_der(&mut id, limits)?,
            )
        } else {
            (CertificateIdentifier::decode(&mut key, limits)?, Vec::new())
        };
        let encrypted_key = key.octets(None)?;
        key.finish()?;
        recipient_encrypted_keys.push(RecipientEncryptedKey {
            rid,
            key_attributes,
            encrypted_key,
        });
    }
    Ok(RecipientInfo::KeyAgreement(Box::new(
        KeyAgreeRecipientInfo {
            version,
            originator,
            ukm,
            key_encryption_algorithm,
            recipient_encrypted_keys,
        },
    )))
}

fn decode_kekri(fields: &mut BerReader<'_>, limits: &Limits) -> Result<RecipientInfo, Error> {
    let version = fields.small_integer()?;
    let mut kekid = fields.sequence()?;
    let key_identifier = kekid.octets(None)?;
    let key_attributes = rest_as_der(&mut kekid, limits)?;
    let key_encryption_algorithm = AlgorithmIdentifier::decode(fields, limits.max_len)?;
    let encrypted_key = fields.octets(None)?;
    Ok(RecipientInfo::Kek(Box::new(KekRecipientInfo {
        version,
        key_identifier,
        key_attributes,
        key_encryption_algorithm,
        encrypted_key,
    })))
}

fn decode_pwri(fields: &mut BerReader<'_>, limits: &Limits) -> Result<RecipientInfo, Error> {
    let version = fields.small_integer()?;
    let key_derivation_algorithm = match fields.read_optional(Tag::context_constructed(0))? {
        Some(tlv) => {
            let mut sequence = Writer::new();
            sequence.element(Tag::SEQUENCE, tlv.contents());
            let der = sequence.into_vec();
            Some(AlgorithmIdentifier::decode(
                &mut BerReader::new(&der, limits.max_depth),
                limits.max_len,
            )?)
        }
        None => None,
    };
    let key_encryption_algorithm = AlgorithmIdentifier::decode(fields, limits.max_len)?;
    let encrypted_key = fields.octets(None)?;
    Ok(RecipientInfo::Password(Box::new(PasswordRecipientInfo {
        version,
        key_derivation_algorithm,
        key_encryption_algorithm,
        encrypted_key,
    })))
}

fn decode_ori(fields: &mut BerReader<'_>, limits: &Limits) -> Result<RecipientInfo, Error> {
    let ori_type: ObjectIdentifier = fields.primitive()?;
    if ori_type != oid::ORI_KEM {
        let value = fields.read_any()?;
        return Ok(RecipientInfo::Other {
            ori_type,
            value: crate::algorithm::to_der(&value, limits.max_len)?,
        });
    }
    let mut kem = fields.sequence()?;
    let version = kem.small_integer()?;
    let rid = CertificateIdentifier::decode(&mut kem, limits)?;
    let kem_algorithm = AlgorithmIdentifier::decode(&mut kem, limits.max_len)?;
    let kem_ciphertext = kem.octets(None)?;
    let kdf = AlgorithmIdentifier::decode(&mut kem, limits.max_len)?;
    let kek_length = kem.small_integer()?;
    let ukm = match kem.read_optional(Tag::context_constructed(0))? {
        Some(tlv) => Some(explicit_octets(&kem, &tlv)?),
        None => None,
    };
    let wrap = AlgorithmIdentifier::decode(&mut kem, limits.max_len)?;
    let encrypted_key = kem.octets(None)?;
    kem.finish()?;
    Ok(RecipientInfo::Kem(Box::new(KemRecipientInfo {
        version,
        rid,
        kem: kem_algorithm,
        kem_ciphertext,
        kdf,
        kek_length,
        ukm,
        wrap,
        encrypted_key,
    })))
}

/// The OCTET STRING inside an EXPLICIT tag.
fn explicit_octets(reader: &BerReader<'_>, tlv: &Tlv<'_>) -> Result<Vec<u8>, Error> {
    let mut inner = reader.enter(tlv)?;
    let octets = inner.octets(None)?;
    inner.finish()?;
    Ok(octets)
}

/// The rest of a reader's elements as DER, each rewritten from BER.
fn rest_as_der(reader: &mut BerReader<'_>, limits: &Limits) -> Result<Vec<u8>, Error> {
    let mut der = Vec::new();
    while !reader.is_empty() {
        der.extend(crate::algorithm::to_der(
            &reader.read_any()?,
            limits.max_len,
        )?);
    }
    Ok(der)
}
