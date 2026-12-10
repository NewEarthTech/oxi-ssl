//! Building EnvelopedData and AuthEnvelopedData as `openssl cms -encrypt`
//! and `smime -encrypt` write them: a fresh content-encryption key and IV,
//! the content encrypted under them, and the key for each recipient.

use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_asn1::{ObjectIdentifier, Writer};
use oxi_ssl_hash::Algorithm as Digest;
use oxi_ssl_pkcs::PublicKey;
use oxi_ssl_pkey::rsa::OaepParams;
use oxi_ssl_pkey::{ec, x448, x25519};
use oxi_ssl_rand::Rng;
use oxi_ssl_x509::Certificate;
use zeroize::Zeroizing;

use crate::cipher::{ContentCipher, KeyWrap, Parameters, pwri_wrap};
use crate::decrypt::Redacted;
use crate::enveloped::{AuthEnvelopedData, EncryptedContentInfo, EnvelopedData};
use crate::kek::{AgreementKdf, KeyTransportPadding, Pbkdf2, hkdf_identifier, kem_kek};
use crate::recipient::{
    KekRecipientInfo, KemRecipientInfo, KeyAgreeRecipientInfo, KeyTransRecipientInfo, Originator,
    PasswordRecipientInfo, RecipientEncryptedKey, kem_kdf_info,
};
use crate::{
    AlgorithmIdentifier, Attribute, Attributes, CertificateIdentifier, ContentInfo, Error,
    RecipientInfo, oid,
};

/// The PBKDF2 iteration count OpenSSL writes for a password recipient.
const PBKDF2_ITERATIONS: u32 = 2048;
/// The PBKDF2 salt length OpenSSL writes.
const PBKDF2_SALT_LEN: usize = 16;

/// One recipient of a message [`EnvelopedDataBuilder`] encrypts.
///
/// ```
/// use oxi_ssl_cms::{KeyTransportPadding, Recipient};
/// # fn certificate() -> oxi_ssl_x509::Certificate { unimplemented!() }
/// # fn _example() {
/// let certificate = certificate();
/// // -recip cert.pem -keyopt rsa_padding_mode:oaep -keyid
/// let _ = Recipient::certificate(&certificate)
///     .padding(KeyTransportPadding::oaep())
///     .subject_key_identifier();
/// // -secretkey ... -secretkeyid 01, and -pwri_password
/// let _ = Recipient::kek(&[0; 16], &[1]);
/// let _ = Recipient::password(b"secret");
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct Recipient<'a> {
    kind: Kind<'a>,
    key_id: bool,
    padding: KeyTransportPadding,
    agreement_kdf: Option<AgreementKdf>,
    cofactor: bool,
    kem_kdf: Digest,
    wrap: Option<KeyWrap>,
    ukm: Option<Vec<u8>>,
    kek_cipher: Option<ContentCipher>,
}

#[derive(Clone)]
enum Kind<'a> {
    Certificate(&'a Certificate),
    Kek { key: &'a [u8], id: Vec<u8> },
    Password(&'a [u8]),
}

impl core::fmt::Debug for Kind<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Certificate(certificate) => {
                f.debug_tuple("Certificate").field(certificate).finish()
            }
            Self::Kek { id, .. } => f
                .debug_struct("Kek")
                .field("key", &Redacted)
                .field("id", id)
                .finish(),
            Self::Password(_) => f.debug_tuple("Password").field(&Redacted).finish(),
        }
    }
}

impl<'a> Recipient<'a> {
    fn with(kind: Kind<'a>) -> Self {
        Self {
            kind,
            key_id: false,
            padding: KeyTransportPadding::Pkcs1v15,
            agreement_kdf: None,
            cofactor: false,
            kem_kdf: Digest::Sha256,
            wrap: None,
            ukm: None,
            kek_cipher: None,
        }
    }

    /// The holder of `certificate` (`-recip`), by its key: key transport to
    /// an RSA key, key agreement with an EC, X25519, or X448 key, and a KEM
    /// recipient for an ML-KEM key, each named by issuer and serial number.
    pub fn certificate(certificate: &'a Certificate) -> Self {
        Self::with(Kind::Certificate(certificate))
    }

    /// A KEK recipient (`-secretkey`, `-secretkeyid`): the
    /// content-encryption key wrapped under `key`, a 16-, 24-, or 32-byte
    /// AES key, named by `id`.
    pub fn kek(key: &'a [u8], id: &[u8]) -> Self {
        Self::with(Kind::Kek {
            key,
            id: id.to_vec(),
        })
    }

    /// A password recipient (`-pwri_password`): PBKDF2 with HMAC-SHA-1, a
    /// 16-byte salt, and 2,048 iterations, as OpenSSL writes it, then RFC
    /// 3211's key wrap.
    pub fn password(password: &'a [u8]) -> Self {
        Self::with(Kind::Password(password))
    }

    /// Names the certificate by its subject key identifier (`-keyid`).
    #[must_use]
    pub fn subject_key_identifier(mut self) -> Self {
        self.key_id = true;
        self
    }

    /// Key transport's padding (`-keyopt rsa_padding_mode:oaep`);
    /// PKCS #1 v1.5 by default.
    #[must_use]
    pub fn padding(mut self, padding: KeyTransportPadding) -> Self {
        self.padding = padding;
        self
    }

    /// Key agreement's KDF (`-keyopt ecdh_kdf_md`): by default X9.63 with
    /// SHA-1 on the NIST curves, as OpenSSL writes, and with SHA-256 for
    /// X25519 and X448, which RFC 8418 pairs them with.
    #[must_use]
    pub fn agreement_kdf(mut self, kdf: AgreementKdf) -> Self {
        self.agreement_kdf = Some(kdf);
        self
    }

    /// A KEM recipient's HKDF hash (`-recip_kdf`): SHA-256 by default,
    /// which RFC 9936 requires; SHA-384 and SHA-512 too.
    #[must_use]
    pub fn kem_kdf(mut self, digest: Digest) -> Self {
        self.kem_kdf = digest;
        self
    }

    /// Key agreement by cofactor Diffie-Hellman, an EC recipient's
    /// `dhSinglePass-cofactorDH` schemes (RFC 5753 section 7.1.4;
    /// `-keyopt ecdh_cofactor_mode:1`). On the NIST curves, whose cofactor
    /// is 1, the shared secret is standard Diffie-Hellman's, and only the
    /// scheme's identifier differs. X25519 and X448 have no cofactor
    /// scheme (RFC 8418), so such a recipient is refused.
    #[must_use]
    pub fn cofactor(mut self) -> Self {
        self.cofactor = true;
        self
    }

    /// The key wrap of a key agreement, KEM, or KEK recipient (`-wrap`,
    /// `-aes128-wrap`); by default AES key wrap as strong as the
    /// content-encryption key, or for a KEK recipient as its key.
    #[must_use]
    pub fn wrap(mut self, wrap: KeyWrap) -> Self {
        self.wrap = Some(wrap);
        self
    }

    /// User keying material for a key agreement or KEM recipient
    /// (`-recip_ukm`).
    #[must_use]
    pub fn ukm(mut self, ukm: &[u8]) -> Self {
        self.ukm = Some(ukm.to_vec());
        self
    }

    /// The CBC cipher a password recipient wraps with (`-kekcipher`): by
    /// default the content cipher, or for an authenticated one AES-CBC
    /// with a key as long.
    #[must_use]
    pub fn kek_cipher(mut self, cipher: ContentCipher) -> Self {
        self.kek_cipher = Some(cipher);
        self
    }
}

/// Builds EnvelopedData, or AuthEnvelopedData for an authenticated cipher,
/// as `openssl cms -encrypt` writes it.
///
/// ```
/// use oxi_ssl_cms::{ContentCipher, DecryptOptions, DecryptionKey, EnvelopedDataBuilder, Recipient};
/// use oxi_ssl_rand::SystemRng;
///
/// let mut rng = SystemRng;
/// let message = EnvelopedDataBuilder::new(b"hello")
///     .cipher(ContentCipher::Aes128Gcm)
///     .recipient(Recipient::password(b"secret"))
///     .build(&mut rng)?;
/// let content = message.decrypt(
///     &DecryptionKey::Password(b"secret"),
///     &DecryptOptions::default(),
///     &mut rng,
/// )?;
/// assert_eq!(*content, b"hello");
/// # Ok::<(), oxi_ssl_cms::Error>(())
/// ```
#[derive(Clone)]
pub struct EnvelopedDataBuilder<'a> {
    content: &'a [u8],
    content_type: ObjectIdentifier,
    cipher: ContentCipher,
    recipients: Vec<Recipient<'a>>,
    detached: bool,
    pkcs7: bool,
    auth_attributes: Option<Attributes>,
    unprotected_attributes: Option<Attributes>,
}

/// The content is left out: it is the plaintext.
impl core::fmt::Debug for EnvelopedDataBuilder<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EnvelopedDataBuilder")
            .field("content", &Redacted)
            .field("content_type", &self.content_type)
            .field("cipher", &self.cipher)
            .field("recipients", &self.recipients)
            .field("detached", &self.detached)
            .field("pkcs7", &self.pkcs7)
            .field("auth_attributes", &self.auth_attributes)
            .field("unprotected_attributes", &self.unprotected_attributes)
            .finish()
    }
}

impl<'a> EnvelopedDataBuilder<'a> {
    /// A message holding `content` of type `data`, encrypted with
    /// AES-256-CBC, OpenSSL's default.
    pub fn new(content: &'a [u8]) -> Self {
        Self {
            content,
            content_type: oid::DATA,
            cipher: ContentCipher::Aes256Cbc,
            recipients: Vec::new(),
            detached: false,
            pkcs7: false,
            auth_attributes: None,
            unprotected_attributes: None,
        }
    }

    /// The content cipher (`-aes128`, `-aes-256-gcm`); an authenticated one
    /// makes AuthEnvelopedData.
    #[must_use]
    pub fn cipher(mut self, cipher: ContentCipher) -> Self {
        self.cipher = cipher;
        self
    }

    /// The type of the content.
    #[must_use]
    pub fn content_type(mut self, content_type: ObjectIdentifier) -> Self {
        self.content_type = content_type;
        self
    }

    /// Adds a recipient.
    #[must_use]
    pub fn recipient(mut self, recipient: Recipient<'a>) -> Self {
        self.recipients.push(recipient);
        self
    }

    /// Leaves the ciphertext out of the message; the caller sends it
    /// another way, and [`EnvelopedDataBuilder::build_detached`] returns
    /// it.
    #[must_use]
    pub fn detached(mut self) -> Self {
        self.detached = true;
        self
    }

    /// Writes PKCS #7 v1.5's EnvelopedData (RFC 2315 section 10.1), as
    /// `openssl smime -encrypt` does: key transport recipients named by
    /// issuer and serial number only, no authenticated cipher, and an ECB
    /// cipher named without parameters.
    #[must_use]
    pub fn pkcs7(mut self) -> Self {
        self.pkcs7 = true;
        self
    }

    /// Adds an authenticated attribute to AuthEnvelopedData, which the tag
    /// covers (RFC 5083 section 2.1).
    #[must_use]
    pub fn auth_attribute(mut self, attribute: Attribute) -> Self {
        self.auth_attributes
            .get_or_insert_with(Attributes::default)
            .push(attribute);
        self
    }

    /// Adds an unprotected attribute to EnvelopedData, or an
    /// unauthenticated one to AuthEnvelopedData.
    #[must_use]
    pub fn unprotected_attribute(mut self, attribute: Attribute) -> Self {
        self.unprotected_attributes
            .get_or_insert_with(Attributes::default)
            .push(attribute);
        self
    }

    /// Encrypts the content and builds the message.
    ///
    /// # Errors
    ///
    /// [`Error::NoMatchingRecipient`] without recipients,
    /// [`Error::UnsupportedKey`] for a certificate whose key cannot be a
    /// recipient, or a recipient PKCS #7 cannot carry,
    /// [`Error::NoSubjectKeyIdentifier`] for `-keyid` and a certificate
    /// without one, [`Error::InvalidKeyLength`] for a KEK the wrap does
    /// not take, and [`Error::Random`] when `rng` fails.
    pub fn build(self, rng: &mut dyn Rng) -> Result<ContentInfo, Error> {
        self.build_detached(rng).map(|(message, _)| message)
    }

    /// Like [`EnvelopedDataBuilder::build`], and returns the ciphertext
    /// too, which a [`detached`](EnvelopedDataBuilder::detached) message
    /// leaves out.
    ///
    /// # Errors
    ///
    /// Those of [`EnvelopedDataBuilder::build`].
    pub fn build_detached(self, rng: &mut dyn Rng) -> Result<(ContentInfo, Vec<u8>), Error> {
        let (content, detached) = (self.content, self.detached);
        let mut stream = self.stream(rng)?;
        let mut ciphertext = Vec::with_capacity(content.len().saturating_add(16));
        stream.update(content, &mut ciphertext)?;
        let (prepared, mac) = stream.seal(&mut ciphertext)?;
        let message = prepared.message((!detached).then(|| ciphertext.clone()), mac)?;
        Ok((message, ciphertext))
    }

    /// Starts encrypting content that comes in pieces, as `openssl cms
    /// -encrypt -stream` reads it: draws the content-encryption key and the
    /// IV, makes each recipient's RecipientInfo, and gives the
    /// [`EnvelopedDataStream`] that encrypts each piece as it arrives and
    /// makes the message without its ciphertext, for the caller to write
    /// the ciphertext into. The builder's own content and
    /// [`EnvelopedDataBuilder::detached`] are not used. CBC, AES-GCM and
    /// ChaCha20-Poly1305 encrypt as the pieces come. AES-CCM keeps them and
    /// encrypts them at the end, since its first block holds the content's
    /// length.
    ///
    /// ```
    /// use oxi_ssl_cms::{ContentInfo, DecryptOptions, DecryptionKey, EnvelopedDataBuilder, Recipient};
    /// use oxi_ssl_rand::SystemRng;
    ///
    /// let key = [7u8; 32];
    /// let builder = EnvelopedDataBuilder::new(&[]).recipient(Recipient::kek(&key, b"id"));
    /// let mut stream = builder.stream(&mut SystemRng)?;
    /// let mut ciphertext = Vec::new();
    /// stream.update(b"hello, ", &mut ciphertext)?;
    /// stream.update(b"world", &mut ciphertext)?;
    /// let message = stream.finish(&mut ciphertext)?;
    ///
    /// let mut options = DecryptOptions::default();
    /// options.content = Some(&ciphertext);
    /// let content = message.decrypt(
    ///     &DecryptionKey::Secret { key: &key, id: None },
    ///     &options,
    ///     &mut SystemRng,
    /// )?;
    /// assert_eq!(*content, b"hello, world");
    /// # Ok::<(), oxi_ssl_cms::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Those of [`EnvelopedDataBuilder::build`].
    pub fn stream(self, rng: &mut dyn Rng) -> Result<EnvelopedDataStream, Error> {
        if self.recipients.is_empty() {
            return Err(Error::NoMatchingRecipient);
        }
        let authenticated = self.cipher.is_authenticated();
        if self.pkcs7 && authenticated {
            return Err(Error::UnsupportedAlgorithm);
        }
        let mut cek = Zeroizing::new(vec![0; self.cipher.key_len()]);
        fill(rng, &mut cek)?;
        let mut iv = vec![0; self.cipher.iv_len()];
        fill(rng, &mut iv)?;
        let identifier = if self.pkcs7 {
            self.cipher.pkcs7_identifier(&iv)
        } else {
            self.cipher.identifier(&iv)
        };
        // The IV drawn, which the Triple-DES wrap carries in its ciphertext
        // rather than in the parameters.
        let parameters = Parameters {
            iv,
            ..self.cipher.parameters(&identifier)?
        };
        let auth_attributes = self.auth_attributes.filter(|_| authenticated);
        let aad = auth_attributes
            .as_ref()
            .map(Attributes::to_der)
            .unwrap_or_default();
        let encryptor = self.cipher.encryptor(&cek, &parameters, &aad)?;
        let recipient_infos = self
            .recipients
            .iter()
            .map(|recipient| recipient_info(recipient, self.cipher, &cek, self.pkcs7, rng))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(EnvelopedDataStream {
            prepared: Prepared {
                content_type: self.content_type,
                identifier,
                authenticated,
                tag_len: parameters.tag_len,
                recipient_infos,
                auth_attributes,
                unprotected_attributes: self.unprotected_attributes,
            },
            encryptor,
        })
    }
}

/// Everything an EnvelopedData or AuthEnvelopedData holds but its
/// ciphertext and tag.
#[derive(Clone, Debug)]
struct Prepared {
    content_type: ObjectIdentifier,
    identifier: AlgorithmIdentifier,
    authenticated: bool,
    tag_len: usize,
    recipient_infos: Vec<RecipientInfo>,
    auth_attributes: Option<Attributes>,
    unprotected_attributes: Option<Attributes>,
}

impl Prepared {
    /// The message, carrying `ciphertext` if given, with the tag `mac` of
    /// an authenticated cipher.
    fn message(&self, ciphertext: Option<Vec<u8>>, mac: Vec<u8>) -> Result<ContentInfo, Error> {
        let encrypted_content_info = EncryptedContentInfo::new(
            self.content_type.clone(),
            self.identifier.clone(),
            ciphertext,
        );
        let mut writer = Writer::new();
        let content_type = if self.authenticated {
            AuthEnvelopedData {
                version: 0,
                originator_info: None,
                recipient_infos: self.recipient_infos.clone(),
                auth_encrypted_content_info: encrypted_content_info,
                auth_attributes: self.auth_attributes.clone(),
                mac,
                unauth_attributes: self.unprotected_attributes.clone(),
            }
            .encode(&mut writer);
            oid::AUTH_ENVELOPED_DATA
        } else {
            let version = version(&self.recipient_infos, self.unprotected_attributes.is_some());
            EnvelopedData {
                version,
                originator_info: None,
                recipient_infos: self.recipient_infos.clone(),
                encrypted_content_info,
                unprotected_attributes: self.unprotected_attributes.clone(),
            }
            .encode(&mut writer);
            oid::ENVELOPED_DATA
        };
        ContentInfo::wrap(&content_type, &writer.into_vec())
    }
}

/// An [`EnvelopedDataBuilder`]'s encryption of content that comes in
/// pieces ([`EnvelopedDataBuilder::stream`]).
#[derive(Debug)]
pub struct EnvelopedDataStream {
    prepared: Prepared,
    encryptor: crate::cipher::Encryptor,
}

impl EnvelopedDataStream {
    /// Encrypts the next piece of the content, appending to `ciphertext`
    /// the ciphertext it completes: for CBC every whole block, for AES-GCM
    /// and ChaCha20-Poly1305 every byte, and for AES-CCM nothing until
    /// [`EnvelopedDataStream::finish`].
    ///
    /// # Errors
    ///
    /// [`Error::Symm`] when the content grows past what one key and nonce
    /// may encrypt, 2^36 − 32 bytes for AES-GCM and 2^38 − 64 for
    /// ChaCha20-Poly1305; then nothing is appended.
    pub fn update(&mut self, plaintext: &[u8], ciphertext: &mut Vec<u8>) -> Result<(), Error> {
        self.encryptor.update(plaintext, ciphertext)
    }

    /// The message as it is before the content is encrypted, without its
    /// ciphertext, and with an authenticated cipher's tag all zeros: so
    /// everything the finished message holds before its ciphertext. A
    /// writer that streams the ciphertext writes that part from this
    /// message.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] only if the message cannot be written, which a
    /// message this crate builds never makes happen.
    pub fn message(&self) -> Result<ContentInfo, Error> {
        let mac = if self.prepared.authenticated {
            vec![0; self.prepared.tag_len]
        } else {
            Vec::new()
        };
        self.prepared.message(None, mac)
    }

    /// Appends the rest of the ciphertext, the padded last block of CBC or
    /// the whole ciphertext of AES-CCM, and writes the message without its
    /// ciphertext.
    ///
    /// # Errors
    ///
    /// [`Error::Symm`] when the cipher refuses the content.
    pub fn finish(self, ciphertext: &mut Vec<u8>) -> Result<ContentInfo, Error> {
        let (prepared, mac) = self.seal(ciphertext)?;
        prepared.message(None, mac)
    }

    /// Appends the rest of the ciphertext and returns the tag.
    fn seal(self, ciphertext: &mut Vec<u8>) -> Result<(Prepared, Vec<u8>), Error> {
        let mac = self.encryptor.finish(ciphertext)?;
        Ok((self.prepared, mac))
    }
}

/// EnvelopedData's version (RFC 5652 section 6.1) for a message without
/// originatorInfo: 3 with a password or other recipient, 0 when every
/// recipient is version 0 and there are no unprotected attributes, and 2
/// otherwise.
fn version(recipient_infos: &[RecipientInfo], unprotected: bool) -> u64 {
    if recipient_infos.iter().any(|info| {
        matches!(
            info,
            RecipientInfo::Password(_) | RecipientInfo::Kem(_) | RecipientInfo::Other { .. }
        )
    }) {
        3
    } else if !unprotected && recipient_infos.iter().all(|info| info.version() == 0) {
        0
    } else {
        2
    }
}

fn fill(rng: &mut dyn Rng, out: &mut [u8]) -> Result<(), Error> {
    rng.fill_bytes(out).map_err(|_| Error::Random)
}

/// The RecipientInfo that gives `recipient` the key `cek` of `cipher`.
fn recipient_info(
    recipient: &Recipient<'_>,
    cipher: ContentCipher,
    cek: &[u8],
    pkcs7: bool,
    mut rng: &mut dyn Rng,
) -> Result<RecipientInfo, Error> {
    let default_wrap = KeyWrap::for_cipher(cipher);
    match &recipient.kind {
        Kind::Certificate(certificate) => {
            let rid = CertificateIdentifier::for_certificate(certificate, recipient.key_id)?;
            let key = certificate.public_key()?;
            if pkcs7 && (recipient.key_id || !matches!(key, PublicKey::Rsa(_))) {
                return Err(Error::UnsupportedKey);
            }
            match &key {
                PublicKey::Rsa(rsa) => {
                    let encrypted_key = match &recipient.padding {
                        KeyTransportPadding::Pkcs1v15 => rsa.encrypt_pkcs1v15(cek, &mut rng),
                        KeyTransportPadding::Oaep {
                            digest,
                            mgf1_digest,
                            label,
                        } => rsa.encrypt_oaep(
                            &OaepParams::new(*digest)
                                .with_mgf1_digest(*mgf1_digest)
                                .with_label(label),
                            cek,
                            &mut rng,
                        ),
                    }
                    .map_err(|_| Error::UnsupportedKey)?;
                    Ok(RecipientInfo::KeyTransport(alloc::boxed::Box::new(
                        KeyTransRecipientInfo {
                            version: if recipient.key_id { 2 } else { 0 },
                            rid,
                            key_encryption_algorithm: recipient.padding.identifier()?,
                            encrypted_key,
                        },
                    )))
                }
                PublicKey::Ec { .. } | PublicKey::X25519(_) | PublicKey::X448(_) => {
                    agreement(recipient, &key, rid, cek, default_wrap, rng)
                }
                PublicKey::MlKem(ek) => {
                    let wrap = recipient.wrap.unwrap_or(default_wrap);
                    let kek_length = wrap.kek_len() as u64;
                    let kdf =
                        hkdf_identifier(recipient.kem_kdf).ok_or(Error::UnsupportedAlgorithm)?;
                    let wrap_identifier = wrap.identifier();
                    let (kem_ciphertext, secret) =
                        ek.encapsulate(&mut rng).map_err(|_| Error::Random)?;
                    let info = kem_kdf_info(&wrap_identifier, kek_length, recipient.ukm.as_deref());
                    let kek = kem_kek(recipient.kem_kdf, secret.as_bytes(), &info, wrap.kek_len())?;
                    let kem = AlgorithmIdentifier::new(
                        oxi_ssl_pkcs::KeyAlgorithm::MlKem(ek.parameter_set()).oid(),
                    );
                    Ok(RecipientInfo::Kem(alloc::boxed::Box::new(
                        KemRecipientInfo {
                            version: 0,
                            rid,
                            kem,
                            kem_ciphertext,
                            kdf,
                            kek_length,
                            ukm: recipient.ukm.clone(),
                            wrap: wrap_identifier,
                            encrypted_key: wrap.wrap(&kek, cek, rng)?,
                        },
                    )))
                }
                _ => Err(Error::UnsupportedKey),
            }
        }
        Kind::Kek { key, id } => {
            if pkcs7 {
                return Err(Error::UnsupportedKey);
            }
            let wrap = recipient.wrap.unwrap_or(KeyWrap::for_key_len(key.len()));
            if key.len() != wrap.kek_len() {
                return Err(Error::InvalidKeyLength);
            }
            Ok(RecipientInfo::Kek(alloc::boxed::Box::new(
                KekRecipientInfo {
                    version: 4,
                    key_identifier: id.clone(),
                    key_attributes: Vec::new(),
                    key_encryption_algorithm: wrap.identifier(),
                    encrypted_key: wrap.wrap(key, cek, rng)?,
                },
            )))
        }
        Kind::Password(password) => {
            if pkcs7 {
                return Err(Error::UnsupportedKey);
            }
            let kek_cipher = match recipient.kek_cipher {
                Some(kek_cipher) if !kek_cipher.is_authenticated() => kek_cipher,
                Some(_) => return Err(Error::UnsupportedAlgorithm),
                None if !cipher.is_authenticated() => cipher,
                None => match cipher.key_len() {
                    16 => ContentCipher::Aes128Cbc,
                    24 => ContentCipher::Aes192Cbc,
                    _ => ContentCipher::Aes256Cbc,
                },
            };
            let mut salt = vec![0; PBKDF2_SALT_LEN];
            fill(rng, &mut salt)?;
            let kdf = Pbkdf2 {
                salt,
                iterations: PBKDF2_ITERATIONS,
                key_length: None,
                prf: Digest::Sha1,
            };
            let kek = kdf.derive(password, kek_cipher.key_len())?;
            let mut iv = vec![0; kek_cipher.iv_len()];
            fill(rng, &mut iv)?;
            let encrypted_key = pwri_wrap(kek_cipher, &kek, &iv, cek, rng)?;
            Ok(RecipientInfo::Password(alloc::boxed::Box::new(
                PasswordRecipientInfo {
                    version: 0,
                    key_derivation_algorithm: Some(kdf.identifier()),
                    key_encryption_algorithm: AlgorithmIdentifier::with_parameters(
                        oid::PWRI_KEK,
                        if kek_cipher.is_ecb() {
                            AlgorithmIdentifier::new(kek_cipher.oid()).to_der()
                        } else {
                            kek_cipher.identifier(&iv).to_der()
                        },
                    ),
                    encrypted_key,
                },
            )))
        }
    }
}

/// A key agreement recipient: an ephemeral key on the recipient's curve,
/// the KEK the KDF derives from the shared secret, and the wrapped key.
fn agreement(
    recipient: &Recipient<'_>,
    key: &PublicKey,
    rid: CertificateIdentifier,
    cek: &[u8],
    default_wrap: KeyWrap,
    mut rng: &mut dyn Rng,
) -> Result<RecipientInfo, Error> {
    let wrap = recipient.wrap.unwrap_or(default_wrap);
    let ukm = recipient.ukm.as_deref();
    let (algorithm, public, kek, default_kdf) = match key {
        PublicKey::Ec { key, .. } => {
            let kdf = recipient
                .agreement_kdf
                .unwrap_or(AgreementKdf::X963(Digest::Sha1));
            let ephemeral =
                ec::PrivateKey::generate(key.curve(), &mut rng).map_err(|_| Error::Random)?;
            let secret = ephemeral
                .diffie_hellman(key)
                .map_err(|_| Error::KeyAgreement)?;
            (
                AlgorithmIdentifier::new(oid::EC_PUBLIC_KEY),
                ephemeral.public_key().to_sec1(false),
                kdf.derive(secret.as_bytes(), wrap, ukm)?,
                kdf,
            )
        }
        PublicKey::X25519(key) => {
            let kdf = recipient
                .agreement_kdf
                .unwrap_or(AgreementKdf::X963(Digest::Sha256));
            let ephemeral = x25519::PrivateKey::generate(&mut rng).map_err(|_| Error::Random)?;
            let secret = ephemeral
                .diffie_hellman(key)
                .map_err(|_| Error::KeyAgreement)?;
            (
                AlgorithmIdentifier::new(oid::X25519),
                ephemeral.public_key().as_bytes().to_vec(),
                kdf.derive(secret.as_bytes(), wrap, ukm)?,
                kdf,
            )
        }
        PublicKey::X448(key) => {
            let kdf = recipient
                .agreement_kdf
                .unwrap_or(AgreementKdf::X963(Digest::Sha512));
            let ephemeral = x448::PrivateKey::generate(&mut rng).map_err(|_| Error::Random)?;
            let secret = ephemeral
                .diffie_hellman(key)
                .map_err(|_| Error::KeyAgreement)?;
            (
                AlgorithmIdentifier::new(oid::X448),
                ephemeral.public_key().as_bytes().to_vec(),
                kdf.derive(secret.as_bytes(), wrap, ukm)?,
                kdf,
            )
        }
        _ => return Err(Error::UnsupportedKey),
    };
    if recipient.cofactor && !matches!(key, PublicKey::Ec { .. }) {
        return Err(Error::UnsupportedAlgorithm);
    }
    let scheme = default_kdf
        .scheme_oid(recipient.cofactor)
        .ok_or(Error::UnsupportedAlgorithm)?;
    let mut bits = vec![0];
    bits.extend_from_slice(&public);
    Ok(RecipientInfo::KeyAgreement(alloc::boxed::Box::new(
        KeyAgreeRecipientInfo {
            version: 3,
            originator: Originator::PublicKey { algorithm, bits },
            ukm: recipient.ukm.clone(),
            key_encryption_algorithm: AlgorithmIdentifier::with_parameters(
                scheme,
                wrap.identifier().to_der(),
            ),
            recipient_encrypted_keys: vec![RecipientEncryptedKey {
                rid,
                key_attributes: Vec::new(),
                encrypted_key: wrap.wrap(&kek, cek, rng)?,
            }],
        },
    )))
}

#[cfg(test)]
mod tests {
    use oxi_ssl_rand::Rng;

    use crate::{ContentCipher, EnvelopedDataBuilder, Recipient};

    /// Counts up from where it starts, so two runs draw the same key and IV.
    struct Counter(u8);

    impl Rng for Counter {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
            for byte in dest {
                *byte = self.0;
                self.0 = self.0.wrapping_add(1);
            }
            Ok(())
        }
    }

    #[test]
    fn debug_shows_no_key_password_or_plaintext() {
        let secret = b"kek-secret-kek-secret-kek-secret";
        let password = b"a password";
        let content = b"the plaintext";
        let builder = EnvelopedDataBuilder::new(content)
            .recipient(Recipient::kek(secret, b"id"))
            .recipient(Recipient::password(password));
        let keys = [
            crate::DecryptionKey::Secret {
                key: secret,
                id: Some(b"id"),
            },
            crate::DecryptionKey::Password(password),
        ];
        let text = alloc::format!("{builder:?} {keys:?}");
        for hidden in [&secret[..], password, content] {
            let bytes = alloc::format!("{hidden:?}");
            assert!(!text.contains(&bytes[1..bytes.len() - 1]), "{text}");
        }
        assert!(text.contains("<redacted>"));
    }

    #[test]
    fn content_encrypted_in_pieces_is_the_content_encrypted_whole() {
        let content: Vec<u8> = (0..10_000u32).map(|at| (at * 31) as u8).collect();
        for cipher in [
            ContentCipher::Aes256Cbc,
            ContentCipher::DesEde3Cbc,
            ContentCipher::Aes128Gcm,
            ContentCipher::Aes256Gcm,
            ContentCipher::ChaCha20Poly1305,
            ContentCipher::Aes128Ccm,
        ] {
            let builder = || {
                EnvelopedDataBuilder::new(&content)
                    .cipher(cipher)
                    .recipient(Recipient::kek(&[7; 32], b"id"))
            };
            let (whole, ciphertext) = builder()
                .detached()
                .build_detached(&mut Counter(0))
                .expect("encrypts whole");
            let mut stream = builder().stream(&mut Counter(0)).expect("starts");
            let before = stream.message().expect("the message so far");
            let mut pieces = Vec::new();
            let mut fed = 0;
            for piece in content.chunks(4093) {
                stream.update(piece, &mut pieces).expect("encrypts");
                fed += piece.len();
                match cipher {
                    ContentCipher::Aes256Cbc | ContentCipher::DesEde3Cbc => {
                        assert!(pieces.len() + 16 > fed, "{cipher:?} encrypts as it goes");
                    }
                    ContentCipher::Aes128Ccm => assert!(pieces.is_empty(), "CCM waits"),
                    _ => assert_eq!(pieces.len(), fed, "{cipher:?} encrypts every byte"),
                }
            }
            let after = stream.finish(&mut pieces).expect("finishes");
            assert_eq!(pieces, ciphertext, "{cipher:?}");
            assert_eq!(after.to_ber(), whole.to_ber(), "{cipher:?}");
            assert_eq!(before.to_ber().len(), after.to_ber().len(), "{cipher:?}");
            if !cipher.is_authenticated() {
                assert_eq!(before.to_ber(), after.to_ber(), "{cipher:?}");
            }
        }
    }
}
