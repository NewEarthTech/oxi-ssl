//! Decryption of EnvelopedData and AuthEnvelopedData as `openssl cms
//! -decrypt` does it: find the recipients a key can open, recover the
//! content-encryption key, and decrypt the content.
//!
//! Key transport keeps OpenSSL 4.1.1's countermeasure to the million
//! message attack (openssl-cms(1), CMS_decrypt(3)), as its runs show it
//! (docs/research/cms-oracle.md). RSA PKCS #1 v1.5 decryption rejects
//! implicitly (oxi-ssl-pkey), so it always yields a message. Every key
//! transport recipient the key fits is tried, none ending the search, and
//! the last one that yields a message gives the key; [`select_key`] keeps
//! that message when its length is the cipher's key length and a random key
//! otherwise, in constant time, and a random key stands in when none yields
//! one. A random key fails the content's padding or tag check ("bad
//! decrypt") but for one time in 256 with CBC, when it decrypts to garbage.
//! `debug` (`-debug_decrypt`) turns the countermeasure off: the first key
//! transport recipient that yields a message ends the search, and a wrong
//! length or a failure is reported.

use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_pkcs::{KeyAlgorithm, PrivateKey, PublicKey};
use oxi_ssl_pkey::rsa::{OaepParams, RsaPrivateKey};
use oxi_ssl_pkey::{ec, ml_kem, x448, x25519};
use oxi_ssl_rand::Rng;
use oxi_ssl_x509::Certificate;
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::cipher::{ContentCipher, KeyWrap, pwri_unwrap};
use crate::kek::{AgreementKdf, KeyTransportPadding, Pbkdf2, hkdf_digest, kem_kek};
use crate::recipient::{
    KekRecipientInfo, KemRecipientInfo, KeyAgreeRecipientInfo, KeyTransRecipientInfo,
    PasswordRecipientInfo,
};
use crate::{AlgorithmIdentifier, EncryptedContentInfo, Error, RecipientInfo, oid};

/// What a recipient decrypts with. Its `Debug` shows neither a secret key
/// nor a password.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum DecryptionKey<'a> {
    /// A private key (`-inkey`), and the recipient's certificate when it
    /// is known (`-recip`), which picks the recipient it names. Without a
    /// certificate every recipient the key's type fits is tried in order.
    PrivateKey {
        /// The recipient's private key: RSA for key transport, an EC,
        /// X25519, or X448 key for key agreement, ML-KEM for a KEM
        /// recipient.
        key: &'a PrivateKey,
        /// The recipient's certificate.
        certificate: Option<&'a Certificate>,
    },
    /// A key-encryption key (`-secretkey`) for a KEK recipient, and its
    /// identifier (`-secretkeyid`); without one every KEK recipient is
    /// tried.
    Secret {
        /// The key-encryption key.
        key: &'a [u8],
        /// The KEKIdentifier's keyIdentifier.
        id: Option<&'a [u8]>,
    },
    /// A password (`-pwri_password`) for a password recipient.
    Password(&'a [u8]),
}

impl core::fmt::Debug for DecryptionKey<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PrivateKey { key, certificate } => f
                .debug_struct("PrivateKey")
                .field("key", key)
                .field("certificate", certificate)
                .finish(),
            Self::Secret { id, .. } => f
                .debug_struct("Secret")
                .field("key", &Redacted)
                .field("id", id)
                .finish(),
            Self::Password(_) => f.debug_tuple("Password").field(&Redacted).finish(),
        }
    }
}

/// What `Debug` shows in place of a secret.
pub(crate) struct Redacted;

impl core::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// How a message is decrypted.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct DecryptOptions<'a> {
    /// The ciphertext of a message that carries none (`-content`).
    pub content: Option<&'a [u8]>,
    /// `-debug_decrypt`: report each recipient's failure instead of
    /// decrypting with a random key. Use with caution: the failures it
    /// reports are an oracle on RSA PKCS #1 v1.5.
    pub debug: bool,
    /// The most PBKDF2 iterations one decryption spends, over all the
    /// password recipients it tries: 2,000,000, about 3 s of HMAC-SHA-1
    /// (`cms_robustness.rs` times it). OpenSSL writes 2,048 and bounds
    /// none.
    pub max_iterations: u32,
    /// The originator's certificate (`-originator`): a key agreement
    /// recipient agrees with its public key in place of the key the
    /// message names, as OpenSSL does, so it opens a message whose
    /// originator is named by certificate (RFC 5652 section 6.2.2's
    /// issuerAndSerialNumber or subjectKeyIdentifier), which needs it, and
    /// fails one whose ephemeral key was the one that agreed.
    pub originator: Option<&'a Certificate>,
}

impl Default for DecryptOptions<'_> {
    fn default() -> Self {
        Self {
            content: None,
            debug: false,
            max_iterations: 2_000_000,
            originator: None,
        }
    }
}

/// What EnvelopedData and AuthEnvelopedData share for decryption.
pub(crate) struct Envelope<'a> {
    pub(crate) recipients: &'a [RecipientInfo],
    pub(crate) content: &'a EncryptedContentInfo,
    /// AuthEnvelopedData's associated data, the DER of its authAttrs, and
    /// its mac.
    pub(crate) authenticated: Option<(Vec<u8>, &'a [u8])>,
}

impl Envelope<'_> {
    /// Decrypts the content with `key`.
    pub(crate) fn decrypt(
        &self,
        key: &DecryptionKey<'_>,
        options: &DecryptOptions<'_>,
        rng: &mut dyn Rng,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        // OpenSSL opens the recipients first and the content after, so a
        // key no recipient fits fails as such whatever the content holds.
        let algorithm = self.content.content_encryption_algorithm();
        let cipher = ContentCipher::from_oid(algorithm.oid());
        let key_len = cipher.map_or(32, ContentCipher::key_len);
        let recovered = recover(self.recipients, key, key_len, options, rng)?;
        let cipher = cipher.ok_or(Error::UnknownCipher)?;
        if cipher.is_authenticated() != self.authenticated.is_some() {
            return Err(Error::UnknownCipher);
        }
        let parameters = cipher.parameters(algorithm)?;
        let ciphertext = self
            .content
            .encrypted_content()
            .or(options.content)
            .ok_or(Error::NoContent)?;
        let (aad, tag) = match &self.authenticated {
            Some((aad, mac)) => (aad.as_slice(), *mac),
            None => (&[][..], &[][..]),
        };
        // The length of a transported key is checked once the content has
        // passed its other checks, as OpenSSL checks it when it sets the
        // key, and the tag's after that, as OpenSSL sets the tag.
        let cek = match recovered {
            Recovered::Key(cek) => cek,
            Recovered::Transported { message, random } => message.key(&random, options.debug)?,
        };
        // OpenSSL checks as many tag bytes as the mac holds, four or more,
        // whatever aes-ICVlen says; RFC 5084 makes the mac aes-ICVlen bytes.
        if tag.len() != parameters.tag_len {
            return Err(Error::TagLength);
        }
        cipher.decrypt(&cek, &parameters, aad, ciphertext, tag)
    }
}

/// What the recipients give: a key, or a key transport recipient's
/// message, whose length is checked against the cipher's once the content
/// has passed its other checks, with the random key that replaces it.
enum Recovered {
    Key(Zeroizing<Vec<u8>>),
    Transported {
        message: Transported,
        random: Zeroizing<Vec<u8>>,
    },
}

/// One recipient's attempt: the key it recovered, or why it failed.
enum Attempt {
    Key(Zeroizing<Vec<u8>>),
    Failed(Error),
}

/// The content-encryption key, `key_len` bytes, that `key` recovers.
fn recover(
    recipients: &[RecipientInfo],
    key: &DecryptionKey<'_>,
    key_len: usize,
    options: &DecryptOptions<'_>,
    rng: &mut dyn Rng,
) -> Result<Recovered, Error> {
    match *key {
        DecryptionKey::PrivateKey { key, certificate } => {
            private(recipients, key, certificate, key_len, options, rng)
        }
        DecryptionKey::Secret { key, id } => {
            let mut last = Error::NoMatchingRecipient;
            for info in recipients {
                let RecipientInfo::Kek(kekri) = info else {
                    continue;
                };
                if id.is_some_and(|id| id != kekri.key_identifier.as_slice()) {
                    continue;
                }
                match kek(kekri, key, key_len) {
                    Attempt::Key(cek) => return Ok(Recovered::Key(cek)),
                    Attempt::Failed(error) => last = error,
                }
            }
            Err(last)
        }
        DecryptionKey::Password(password) => {
            let mut last = Error::NoMatchingRecipient;
            let mut budget = options.max_iterations;
            for info in recipients {
                let RecipientInfo::Password(pwri) = info else {
                    continue;
                };
                match self::password(pwri, password, key_len, &mut budget) {
                    Attempt::Key(cek) => return Ok(Recovered::Key(cek)),
                    Attempt::Failed(error) => last = error,
                }
            }
            Err(last)
        }
    }
}

/// The search for a private key's recipient (module docs).
fn private(
    recipients: &[RecipientInfo],
    key: &PrivateKey,
    certificate: Option<&Certificate>,
    key_len: usize,
    options: &DecryptOptions<'_>,
    rng: &mut dyn Rng,
) -> Result<Recovered, Error> {
    let debug = options.debug;
    let mut random = Zeroizing::new(vec![0; key_len]);
    rng.fill_bytes(&mut random).map_err(|_| Error::Random)?;
    let names = |rid: &crate::CertificateIdentifier| certificate.is_none_or(|c| rid.matches(c));
    let mut transported = false;
    let mut found = None;
    let mut last = Error::NoMatchingRecipient;
    for info in recipients {
        let attempt = match (info, key) {
            (RecipientInfo::KeyTransport(ktri), PrivateKey::Rsa(rsa)) if names(&ktri.rid) => {
                transported = true;
                match transport(ktri, rsa, rng) {
                    Ok(message) => {
                        found = Some(message);
                        if debug {
                            break;
                        }
                    }
                    Err(error) => last = error,
                }
                continue;
            }
            (
                RecipientInfo::KeyAgreement(kari),
                PrivateKey::Ec { .. } | PrivateKey::X25519(_) | PrivateKey::X448(_),
            ) if kari
                .recipient_encrypted_keys
                .iter()
                .any(|rek| names(&rek.rid)) =>
            {
                agreement(kari, key, certificate, options.originator, key_len)
            }
            (RecipientInfo::Kem(kemri), PrivateKey::MlKem(dk)) if names(&kemri.rid) => {
                kem(kemri, dk, key_len)
            }
            _ => continue,
        };
        match attempt {
            Attempt::Key(cek) => return Ok(Recovered::Key(cek)),
            Attempt::Failed(error) => last = error,
        }
    }
    if !transported {
        return Err(last);
    }
    match found {
        Some(message) => Ok(Recovered::Transported { message, random }),
        None if debug => Err(last),
        None => Ok(Recovered::Key(random)),
    }
}

/// What a key transport recipient's RSA decryption yields.
enum Transported {
    /// PKCS #1 v1.5's `k`-byte block, the message, real or synthetic, at
    /// its front, and the message's length, both as secret as the message.
    Pkcs1 { block: Zeroizing<Vec<u8>>, len: u32 },
    /// RSA-OAEP's message, whose length the decoding has released.
    Oaep(Zeroizing<Vec<u8>>),
}

impl Transported {
    /// The content-encryption key, as long as `random`: the message when
    /// it is that long, else `random`, or with `debug` the error OpenSSL
    /// reports.
    fn key(self, random: &[u8], debug: bool) -> Result<Zeroizing<Vec<u8>>, Error> {
        let key_len = random.len();
        match self {
            Self::Pkcs1 { block, .. } if block.len() < key_len => {
                if debug {
                    Err(Error::KeyTransportLength)
                } else {
                    Ok(Zeroizing::new(random.to_vec()))
                }
            }
            Self::Pkcs1 { block, len } if debug => {
                // -debug_decrypt reports the length, as OpenSSL does.
                if bool::from(len.ct_eq(&(key_len as u32))) {
                    Ok(Zeroizing::new(block[..key_len].to_vec()))
                } else {
                    Err(Error::KeyTransportLength)
                }
            }
            Self::Pkcs1 { block, len } => Ok(select_key(&block, len, random)),
            Self::Oaep(message) if message.len() == key_len => Ok(message),
            Self::Oaep(_) if debug => Err(Error::KeyTransportLength),
            Self::Oaep(_) => Ok(Zeroizing::new(random.to_vec())),
        }
    }
}

/// RSA key transport's decryption. PKCS #1 v1.5 fails only for what the
/// ciphertext and the public key show; RSA-OAEP's decoding fails visibly,
/// as OpenSSL's does.
fn transport(
    ktri: &KeyTransRecipientInfo,
    rsa: &RsaPrivateKey,
    mut rng: &mut dyn Rng,
) -> Result<Transported, Error> {
    match KeyTransportPadding::of(&ktri.key_encryption_algorithm)? {
        KeyTransportPadding::Pkcs1v15 => rsa
            .decrypt_pkcs1v15_block(&ktri.encrypted_key, &mut rng)
            .map(|(block, len)| Transported::Pkcs1 { block, len })
            .map_err(|_| Error::KeyTransportDecrypt),
        KeyTransportPadding::Oaep {
            digest,
            mgf1_digest,
            label,
        } => {
            let params = OaepParams::new(digest)
                .with_mgf1_digest(mgf1_digest)
                .with_label(&label);
            rsa.decrypt_oaep(&params, &ktri.encrypted_key, &mut rng)
                .map(Transported::Oaep)
                .map_err(|_| Error::KeyTransportDecrypt)
        }
    }
}

/// The content-encryption key from an RSA PKCS #1 v1.5 block: its first
/// `random.len()` bytes when `len`, the decrypted message's length, is
/// that length, else `random`. `block` and `len` are as secret as the
/// message, so the comparison is constant time and every byte is selected,
/// whichever way it goes. Not generic and kept out of line, so that
/// `scripts/ct-scans/cms.scan` roots it.
#[inline(never)]
fn select_key(block: &[u8], len: u32, random: &[u8]) -> Zeroizing<Vec<u8>> {
    let right = len.ct_eq(&(random.len() as u32));
    let mut key = Zeroizing::new(vec![0u8; random.len()]);
    for ((out, decrypted), drawn) in key.iter_mut().zip(block).zip(random) {
        *out = u8::conditional_select(drawn, decrypted, right);
    }
    key
}

/// Key agreement: the key-encryption key from the private key and the
/// originator's public key, the ephemeral one the message carries or the
/// one of `originator`'s certificate, which unwraps the key of each
/// RecipientEncryptedKey the certificate names, or of every one without a
/// certificate.
fn agreement(
    kari: &KeyAgreeRecipientInfo,
    key: &PrivateKey,
    certificate: Option<&Certificate>,
    originator: Option<&Certificate>,
    key_len: usize,
) -> Attempt {
    let kek = match agreement_kek(kari, key, originator) {
        Ok(kek) => kek,
        Err(error) => return Attempt::Failed(error),
    };
    let wrap = match agreement_wrap(kari) {
        Ok(wrap) => wrap,
        Err(error) => return Attempt::Failed(error),
    };
    let mut last = Error::NoMatchingRecipient;
    for rek in &kari.recipient_encrypted_keys {
        if certificate.is_some_and(|c| !rek.rid.matches(c)) {
            continue;
        }
        match wrap.unwrap(&kek, &rek.encrypted_key) {
            Ok(cek) if cek.len() == key_len => return Attempt::Key(cek),
            Ok(_) => last = Error::InvalidKeyLength,
            Err(error) => last = error,
        }
    }
    Attempt::Failed(last)
}

/// The key wrap a KeyAgreeRecipientInfo's keyEncryptionAlgorithm carries
/// as its parameters.
fn agreement_wrap(kari: &KeyAgreeRecipientInfo) -> Result<KeyWrap, Error> {
    let parameters = kari
        .key_encryption_algorithm
        .parameters()
        .ok_or(Error::InvalidParameters)?;
    let wrap = AlgorithmIdentifier::decode(
        &mut crate::ber::BerReader::new(parameters, 4),
        parameters.len(),
    )?;
    KeyWrap::of(&wrap).ok_or(Error::UnsupportedAlgorithm)
}

/// The key-encryption key a KeyAgreeRecipientInfo agrees with `key`, and
/// with `originator`'s public key when one is given.
fn agreement_kek(
    kari: &KeyAgreeRecipientInfo,
    key: &PrivateKey,
    originator: Option<&Certificate>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let kdf =
        AgreementKdf::of(kari.key_encryption_algorithm.oid()).ok_or(Error::UnsupportedAlgorithm)?;
    let wrap = agreement_wrap(kari)?;
    if let Some(certificate) = originator {
        let peer = certificate.public_key().map_err(|_| Error::KeyAgreement)?;
        let ukm = kari.ukm.as_deref();
        return match (key, &peer) {
            (PrivateKey::Ec { key, .. }, PublicKey::Ec { key: peer, .. }) => {
                let secret = key.diffie_hellman(peer).map_err(|_| Error::KeyAgreement)?;
                kdf.derive(secret.as_bytes(), wrap, ukm)
            }
            (PrivateKey::X25519(key), PublicKey::X25519(peer)) => {
                let secret = key.diffie_hellman(peer).map_err(|_| Error::KeyAgreement)?;
                kdf.derive(secret.as_bytes(), wrap, ukm)
            }
            (PrivateKey::X448(key), PublicKey::X448(peer)) => {
                let secret = key.diffie_hellman(peer).map_err(|_| Error::KeyAgreement)?;
                kdf.derive(secret.as_bytes(), wrap, ukm)
            }
            _ => Err(Error::KeyAgreement),
        };
    }
    let crate::recipient::Originator::PublicKey { algorithm, .. } = &kari.originator else {
        return Err(Error::UnsupportedAlgorithm);
    };
    let peer = kari.originator.public_key().ok_or(Error::KeyAgreement)?;
    let ukm = kari.ukm.as_deref();
    match key {
        PrivateKey::Ec { key, .. } => {
            let curve = key.curve();
            let named = match algorithm.parameters() {
                None | Some([0x05, 0x00]) => true,
                Some([0x06, len, oid @ ..]) => usize::from(*len) == oid.len() && oid == curve.oid(),
                Some(_) => false,
            };
            if *algorithm.oid() != oid::EC_PUBLIC_KEY || !named {
                return Err(Error::KeyAgreement);
            }
            let peer = ec::PublicKey::from_sec1(curve, peer).map_err(|_| Error::KeyAgreement)?;
            let secret = key.diffie_hellman(&peer).map_err(|_| Error::KeyAgreement)?;
            kdf.derive(secret.as_bytes(), wrap, ukm)
        }
        PrivateKey::X25519(key) => {
            let peer: &[u8; 32] = peer.try_into().map_err(|_| Error::KeyAgreement)?;
            if *algorithm.oid() != oid::X25519 || algorithm.parameters().is_some() {
                return Err(Error::KeyAgreement);
            }
            let secret = key
                .diffie_hellman(&x25519::PublicKey::from_bytes(peer))
                .map_err(|_| Error::KeyAgreement)?;
            kdf.derive(secret.as_bytes(), wrap, ukm)
        }
        PrivateKey::X448(key) => {
            let peer: &[u8; 56] = peer.try_into().map_err(|_| Error::KeyAgreement)?;
            if *algorithm.oid() != oid::X448 || algorithm.parameters().is_some() {
                return Err(Error::KeyAgreement);
            }
            let secret = key
                .diffie_hellman(&x448::PublicKey::from_bytes(peer))
                .map_err(|_| Error::KeyAgreement)?;
            kdf.derive(secret.as_bytes(), wrap, ukm)
        }
        _ => Err(Error::NoMatchingRecipient),
    }
}

/// A KEM recipient: the shared secret `dk` decapsulates, HKDF to the
/// key-encryption key, and the unwrap. ML-KEM rejects implicitly, so a
/// ciphertext made for another key gives a wrong key-encryption key and
/// the unwrap's integrity check fails.
fn kem(kemri: &KemRecipientInfo, dk: &ml_kem::DecapsulationKey, key_len: usize) -> Attempt {
    let run = || -> Result<Zeroizing<Vec<u8>>, Error> {
        let digest = hkdf_digest(&kemri.kdf).ok_or(Error::UnsupportedAlgorithm)?;
        let wrap = KeyWrap::of(&kemri.wrap).ok_or(Error::UnsupportedAlgorithm)?;
        if usize::try_from(kemri.kek_length).ok() != Some(wrap.kek_len()) {
            return Err(Error::InvalidKeyLength);
        }
        if *kemri.kem.oid() != KeyAlgorithm::MlKem(dk.parameter_set()).oid()
            || kemri.kem.parameters().is_some()
        {
            return Err(Error::KeyAgreement);
        }
        let secret = dk
            .decapsulate(&kemri.kem_ciphertext)
            .map_err(|_| Error::KeyAgreement)?;
        let kek = kem_kek(digest, secret.as_bytes(), &kemri.kdf_info(), wrap.kek_len())?;
        let cek = wrap.unwrap(&kek, &kemri.encrypted_key)?;
        if cek.len() == key_len {
            Ok(cek)
        } else {
            Err(Error::InvalidKeyLength)
        }
    };
    run().map_or_else(Attempt::Failed, Attempt::Key)
}

/// A KEK recipient: the key wrap under `key`.
fn kek(kekri: &KekRecipientInfo, key: &[u8], key_len: usize) -> Attempt {
    let Some(wrap) = KeyWrap::of(&kekri.key_encryption_algorithm) else {
        return Attempt::Failed(Error::UnsupportedAlgorithm);
    };
    match wrap.unwrap(key, &kekri.encrypted_key) {
        Ok(cek) if cek.len() == key_len => Attempt::Key(cek),
        Ok(_) => Attempt::Failed(Error::InvalidKeyLength),
        Err(_) => Attempt::Failed(Error::KekUnwrap),
    }
}

/// A password recipient: PBKDF2 to the key-encryption key, then RFC 3211's
/// unwrap under the cipher `id-alg-PWRI-KEK` names.
fn password(
    pwri: &PasswordRecipientInfo,
    password: &[u8],
    key_len: usize,
    budget: &mut u32,
) -> Attempt {
    let mut run = || -> Result<Zeroizing<Vec<u8>>, Error> {
        let kdf = Pbkdf2::of(
            pwri.key_derivation_algorithm
                .as_ref()
                .ok_or(Error::UnsupportedAlgorithm)?,
        )?;
        *budget = budget
            .checked_sub(kdf.iterations)
            .ok_or(Error::InvalidParameters)?;
        let (cipher, iv) = pwri_cipher(&pwri.key_encryption_algorithm)?;
        let kek = kdf.derive(password, cipher.key_len())?;
        pwri_unwrap(cipher, &kek, &iv, &pwri.encrypted_key, key_len)
    };
    run().map_or_else(Attempt::Failed, Attempt::Key)
}

/// The CBC or ECB cipher and IV an `id-alg-PWRI-KEK` identifier carries:
/// an ECB cipher with no parameters, as OpenSSL writes it, has no IV.
pub(crate) fn pwri_cipher(
    identifier: &AlgorithmIdentifier,
) -> Result<(ContentCipher, Vec<u8>), Error> {
    if *identifier.oid() != oid::PWRI_KEK {
        return Err(Error::UnsupportedAlgorithm);
    }
    let parameters = identifier.parameters().ok_or(Error::InvalidParameters)?;
    let inner = AlgorithmIdentifier::decode(
        &mut crate::ber::BerReader::new(parameters, 4),
        parameters.len(),
    )?;
    let cipher = ContentCipher::from_oid(inner.oid()).ok_or(Error::UnsupportedAlgorithm)?;
    if cipher.is_authenticated() {
        return Err(Error::UnsupportedAlgorithm);
    }
    if cipher.is_ecb() && inner.parameters().is_none() {
        return Ok((cipher, Vec::new()));
    }
    Ok((cipher, cipher.parameters(&inner)?.iv))
}
