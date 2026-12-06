//! `-EncryptedData_encrypt` and `-EncryptedData_decrypt`: EncryptedData
//! (RFC 5652 section 8) under `-secretkey`, with the ciphers `enc` runs
//! that have an object identifier, a random IV as the parameters.
//!
//! The CMS library builds EncryptedData around a ciphertext the caller
//! makes and does not decrypt it, so the cipher is `enc`'s engine, which
//! keeps every key and plaintext buffer in wiped memory.

use oxi_ssl::asn1::{ObjectIdentifier, Tag, Writer};
use oxi_ssl::cms::{
    AlgorithmIdentifier, Content, ContentInfo, EncryptedContentInfo, EncryptedData,
    Error as CmsError,
};
use oxi_ssl::rand::{Rng, SystemRng};
use zeroize::Zeroizing;

use super::super::enc::cipher::{Cipher, Engine, Lookup};
use super::{ContentCipherChoice, Request};

/// The object identifier of `cipher`, from its names.
fn oid_of(cipher: &Cipher) -> Option<ObjectIdentifier> {
    cipher
        .names
        .iter()
        .find(|name| name.starts_with(|c: char| c.is_ascii_digit()))
        .and_then(|dotted| dotted.parse().ok())
}

/// `enc`'s row for the cipher the command line named.
fn cipher_of(choice: ContentCipherChoice) -> Option<&'static Cipher> {
    let name = match choice {
        ContentCipherChoice::Cms(cipher) => cipher.name(),
        ContentCipherChoice::Other(cipher) => return Some(cipher),
    };
    match Lookup::find(name.as_bytes()) {
        Lookup::Cipher(cipher) => Some(cipher),
        _ => None,
    }
}

/// EncryptedData of `content` under `-secretkey` and the cipher named.
///
/// # Errors
///
/// [`CmsError::UnknownCipher`] with no cipher or one `enc` does not run,
/// [`CmsError::InvalidKeyLength`] with no key or one of the wrong length,
/// and [`CmsError::Random`] when the generator fails.
pub fn encrypt(
    request: &Request<'_>,
    content_type: ObjectIdentifier,
    content: &[u8],
) -> Result<ContentInfo, CmsError> {
    let cipher = request
        .cipher
        .and_then(cipher_of)
        .ok_or(CmsError::UnknownCipher)?;
    let oid = oid_of(cipher).ok_or(CmsError::UnknownCipher)?;
    let key = request
        .secret_key
        .as_ref()
        .ok_or(CmsError::InvalidKeyLength)?;
    if key.len() != cipher.key_len {
        return Err(CmsError::InvalidKeyLength);
    }
    let mut iv = vec![0u8; cipher.iv_len];
    SystemRng
        .fill_bytes(&mut iv)
        .map_err(|_| CmsError::Random)?;
    let mut engine = Engine::new(cipher, key, &iv, true, false).ok_or(CmsError::UnknownCipher)?;
    let mut ciphertext = Zeroizing::new(Vec::with_capacity(content.len() + 32));
    engine.update(content, &mut ciphertext);
    engine
        .finish(&mut ciphertext)
        .map_err(|_| CmsError::InvalidParameters)?;
    let algorithm = if cipher.iv_len == 0 {
        AlgorithmIdentifier::new(oid)
    } else {
        let mut writer = Writer::new();
        writer.element(Tag::OCTET_STRING, &iv);
        AlgorithmIdentifier::with_parameters(oid, writer.into_vec())
    };
    let info = EncryptedContentInfo::new(content_type, algorithm, Some(ciphertext.to_vec()));
    EncryptedData::build(info, None)
}

/// The content of an EncryptedData message, decrypted with `-secretkey`,
/// or the reason the oracle gives.
///
/// # Errors
///
/// The oracle's reason: "no key", "type not encrypted data", "unknown
/// cipher", "no content", "invalid key length", or "bad decrypt".
pub fn decrypt(
    request: &Request<'_>,
    message: &ContentInfo,
    detached: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let Content::EncryptedData(encrypted) = message.content() else {
        return Err("type not encrypted data");
    };
    let key = request.secret_key.as_ref().ok_or("no key")?;
    let info = encrypted.encrypted_content_info();
    let algorithm = info.content_encryption_algorithm();
    let cipher = match Lookup::find(algorithm.oid().to_string().as_bytes()) {
        Lookup::Cipher(cipher) => cipher,
        _ => return Err("unknown cipher"),
    };
    let ciphertext = info.encrypted_content().or(detached).ok_or("no content")?;
    if key.len() != cipher.key_len {
        return Err("bad decrypt");
    }
    let iv = match algorithm.parameters() {
        Some(parameters) if cipher.iv_len > 0 => {
            let mut reader = oxi_ssl::asn1::Reader::new(parameters);
            let iv: oxi_ssl::asn1::OctetString<'_> = reader
                .read()
                .map_err(|_| "cipher parameter initialisation error")?;
            if iv.as_bytes().len() != cipher.iv_len {
                return Err("cipher parameter initialisation error");
            }
            iv.as_bytes().to_vec()
        }
        _ if cipher.iv_len > 0 => return Err("cipher parameter initialisation error"),
        _ => Vec::new(),
    };
    let mut engine = Engine::new(cipher, key, &iv, false, false).ok_or("unknown cipher")?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    engine.update(ciphertext, &mut plaintext);
    engine.finish(&mut plaintext).map_err(|_| "bad decrypt")?;
    Ok(plaintext)
}
