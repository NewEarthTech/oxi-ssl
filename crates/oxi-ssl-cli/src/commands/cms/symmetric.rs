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
use super::ContentCipherChoice;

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
        ContentCipherChoice::Aead | ContentCipherChoice::Unwritable { .. } => return None,
    };
    match Lookup::find(name.as_bytes()) {
        Lookup::Cipher(cipher) => Some(cipher),
        _ => None,
    }
}

/// EncryptedData of `content` under `key` (`-secretkey`) and the cipher
/// named.
///
/// # Errors
///
/// [`CmsError::UnknownCipher`] with no cipher or one `enc` does not run,
/// [`CmsError::InvalidKeyLength`] with no key or one of the wrong length,
/// and [`CmsError::Random`] when the generator fails.
pub fn encrypt(
    choice: Option<ContentCipherChoice>,
    key: Option<&[u8]>,
    content_type: ObjectIdentifier,
    content: &[u8],
) -> Result<ContentInfo, CmsError> {
    let cipher = choice.and_then(cipher_of).ok_or(CmsError::UnknownCipher)?;
    let oid = oid_of(cipher).ok_or(CmsError::UnknownCipher)?;
    let key = key.ok_or(CmsError::InvalidKeyLength)?;
    if key.len() != cipher.key_len {
        return Err(CmsError::InvalidKeyLength);
    }
    let mut iv = vec![0u8; cipher.iv_len];
    SystemRng
        .fill_bytes(&mut iv)
        .map_err(|_| CmsError::Random)?;
    let mut engine = Engine::new(cipher, key, &iv, true, false).ok_or(CmsError::UnknownCipher)?;
    let mut ciphertext = Zeroizing::new(Vec::with_capacity(content.len() + 32));
    engine
        .update(content, &mut ciphertext)
        .map_err(|_| CmsError::InvalidParameters)?;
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

/// The content of an EncryptedData message, decrypted with `key`
/// (`-secretkey`), or the reason the oracle gives.
///
/// # Errors
///
/// The oracle's reason: "no key", "type not encrypted data", "unknown
/// cipher", "no content", "cipher parameter initialisation error" for an
/// IV of the wrong length, or "bad decrypt", for a key of the wrong
/// length too.
pub fn decrypt(
    key: Option<&[u8]>,
    message: &ContentInfo,
    detached: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let Content::EncryptedData(encrypted) = message.content() else {
        return Err("type not encrypted data");
    };
    let key = key.ok_or("no key")?;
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
    engine
        .update(ciphertext, &mut plaintext)
        .map_err(|_| "bad decrypt")?;
    engine.finish(&mut plaintext).map_err(|_| "bad decrypt")?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use oxi_ssl::asn1::{ObjectIdentifier, Tag, Writer};
    use oxi_ssl::cms::{
        AlgorithmIdentifier, ContentCipher, EncryptedContentInfo, EncryptedData, Error as CmsError,
    };

    use super::{ContentCipherChoice, decrypt, encrypt};

    const DATA: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.7.1");
    const KEY: [u8; 16] = [7; 16];

    #[test]
    fn encrypted_data_decrypts_under_its_key_only() {
        let cipher = Some(ContentCipherChoice::Cms(ContentCipher::Aes128Cbc));
        let message = encrypt(cipher, Some(&KEY), DATA, b"hello").expect("encrypt");
        assert_eq!(
            decrypt(Some(&KEY), &message, None).map(|plain| plain.to_vec()),
            Ok(b"hello".to_vec())
        );
        assert_eq!(
            decrypt(Some(&[7; 32]), &message, None).err(),
            Some("bad decrypt")
        );
        assert_eq!(decrypt(None, &message, None).err(), Some("no key"));
        assert_eq!(
            encrypt(cipher, Some(&[7; 15]), DATA, b"x").err(),
            Some(CmsError::InvalidKeyLength)
        );
        assert_eq!(
            encrypt(None, Some(&KEY), DATA, b"x").err(),
            Some(CmsError::UnknownCipher)
        );
    }

    #[test]
    fn an_iv_of_the_wrong_length_is_refused() {
        let mut writer = Writer::new();
        writer.element(Tag::OCTET_STRING, &[0; 8]);
        let algorithm = AlgorithmIdentifier::with_parameters(
            ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.1.2"),
            writer.into_vec(),
        );
        let info = EncryptedContentInfo::new(DATA, algorithm, Some(vec![0; 16]));
        let message = EncryptedData::build(info, None).expect("build");
        assert_eq!(
            decrypt(Some(&KEY), &message, None).err(),
            Some("cipher parameter initialisation error")
        );
    }
}
