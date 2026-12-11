//! Decryption takes as long when a key or a padding is bad as when it is
//! good: the countermeasure to the million message attack decrypts the
//! content under a random key rather than returning early when an RSA
//! PKCS #1 v1.5 key transport recipient's message is not a key, and a CBC
//! padding failure is found only after every block is decrypted. Each test
//! compares the two sides with [`timing::assert_same_time`], which fails
//! when one side takes twice as long as the other. The content is large
//! enough that skipping its decryption on the bad side makes the good side
//! take 2.7 times as long under key transport and 40 times as long under
//! CBC, where only the last block would be decrypted.

#![forbid(unsafe_code)]

mod timing;

use std::fs;
use std::path::PathBuf;

use oxi_ssl::cms::{
    Content, ContentCipher, ContentInfo, DecryptOptions, DecryptionKey, EnvelopedDataBuilder,
    Error, Recipient, RecipientInfo,
};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::Certificate;
use oxi_ssl_conformance::kat::vectors_dir;

/// The content: 512 KiB.
const CONTENT_LEN: usize = 512 << 10;

fn cms_dir() -> PathBuf {
    vectors_dir().join("oracle").join("4.1.1").join("cms")
}

/// `message` with its one key transport recipient's encrypted key
/// replaced by `key`, which is as long.
fn with_encrypted_key(message: &ContentInfo, key: &[u8]) -> ContentInfo {
    let Content::EnvelopedData(enveloped) = message.content() else {
        panic!("not EnvelopedData");
    };
    let [RecipientInfo::KeyTransport(ktri)] = enveloped.recipient_infos() else {
        panic!("not one key transport recipient");
    };
    let mut bytes = message.to_ber().to_vec();
    let at = bytes
        .windows(ktri.encrypted_key().len())
        .position(|window| window == ktri.encrypted_key())
        .expect("encrypted key");
    bytes[at..at + key.len()].copy_from_slice(key);
    ContentInfo::from_ber(&bytes).expect("reads")
}

#[test]
fn key_transport_takes_as_long_when_the_key_is_bad() {
    let dir = cms_dir();
    let certificate =
        Certificate::from_pem(&fs::read(dir.join("certs").join("RSA.pem")).expect("cert"))
            .expect("cert");
    let key = PrivateKey::from_pem(&fs::read(dir.join("keys").join("RSA.pem")).expect("key"))
        .expect("key");
    let content = vec![0x5a; CONTENT_LEN];
    let message = EnvelopedDataBuilder::new(&content)
        .recipient(Recipient::certificate(&certificate))
        .build(&mut SystemRng)
        .expect("built");
    // A ciphertext whose padding does not check: RSA decryption rejects it
    // implicitly, and the countermeasure's random key decrypts the content.
    let modulus_len = 256;
    let mut garbage = vec![0x11; modulus_len];
    garbage[0] = 0x01;
    let bad = with_encrypted_key(&message, &garbage);
    let decrypt = |message: &ContentInfo| {
        message.decrypt(
            &DecryptionKey::PrivateKey {
                key: &key,
                certificate: Some(&certificate),
            },
            &DecryptOptions::default(),
            &mut SystemRng,
        )
    };
    assert_eq!(*decrypt(&message).expect("decrypts"), content);
    assert!(matches!(decrypt(&bad), Err(Error::BadDecrypt) | Ok(_)));
    timing::assert_same_time(
        "RSA PKCS #1 v1.5 key transport",
        || {
            let _ = decrypt(&message);
        },
        || {
            let _ = decrypt(&bad);
        },
    );
}

#[test]
fn a_bad_cbc_padding_takes_as_long_as_a_good_one() {
    let content = vec![0xa5; CONTENT_LEN];
    let kek = [7u8; 32];
    let (message, _) = EnvelopedDataBuilder::new(&content)
        .cipher(ContentCipher::Aes256Cbc)
        .recipient(Recipient::kek(&kek, b"id"))
        .build_detached(&mut SystemRng)
        .expect("built");
    // The last byte of the block before the last: it changes the padding's
    // length byte, so the padding check fails whatever the key.
    let mut bytes = message.to_ber().to_vec();
    let len = bytes.len();
    bytes[len - 17] ^= 0x01;
    let bad = ContentInfo::from_ber(&bytes).expect("reads");
    let decrypt = |message: &ContentInfo| {
        message.decrypt(
            &DecryptionKey::Secret {
                key: &kek,
                id: None,
            },
            &DecryptOptions::default(),
            &mut SystemRng,
        )
    };
    assert_eq!(*decrypt(&message).expect("decrypts"), content);
    assert_eq!(decrypt(&bad), Err(Error::BadDecrypt));
    timing::assert_same_time(
        "CBC padding",
        || {
            let _ = decrypt(&message);
        },
        || {
            let _ = decrypt(&bad);
        },
    );
}
