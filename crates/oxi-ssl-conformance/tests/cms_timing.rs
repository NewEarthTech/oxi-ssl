//! Decryption takes as long when a key or a padding is bad as when it is
//! good: the countermeasure to the million message attack decrypts the
//! content under a random key rather than returning early when an RSA
//! PKCS #1 v1.5 key transport recipient's message is not a key, and a CBC
//! padding failure is found only after every block is decrypted. Each test
//! times the two sides interleaved, several runs each, and compares the
//! fastest run of each side, which noise on a busy machine only slows. The
//! content is large enough that skipping its decryption would cut a side's
//! time by more than half, far past the bound.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use oxi_ssl::cms::{
    Content, ContentCipher, ContentInfo, DecryptOptions, DecryptionKey, EnvelopedDataBuilder,
    Error, Recipient, RecipientInfo,
};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::Certificate;
use oxi_ssl_conformance::kat::vectors_dir;

/// Runs per side.
const RUNS: usize = 21;
/// The most the fastest runs of the two sides may differ by: a busy
/// machine (load 27 on 16 threads) gave up to 1.22 with 15 runs, and
/// skipping the content's decryption on a bad side gives 4 or more.
const BOUND: f64 = 1.5;
/// The content: 512 KiB.
const CONTENT_LEN: usize = 512 << 10;

fn cms_dir() -> PathBuf {
    vectors_dir().join("oracle").join("4.1.1").join("cms")
}

/// The fastest of `RUNS` interleaved runs of `good` and `bad`, each run of
/// each timed on its own.
fn fastest(mut good: impl FnMut(), mut bad: impl FnMut()) -> (Duration, Duration) {
    let (mut fast_good, mut fast_bad) = (Duration::MAX, Duration::MAX);
    for _ in 0..RUNS {
        let start = Instant::now();
        good();
        fast_good = fast_good.min(start.elapsed());
        let start = Instant::now();
        bad();
        fast_bad = fast_bad.min(start.elapsed());
    }
    (fast_good, fast_bad)
}

fn assert_close(what: &str, (good, bad): (Duration, Duration)) {
    let ratio =
        good.as_secs_f64().max(bad.as_secs_f64()) / good.as_secs_f64().min(bad.as_secs_f64());
    eprintln!("{what}: good {good:?}, bad {bad:?}, ratio {ratio:.3}");
    assert!(ratio < BOUND, "{what}: {good:?} against {bad:?}");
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
    assert_close(
        "RSA PKCS #1 v1.5 key transport",
        fastest(
            || {
                let _ = decrypt(&message);
            },
            || {
                let _ = decrypt(&bad);
            },
        ),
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
    assert_close(
        "CBC padding",
        fastest(
            || {
                let _ = decrypt(&message);
            },
            || {
                let _ = decrypt(&bad);
            },
        ),
    );
}
