//! Robustness: no CMS fixture of either oracle makes the parser, or the
//! decryption of an enveloped one, panic when cut short or changed at
//! random, and the [`Limits`] and [`DecryptOptions::max_iterations`] bound
//! what hostile input costs. Each bound is shown refusing the input one
//! step past it, and the time the largest input inside it takes is
//! printed.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use oxi_ssl::asn1::{DateTime, Reader, Writer};
use oxi_ssl::cms::{
    Content, ContentInfo, DecryptOptions, DecryptionKey, Error, Limits, VerifyOptions,
};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::TrustStore;
use oxi_ssl_conformance::kat::vectors_dir;

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

/// Every DER message under both oracles' `cms/` folders.
fn fixtures() -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    for version in VERSIONS {
        let dir = vectors_dir().join("oracle").join(version).join("cms");
        for top in ["sign", "smime", "pkcs7", "other", "crafted", "enc"] {
            walk(&dir.join(top), &mut found);
        }
    }
    found.sort();
    found
        .into_iter()
        .filter(|path| path.extension().is_some_and(|e| e == "der"))
        .map(|path| {
            let bytes = fs::read(&path).expect("fixture");
            (path.to_string_lossy().into_owned(), bytes)
        })
        .collect()
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// Where a fixture is cut: every length for a small one, and for a large
/// one its first and last 2,048 lengths and 512 more spread between.
fn cuts(len: usize) -> Vec<usize> {
    if len <= 4096 {
        return (0..len).collect();
    }
    let mut cuts: Vec<usize> = (0..2048).chain(len - 2048..len).collect();
    cuts.extend((1..512).map(|i| i * len / 512));
    cuts.sort_unstable();
    cuts.dedup();
    cuts
}

#[test]
fn truncations_are_refused_without_panicking() {
    let (mut files, mut runs) = (0, 0);
    for (name, bytes) in fixtures() {
        for cut in cuts(bytes.len()) {
            let prefix = bytes.get(..cut).expect("cut");
            assert!(
                ContentInfo::from_ber(prefix).is_err(),
                "{name} cut at {cut}"
            );
            runs += 1;
        }
        files += 1;
    }
    assert!(files > 300, "{files} fixtures");
    eprintln!("{runs} truncations of {files} fixtures refused");
}

/// A xorshift generator, so every run makes the same changes.
struct Changes(u64);

impl Changes {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound.max(1)).expect("u64")).expect("usize")
    }

    /// `bytes` changed once: a bit flipped, a byte set, inserted, or
    /// removed, or a run of bytes repeated.
    fn change(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        let at = self.below(out.len());
        match self.below(5) {
            0 => out[at] ^= 1 << self.below(8),
            1 => out[at] = u8::try_from(self.below(256)).expect("byte"),
            2 => out.insert(at, u8::try_from(self.below(256)).expect("byte")),
            3 => {
                out.remove(at);
            }
            _ => {
                let len = self.below(16).min(out.len() - at);
                let run: Vec<u8> = out[at..at + len].to_vec();
                out.splice(at..at, run);
            }
        }
        out
    }
}

/// Decrypts `message` with each key the fixtures use, and says how many
/// decryptions gave the fixtures' content.
fn decrypt_every_way(message: &ContentInfo, rsa: &PrivateKey, content: &[u8]) -> usize {
    let keys = [
        DecryptionKey::PrivateKey {
            key: rsa,
            certificate: None,
        },
        DecryptionKey::Secret {
            key: &[
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f,
            ],
            id: None,
        },
        DecryptionKey::Password(b"fixture"),
    ];
    let mut options = DecryptOptions::default();
    options.max_iterations = 4096;
    keys.iter()
        .filter(|key| {
            message
                .decrypt(key, &options, &mut SystemRng)
                .is_ok_and(|out| *out == *content)
        })
        .count()
}

#[test]
fn random_changes_never_panic() {
    let rsa_key = PrivateKey::from_pem(
        &fs::read(
            vectors_dir()
                .join("oracle")
                .join("4.1.1")
                .join("cms")
                .join("keys")
                .join("RSA.pem"),
        )
        .expect("key"),
    )
    .expect("key");
    let (mut enveloped, mut decrypted) = (0, 0);
    let mut changes = Changes(0x9e37_79b9_7f4a_7c15);
    let store = TrustStore::new();
    let mut options = VerifyOptions::new(DateTime::new(2026, 6, 1, 0, 0, 0).expect("time"));
    options.no_verify = true;
    let content = b"Content-Type: text/plain\r\n\r\nA message signed for the CMS fixtures.\r\n";
    options.content = Some(content);
    let (mut runs, mut accepted, mut verified) = (0, 0, 0);
    for (_, bytes) in fixtures() {
        for _ in 0..48 {
            let changed = changes.change(&bytes);
            runs += 1;
            let Ok(message) = ContentInfo::from_ber(&changed) else {
                continue;
            };
            accepted += 1;
            let _ = message.to_der();
            let _ = message.print();
            if matches!(
                message.content(),
                Content::EnvelopedData(_) | Content::AuthEnvelopedData(_)
            ) && changed.len() < 20_000
            {
                enveloped += 1;
                decrypted += decrypt_every_way(&message, &rsa_key, content);
            }
            if let Some(signed) = message.signed_data()
                && changed.len() < 20_000
                && signed.verify(&store, &options).is_ok()
            {
                verified += 1;
            }
        }
    }
    eprintln!("{runs} changed fixtures: {accepted} still parse, {verified} of those still verify");
    eprintln!(
        "{enveloped} changed enveloped messages decrypted three ways: {decrypted} decryptions still give the content"
    );
}

fn length(n: usize) -> Vec<u8> {
    if n < 0x80 {
        return vec![u8::try_from(n).expect("short")];
    }
    let bytes: Vec<u8> = n
        .to_be_bytes()
        .into_iter()
        .skip_while(|&b| b == 0)
        .collect();
    let mut out = vec![0x80 | u8::try_from(bytes.len()).expect("len")];
    out.extend(bytes);
    out
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(length(body.len()));
    out.extend_from_slice(body);
    out
}

const DATA: [u8; 11] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
];
const SIGNED: [u8; 11] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
];

/// A data message whose content is `segments` one-byte segments, nested
/// `depth` constructed OCTET STRINGs deep with indefinite lengths.
fn nested_segments(depth: usize, segments: usize) -> Vec<u8> {
    let mut inner = Vec::with_capacity(segments * 3);
    for _ in 0..segments {
        inner.extend_from_slice(&[0x04, 0x01, 0x61]);
    }
    let mut content = Vec::with_capacity(inner.len() + depth * 4);
    for _ in 0..depth {
        content.extend_from_slice(&[0x24, 0x80]);
    }
    content.extend(inner);
    for _ in 0..depth {
        content.extend_from_slice(&[0x00, 0x00]);
    }
    let mut body = DATA.to_vec();
    body.extend(tlv(0xa0, &content));
    tlv(0x30, &body)
}

/// A SignedData whose signerInfos hold `signers` copies of a SignerInfo
/// with `attributes` unknown signed attributes.
fn many_signers(signers: usize, attributes: usize) -> Vec<u8> {
    let attribute = tlv(
        0x30,
        &[
            &[0x06, 0x03, 0x2a, 0x03, 0x04][..],
            &tlv(0x31, &[0x05, 0x00]),
        ]
        .concat(),
    );
    let attrs = tlv(0xa0, &attribute.repeat(attributes));
    let name = tlv(
        0x30,
        &tlv(
            0x31,
            &tlv(
                0x30,
                &[&[0x06, 0x03, 0x55, 0x04, 0x03][..], &tlv(0x0c, b"x")].concat(),
            ),
        ),
    );
    let sid = tlv(0x30, &[name, tlv(0x02, &[0x01])].concat());
    let sha256 = tlv(
        0x30,
        &[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        ],
    );
    let ed25519 = tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
    let signer = tlv(
        0x30,
        &[
            tlv(0x02, &[0x01]),
            sid,
            sha256.clone(),
            attrs,
            ed25519,
            tlv(0x04, &[0; 64]),
        ]
        .concat(),
    );
    let signed = tlv(
        0x30,
        &[
            tlv(0x02, &[0x01]),
            tlv(0x31, &sha256),
            tlv(0x30, &DATA),
            tlv(0x31, &signer.repeat(signers)),
        ]
        .concat(),
    );
    tlv(0x30, &[SIGNED.to_vec(), tlv(0xa0, &signed)].concat())
}

/// A certs-only message carrying `count` copies of the fixtures' CA.
fn many_certificates(count: usize) -> Vec<u8> {
    let dir = vectors_dir().join("oracle").join("4.1.1").join("cms");
    let ca = oxi_ssl::x509::Certificate::from_pem(
        &fs::read(dir.join("certs").join("ca.pem")).expect("ca"),
    )
    .expect("ca");
    let signed = tlv(
        0x30,
        &[
            tlv(0x02, &[0x01]),
            tlv(0x31, &[]),
            tlv(0x30, &DATA),
            tlv(0xa0, &ca.to_der().repeat(count)),
            tlv(0x31, &[]),
        ]
        .concat(),
    );
    tlv(0x30, &[SIGNED.to_vec(), tlv(0xa0, &signed)].concat())
}

/// The fastest of three parses of `input`.
fn timed(input: &[u8]) -> (Result<ContentInfo, Error>, Duration) {
    let mut best = Duration::MAX;
    let mut result = Err(Error::TooLarge);
    for _ in 0..3 {
        let start = Instant::now();
        result = ContentInfo::from_ber(input);
        best = best.min(start.elapsed());
    }
    (result, best)
}

#[test]
fn limits_refuse_one_step_past_each_bound() {
    let limits = Limits::default();
    let depth = limits.max_depth;

    let (inside, took) = timed(&nested_segments(depth - 2, 1000));
    assert!(inside.is_ok(), "{depth} deep: {:?}", inside.err());
    eprintln!("nesting {}: parsed in {took:?}", depth - 2);
    let (past, _) = timed(&nested_segments(depth - 1, 1000));
    assert_eq!(
        past.err(),
        Some(Error::Der(oxi_ssl::asn1::Error::NestingLimit))
    );

    let (inside, took) = timed(&many_signers(limits.max_signers, limits.max_attributes - 3));
    assert!(inside.is_ok(), "signers: {:?}", inside.err());
    eprintln!(
        "{} signers of {} attributes each: parsed in {took:?}",
        limits.max_signers,
        limits.max_attributes - 3
    );
    assert_eq!(
        timed(&many_signers(limits.max_signers + 1, 1)).0.err(),
        Some(Error::TooManySigners)
    );
    assert_eq!(
        timed(&many_signers(1, limits.max_attributes + 1)).0.err(),
        Some(Error::TooManyAttributes)
    );

    let (inside, took) = timed(&many_certificates(limits.max_certificates));
    assert!(inside.is_ok(), "certificates: {:?}", inside.err());
    eprintln!(
        "{} certificates: parsed in {took:?}",
        limits.max_certificates
    );
    assert_eq!(
        timed(&many_certificates(limits.max_certificates + 1))
            .0
            .err(),
        Some(Error::TooManyCertificates)
    );

    let over = vec![0u8; limits.max_len + 1];
    let start = Instant::now();
    assert_eq!(ContentInfo::from_ber(&over).err(), Some(Error::TooLarge));
    eprintln!("{} bytes: refused in {:?}", over.len(), start.elapsed());
}

#[test]
fn deep_nesting_is_refused_before_the_stack_runs_out() {
    for depth in [Limits::default().max_depth * 2, 200_000] {
        let input = nested_segments(depth, 1);
        let start = Instant::now();
        let result = ContentInfo::from_ber(&input);
        assert_eq!(
            result.err(),
            Some(Error::Der(oxi_ssl::asn1::Error::NestingLimit)),
            "{depth}"
        );
        eprintln!(
            "{depth} nested indefinite lengths: refused in {:?}",
            start.elapsed()
        );
    }
}

#[test]
fn the_largest_inputs_inside_the_limits_parse_in_bounded_time() {
    let limits = Limits::default();
    let segments = (limits.max_len - 1024) / 3;
    let flat = nested_segments(1, segments);
    let (result, took) = timed(&flat);
    assert!(result.is_ok(), "{:?}", result.err());
    eprintln!(
        "{} bytes of one-byte segments, 1 deep: parsed in {took:?}",
        flat.len()
    );
    let deep = nested_segments(limits.max_depth - 2, segments);
    let (result, took) = timed(&deep);
    assert!(result.is_ok(), "{:?}", result.err());
    eprintln!(
        "{} bytes of one-byte segments, {} deep: parsed in {took:?}",
        deep.len(),
        limits.max_depth - 2
    );
}

#[test]
fn the_costliest_signers_inside_the_limits_verify_in_bounded_time() {
    let dir = vectors_dir().join("oracle").join("4.1.1").join("cms");
    let base = fs::read(
        dir.join("sign")
            .join("SLH-DSA-SHAKE-256s")
            .join("attached.der"),
    )
    .expect("fixture");
    let message = ContentInfo::from_ber(&base).expect("parse");
    let signed = message.signed_data().expect("signed");
    let signer = &signed.signer_infos()[0];
    let mut options = VerifyOptions::new(DateTime::new(2026, 6, 1, 0, 0, 0).expect("time"));
    options.no_verify = true;
    let store = TrustStore::new();
    let start = Instant::now();
    signed.verify(&store, &options).expect("verifies");
    let one = start.elapsed();
    eprintln!(
        "one SLH-DSA-SHAKE-256s signer ({} signature bytes): verified in {one:?}; {} such signers would take about {:?}",
        signer.signature().len(),
        Limits::default().max_signers,
        one * u32::try_from(Limits::default().max_signers).expect("u32")
    );
}

/// `message`, an EnvelopedData of one recipient, with that recipient
/// repeated `count` times.
fn many_recipients(message: &ContentInfo, count: usize) -> Vec<u8> {
    let Content::EnvelopedData(enveloped) = message.content() else {
        panic!("not EnvelopedData");
    };
    let recipient = enveloped.recipient_infos()[0].to_der();
    let der = message.to_der().expect("der");
    let at = der
        .windows(recipient.len())
        .position(|window| window == recipient.as_slice())
        .expect("recipient");
    let after = at + recipient.len();
    let rest = der[after..].to_vec();
    let mut set = Vec::new();
    for _ in 0..count {
        set.extend_from_slice(&recipient);
    }
    let mut enveloped_body = vec![0x02, 0x01, 0x00];
    enveloped_body.extend(tlv(0x31, &set));
    enveloped_body.extend(rest);
    let mut body = vec![
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03,
    ];
    body.extend(tlv(0xa0, &tlv(0x30, &enveloped_body)));
    tlv(0x30, &body)
}

/// An EnvelopedData whose `count` password recipients each ask for
/// `iterations` of PBKDF2, with a wrapped key that never unwraps.
fn password_recipients(count: usize, iterations: u32) -> Vec<u8> {
    let pbkdf2 = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c,
    ];
    let pwri_kek = [
        0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x09,
    ];
    let aes256_cbc = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a,
    ];
    let mut params = tlv(0x04, &[0x5a; 16]);
    let mut integer: Vec<u8> = iterations
        .to_be_bytes()
        .into_iter()
        .skip_while(|&byte| byte == 0)
        .collect();
    if integer.first().is_none_or(|&byte| byte & 0x80 != 0) {
        integer.insert(0, 0);
    }
    params.extend(tlv(0x02, &integer));
    let mut kdf = pbkdf2.to_vec();
    kdf.extend(tlv(0x30, &params));
    let mut cipher = aes256_cbc.to_vec();
    cipher.extend(tlv(0x04, &[0x11; 16]));
    let mut kek = pwri_kek.to_vec();
    kek.extend(tlv(0x30, &cipher));
    let mut pwri = vec![0x02, 0x01, 0x00];
    pwri.extend(tlv(0xa0, &kdf));
    pwri.extend(tlv(0x30, &kek));
    pwri.extend(tlv(0x04, &[0x22; 48]));
    let recipient = tlv(0xa3, &pwri);
    let mut set = Vec::new();
    for _ in 0..count {
        set.extend_from_slice(&recipient);
    }
    let mut content_info = DATA.to_vec();
    let mut algorithm = aes256_cbc.to_vec();
    algorithm.extend(tlv(0x04, &[0x33; 16]));
    content_info.extend(tlv(0x30, &algorithm));
    content_info.extend(tlv(0x80, &[0x44; 32]));
    let mut enveloped = vec![0x02, 0x01, 0x03];
    enveloped.extend(tlv(0x31, &set));
    enveloped.extend(tlv(0x30, &content_info));
    let mut body = vec![
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03,
    ];
    body.extend(tlv(0xa0, &tlv(0x30, &enveloped)));
    tlv(0x30, &body)
}

#[test]
fn recipients_and_password_iterations_are_bounded() {
    let dir = vectors_dir().join("oracle").join("4.1.1").join("cms");
    let key = PrivateKey::from_pem(&fs::read(dir.join("keys").join("RSA.pem")).expect("key"))
        .expect("key");
    let one = ContentInfo::from_ber(
        &fs::read(dir.join("enc").join("aes-256-cbc").join("ktri.der")).expect("fixture"),
    )
    .expect("parse");
    let limits = Limits::default();
    let (inside, took) = timed(&many_recipients(&one, limits.max_signers));
    let inside = inside.expect("parses");
    eprintln!("{} recipients: parsed in {took:?}", limits.max_signers);
    assert_eq!(
        timed(&many_recipients(&one, limits.max_signers + 1))
            .0
            .err(),
        Some(Error::TooManySigners)
    );
    // Without the recipient's certificate every key transport recipient is
    // tried, as OpenSSL's countermeasure has it: one RSA decryption each.
    let start = Instant::now();
    let decrypted = inside.decrypt(
        &DecryptionKey::PrivateKey {
            key: &key,
            certificate: None,
        },
        &DecryptOptions::default(),
        &mut SystemRng,
    );
    assert!(decrypted.is_ok());
    eprintln!(
        "{} key transport recipients tried for one key: decrypted in {:?}",
        limits.max_signers,
        start.elapsed()
    );

    let options = DecryptOptions::default();
    let budget = options.max_iterations;
    let password = DecryptionKey::Password(b"fixture");
    let message = ContentInfo::from_ber(&password_recipients(1, 1_000_000)).expect("parse");
    let start = Instant::now();
    assert_eq!(
        message.decrypt(&password, &options, &mut SystemRng).err(),
        Some(Error::PasswordUnwrap)
    );
    let million = start.elapsed();
    eprintln!(
        "1,000,000 PBKDF2 iterations: {million:?}; the budget of {budget} would take about {:?}",
        million * (budget / 1_000_000)
    );
    // One recipient past the budget, and many whose sum passes it, are
    // refused before any work past it.
    let start = Instant::now();
    let message = ContentInfo::from_ber(&password_recipients(1, budget + 1)).expect("parse");
    assert_eq!(
        message.decrypt(&password, &options, &mut SystemRng).err(),
        Some(Error::InvalidParameters)
    );
    eprintln!(
        "{} iterations: refused in {:?}",
        budget + 1,
        start.elapsed()
    );
    let mut small = options;
    small.max_iterations = 1_500_000;
    let message =
        ContentInfo::from_ber(&password_recipients(limits.max_signers, 1_000_000)).expect("parse");
    let start = Instant::now();
    assert_eq!(
        message.decrypt(&password, &small, &mut SystemRng).err(),
        Some(Error::InvalidParameters)
    );
    let spent = start.elapsed();
    eprintln!(
        "{} password recipients of 1,000,000 iterations under a budget of 1,500,000: one runs, refused in {spent:?}",
        limits.max_signers
    );
    assert!(spent < million * 3, "the budget bounds the work: {spent:?}");
}

/// `der` with the contents `old` of the primitive element that holds them
/// replaced by `new`, and every length around it written again.
fn replaced(der: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let mut reader = Reader::new(der);
    let mut writer = Writer::new();
    while let Ok(element) = reader.read_element() {
        let (tag, contents) = (element.tag(), element.contents());
        if contents == old {
            writer.element(tag, new);
        } else if tag.is_constructed() {
            writer.element(tag, &replaced(contents, old, new));
        } else {
            writer.element(tag, contents);
        }
    }
    writer.into_vec()
}

/// A CBC ciphertext that is not a whole number of blocks is refused, as
/// both oracles refuse it ("wrong final block length"), and never decrypted
/// as far as its whole blocks go: each oracle's password recipient messages
/// under AES-128, AES-256 and Triple DES, with 3 bytes after the last
/// block, so that the blocks before them would still give the content.
#[test]
fn a_cbc_ciphertext_of_part_of_a_block_more_is_refused() {
    let password = DecryptionKey::Password(b"fixture");
    let options = DecryptOptions::default();
    for version in VERSIONS {
        for (cipher, block) in [
            ("aes-128-cbc", 16),
            ("aes-256-cbc", 16),
            ("des-ede3-cbc", 8),
        ] {
            let path = vectors_dir()
                .join("oracle")
                .join(version)
                .join("cms")
                .join("enc")
                .join(cipher)
                .join("pwri.der");
            let message = ContentInfo::from_ber(&fs::read(&path).expect("fixture")).expect("parse");
            let what = format!("{version} {cipher}");
            assert!(
                message.decrypt(&password, &options, &mut SystemRng).is_ok(),
                "{what}"
            );
            let Content::EnvelopedData(enveloped) = message.content() else {
                panic!("{what}: not EnvelopedData");
            };
            let ciphertext = enveloped
                .encrypted_content_info()
                .encrypted_content()
                .expect("attached");
            let longer = [ciphertext, &[0x5a; 3]].concat();
            assert_eq!(longer.len() % block, 3, "{what}");
            let der = replaced(&message.to_der().expect("der"), ciphertext, &longer);
            let changed = ContentInfo::from_ber(&der).expect("parse");
            assert_eq!(
                changed.decrypt(&password, &options, &mut SystemRng).err(),
                Some(Error::BadDecrypt),
                "{what}"
            );
        }
    }
}
