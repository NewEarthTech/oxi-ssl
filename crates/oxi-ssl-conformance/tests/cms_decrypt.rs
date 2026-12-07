//! Decryption against both oracles' `openssl cms -decrypt` and `smime
//! -decrypt` verdicts on every enveloped message `scripts/cms-fixtures.sh`
//! wrote (`cms/decrypt.tsv`): each run's arguments become a
//! [`DecryptionKey`] and [`DecryptOptions`], and oxi-ssl must write what
//! the oracle writes, or fail with the reason the oracle gives last, but
//! for the runs `DIFFERENCES` lists with the rule behind oxi-ssl's answer.
//! Every message reads, and every RecipientInfo writes back as the DER it
//! was read as. RFC 9936's ML-KEM example decrypts.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use oxi_ssl::asn1::{Reader, Tag, Writer};
use oxi_ssl::cms::{
    CertificateIdentifier, Content, ContentInfo, DecryptOptions, DecryptionKey, Error,
    RecipientInfo,
};
use oxi_ssl::hash::{Digest, Sha256};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::rand::Rng;
use oxi_ssl::x509::Certificate;
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{hex, oracles};

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

/// Messages whose runs oxi-ssl fails with another outcome than the oracle's:
/// a part of the message's path, the oracle's verdicts (`OK`, or its last
/// reason), the reason oxi-ssl fails with, and the rule.
const DIFFERENCES: &[(&str, &str, &str, &str)] = &[
    (
        "crafted/gcm-icvlen.der",
        "OK|bad decrypt",
        "cipher aead set tag error",
        "RFC 5084 section 3.2: the mac is aes-ICVlen bytes; both oracles check as many tag bytes as the mac holds",
    ),
    (
        "crafted/gcm-mac4.der",
        "OK|bad decrypt",
        "cipher aead set tag error",
        "RFC 5084 section 3.2: a GCM tag is 12 to 16 bytes and aes-ICVlen long; both oracles accept a 4-byte tag whatever aes-ICVlen says, a forgery one try in 2^32",
    ),
];

fn cms_dir(version: &str) -> PathBuf {
    vectors_dir().join("oracle").join(version).join("cms")
}

/// The file a fixture list names under `dir`: the lists separate a name's
/// components with `/` on every platform.
fn under(dir: &Path, name: &str) -> PathBuf {
    name.split('/')
        .fold(dir.to_path_buf(), |path, part| path.join(part))
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn message(path: &Path) -> ContentInfo {
    let bytes = read(path);
    if path.extension().is_some_and(|extension| extension == "pem") {
        ContentInfo::from_pem(&bytes)
    } else {
        ContentInfo::from_ber(&bytes)
    }
    .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn sha256(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A deterministic generator, so every run blinds and draws the same way:
/// SHA-256 of a counter.
struct Counter(u64);

impl Rng for Counter {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl::rand::Error> {
        for chunk in dest.chunks_mut(32) {
            self.0 += 1;
            let block = Sha256::digest(&self.0.to_be_bytes());
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

/// One run's arguments.
#[derive(Default)]
struct Run {
    key: Option<PrivateKey>,
    certificate: Option<Certificate>,
    secret: Option<Vec<u8>>,
    id: Option<Vec<u8>>,
    password: Option<Vec<u8>>,
    debug: bool,
    content: Option<Vec<u8>>,
}

fn parse_args(dir: &Path, args: &str) -> Run {
    let mut run = Run::default();
    let mut words = args.split_whitespace();
    while let Some(word) = words.next() {
        let mut value = || words.next().expect("an option's value").to_owned();
        match word {
            "-recip" => {
                run.certificate =
                    Some(Certificate::from_pem(&read(&under(dir, &value()))).expect("certificate"));
            }
            "-inkey" => {
                run.key = Some(PrivateKey::from_pem(&read(&under(dir, &value()))).expect("key"));
            }
            "-secretkey" => run.secret = Some(hex(&value()).expect("hex key")),
            "-secretkeyid" => run.id = Some(hex(&value()).expect("hex id")),
            "-pwri_password" => run.password = Some(value().into_bytes()),
            "-content" => run.content = Some(read(&under(dir, &value()))),
            "-debug_decrypt" => run.debug = true,
            other => panic!("unknown decrypt option {other}"),
        }
    }
    run
}

fn decrypt(message: &ContentInfo, run: &Run) -> Result<Vec<u8>, Error> {
    let key = if let Some(secret) = &run.secret {
        DecryptionKey::Secret {
            key: secret,
            id: run.id.as_deref(),
        }
    } else if let Some(password) = &run.password {
        DecryptionKey::Password(password)
    } else {
        DecryptionKey::PrivateKey {
            key: run.key.as_ref().expect("a key"),
            certificate: run.certificate.as_ref(),
        }
    };
    let mut options = DecryptOptions::default();
    options.debug = run.debug;
    options.content = run.content.as_deref();
    message
        .decrypt(&key, &options, &mut Counter(0))
        .map(|content| content.to_vec())
}

#[test]
fn decryption_matches_both_oracles() {
    for version in VERSIONS {
        let dir = cms_dir(version);
        let plaintexts = [
            sha256(&read(&dir.join("inputs").join("msg.txt"))),
            sha256(&read(&dir.join("inputs").join("big.txt"))),
        ];
        let verdicts = fs::read_to_string(dir.join("decrypt.tsv")).expect("decrypt.tsv");
        let (mut runs, mut differences, mut garbage) = (0, 0, 0);
        let mut failures = Vec::new();
        for line in verdicts.lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            let [name, _command, args, verdict, rest @ ..] = fields.as_slice() else {
                panic!("bad decrypt line: {line}");
            };
            let message = message(&under(&dir, name));
            let result = decrypt(&message, &parse_args(&dir, args));
            runs += 1;
            let ours = result.as_ref().map(|content| sha256(content));
            let oracle_reason = if *verdict == "OK" {
                "OK"
            } else {
                rest.first()
                    .and_then(|reasons| reasons.split(" | ").last())
                    .unwrap_or_default()
            };
            // A run DIFFERENCES lists must give the listed refusal.
            let difference = DIFFERENCES.iter().find(|(part, oracle, _, _)| {
                name.contains(part) && oracle.split('|').any(|verdict| verdict == oracle_reason)
            });
            let agrees = match (*verdict, &ours) {
                _ if let Some((_, _, reason, _)) = difference => {
                    differences += 1;
                    result.as_ref().err().map(Error::reason) == Some(*reason)
                }
                // The oracle wrote the plaintext: so must oxi-ssl.
                ("OK", Ok(hash)) if plaintexts.contains(&rest[0].to_owned()) => *hash == rest[0],
                // The oracle wrote garbage, from the random key of its
                // countermeasure that happened to pass the padding check:
                // oxi-ssl's random key fails that check, or passes it too.
                ("OK", Ok(hash)) => !plaintexts.contains(hash),
                ("OK", Err(Error::BadDecrypt)) => true,
                // The countermeasure's random key fails the padding check
                // but for one time in 256, when it writes garbage.
                ("FAIL", Ok(hash)) if oracle_reason == "bad decrypt" => {
                    garbage += 1;
                    !plaintexts.contains(hash)
                }
                // 4.1.1's last reason is oxi-ssl's; 3.5.10 adds others
                // after it.
                ("FAIL", Err(error)) if version == "4.1.1" => {
                    oracle_reason.is_empty() || error.reason() == oracle_reason
                }
                ("FAIL", Err(error)) => {
                    oracle_reason.is_empty()
                        || rest[0].split(" | ").any(|reason| reason == error.reason())
                }
                _ => false,
            };
            if !agrees {
                failures.push(format!(
                    "{version} {name} [{args}]: oracle {verdict} {}; oxi-ssl {:?}",
                    rest.join(" "),
                    result.map(|content| sha256(&content))
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "{} disagreements:\n{}",
            failures.len(),
            failures.join("\n")
        );
        eprintln!(
            "{version}: {runs} decrypt runs agree, {differences} of them listed differences, {garbage} decrypted to garbage where the oracle's random key failed"
        );
    }
}

/// The RecipientInfos of `der`, a DER EnvelopedData or AuthEnvelopedData
/// message, each element's whole encoding.
fn recipient_elements(der: &[u8]) -> Vec<Vec<u8>> {
    let mut top = Reader::new(der);
    let mut info = top.read_sequence().expect("ContentInfo");
    info.read_element().expect("contentType");
    let mut wrapper = info.read_explicit(0).expect("content");
    let mut enveloped = wrapper.read_sequence().expect("enveloped");
    enveloped.read_element().expect("version");
    if enveloped.peek_tag().expect("tag") == Some(Tag::context_constructed(0)) {
        enveloped.read_element().expect("originatorInfo");
    }
    let mut set = enveloped
        .read_constructed(Tag::SET)
        .expect("recipientInfos");
    let mut elements = Vec::new();
    while set.peek_tag().expect("tag").is_some() {
        let element = set.read_element().expect("RecipientInfo");
        let mut writer = Writer::new();
        writer.element(element.tag(), element.contents());
        elements.push(writer.into_vec());
    }
    elements
}

#[test]
fn every_enveloped_fixture_reads_and_writes_back() {
    for version in VERSIONS {
        let dir = cms_dir(version);
        let mut paths = Vec::new();
        for folder in ["enc", "other"] {
            collect(&dir.join(folder), &mut paths);
        }
        let (mut messages, mut recipients) = (0, 0);
        for path in paths {
            let message = message(&path);
            let infos = match message.content() {
                Content::EnvelopedData(enveloped) => enveloped.recipient_infos(),
                Content::AuthEnvelopedData(enveloped) => enveloped.recipient_infos(),
                _ => continue,
            };
            assert_eq!(message.to_ber(), {
                let bytes = read(&path);
                if path.extension().is_some_and(|e| e == "pem") {
                    ContentInfo::from_pem(&bytes)
                        .expect("pem")
                        .to_ber()
                        .to_vec()
                } else {
                    bytes
                }
            });
            let expected = recipient_elements(&message.to_der().expect("der"));
            let written: Vec<Vec<u8>> = infos.iter().map(RecipientInfo::to_der).collect();
            assert_eq!(written, expected, "{}", path.display());
            messages += 1;
            recipients += infos.len();
        }
        eprintln!(
            "{version}: {messages} enveloped messages read, {recipients} RecipientInfos written back byte for byte"
        );
    }
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, out);
        } else if path
            .extension()
            .is_some_and(|extension| extension == "der" || extension == "pem")
        {
            out.push(path);
        }
    }
    out.sort();
}

#[test]
fn rfc9936_example_decrypts() {
    let dir = vectors_dir().join("rfc9936");
    let key = PrivateKey::from_pem(&read(&dir.join("bob-ml-kem-512.pem"))).expect("key");
    let message = ContentInfo::from_pem(&read(&dir.join("example.pem"))).expect("message");
    let Content::AuthEnvelopedData(enveloped) = message.content() else {
        panic!("not AuthEnvelopedData");
    };
    let [RecipientInfo::Kem(kemri)] = enveloped.recipient_infos() else {
        panic!("not one KEMRecipientInfo");
    };
    assert_eq!(
        kemri.rid(),
        &CertificateIdentifier::SubjectKeyIdentifier(
            hex("599788C37AED400EE405D1B2A3366AB17D824A51").expect("hex")
        )
    );
    let content = message
        .decrypt(
            &DecryptionKey::PrivateKey {
                key: &key,
                certificate: None,
            },
            &DecryptOptions::default(),
            &mut Counter(0),
        )
        .expect("decrypts");
    assert_eq!(*content, b"Hello, world!");
}

fn fixture(name: &str) -> (ContentInfo, Vec<u8>) {
    let path = under(&cms_dir("4.1.1"), name);
    let bytes = read(&path);
    (ContentInfo::from_ber(&bytes).expect("parses"), bytes)
}

fn holder(name: &str) -> (Certificate, PrivateKey) {
    let dir = cms_dir("4.1.1");
    (
        Certificate::from_pem(&read(&dir.join("certs").join(format!("{name}.pem")))).expect("cert"),
        PrivateKey::from_pem(&read(&dir.join("keys").join(format!("{name}.pem")))).expect("key"),
    )
}

fn decrypt_with(message: &ContentInfo, key: &PrivateKey, debug: bool) -> Result<Vec<u8>, Error> {
    let mut options = DecryptOptions::default();
    options.debug = debug;
    message
        .decrypt(
            &DecryptionKey::PrivateKey {
                key,
                certificate: None,
            },
            &options,
            &mut Counter(0),
        )
        .map(|content| content.to_vec())
}

/// `bytes` with the one occurrence of `from` replaced by `to`, as long.
fn patched(bytes: &[u8], from: &[u8], to: &[u8]) -> ContentInfo {
    let at = bytes
        .windows(from.len())
        .position(|window| window == from)
        .expect("found");
    let mut out = bytes.to_vec();
    out[at..at + to.len()].copy_from_slice(to);
    ContentInfo::from_ber(&out).expect("parses")
}

/// A key transport message one byte longer than the key, its first bytes
/// the key: the countermeasure must still give way to a random key, as
/// OpenSSL does, and -debug_decrypt reports the length.
#[test]
fn a_transported_message_of_the_wrong_length_is_not_the_key() {
    let (certificate, key) = holder("RSA");
    let content = read(&cms_dir("4.1.1").join("inputs").join("msg.txt"));
    let message = oxi_ssl::cms::EnvelopedDataBuilder::new(&content)
        .recipient(oxi_ssl::cms::Recipient::certificate(&certificate))
        .build(&mut Counter(100))
        .expect("built");
    // The builder's first draw is the content-encryption key; decryption
    // draws from Counter(0), so its random key differs.
    let mut cek = [0u8; 32];
    Counter(100).fill_bytes(&mut cek).expect("draw");
    let Content::EnvelopedData(enveloped) = message.content() else {
        panic!("not EnvelopedData");
    };
    let [RecipientInfo::KeyTransport(ktri)] = enveloped.recipient_infos() else {
        panic!("one key transport recipient");
    };
    let public = certificate.public_key().expect("key");
    let rsa = public.rsa_encryption_key().expect("rsa");
    let mut longer = cek.to_vec();
    longer.push(0);
    let wrong = rsa
        .encrypt_pkcs1v15(&longer, &mut Counter(9))
        .expect("encrypts");
    let crafted = patched(message.to_ber(), ktri.encrypted_key(), &wrong);
    assert_eq!(decrypt_with(&message, &key, false), Ok(content.clone()));
    assert_ne!(decrypt_with(&crafted, &key, false), Ok(content.clone()));
    assert_eq!(
        decrypt_with(&crafted, &key, true),
        Err(Error::KeyTransportLength)
    );
}

/// An authenticated cipher in EnvelopedData, which has no tag, is no
/// cipher the content can use.
#[test]
fn enveloped_data_refuses_an_authenticated_cipher() {
    let (message, bytes) = fixture("enc/aes-256-cbc/ktri.der");
    let _ = message;
    let aes256_cbc = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
    let aes256_gcm = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2e];
    let crafted = patched(&bytes, &aes256_cbc, &aes256_gcm);
    let (_, key) = holder("RSA");
    assert_eq!(
        decrypt_with(&crafted, &key, false),
        Err(Error::UnknownCipher)
    );
}

/// A KEM recipient names its KEM, and a key of another parameter set does
/// not decapsulate for it even when the ciphertext would fit.
#[test]
fn a_kem_recipient_must_name_the_keys_parameter_set() {
    let (message, bytes) = fixture("enc/aes-256-cbc/kem.der");
    let (_, key) = holder("kem");
    assert!(decrypt_with(&message, &key, false).is_ok());
    let ml_kem_768 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];
    let ml_kem_1024 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];
    let crafted = patched(&bytes, &ml_kem_768, &ml_kem_1024);
    assert_eq!(
        decrypt_with(&crafted, &key, false),
        Err(Error::KeyAgreement)
    );
}

/// A key agreement's originator key must be on the recipient's kind of
/// key: an EC point under id-X25519 is refused.
#[test]
fn a_key_agreement_originator_must_be_the_recipients_kind() {
    let (message, bytes) = fixture("enc/aes-256-cbc/kari.der");
    let (_, key) = holder("ecdh");
    assert!(decrypt_with(&message, &key, false).is_ok());
    let ec_public_key = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    let other = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x02];
    let crafted = patched(&bytes, &ec_public_key, &other);
    assert_eq!(
        decrypt_with(&crafted, &key, false),
        Err(Error::KeyAgreement)
    );
}

/// `der` with each element `change` gives new contents for rewritten,
/// every element around it written again for its new length. Primitive
/// contents, an encrypted content among them, are left whole.
fn rewrite(der: &[u8], change: &impl Fn(Tag, &[u8]) -> Option<Vec<u8>>) -> Vec<u8> {
    let mut reader = Reader::new(der);
    let mut writer = Writer::new();
    while reader.peek_tag().expect("tag").is_some() {
        let element = reader.read_element().expect("element");
        let (tag, contents) = (element.tag(), element.contents());
        let contents = match change(tag, contents) {
            Some(changed) => changed,
            None if tag.is_constructed() => rewrite(contents, change),
            None => contents.to_vec(),
        };
        writer.element(tag, &contents);
    }
    writer.into_vec()
}

/// What each oracle writes for `cms` with `args` on `message`: its output,
/// or its error text.
fn ask_oracles(name: &str, message: &[u8], args: &[OsString]) -> Vec<Result<Vec<u8>, String>> {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no oracle for {name}");
    }
    let work = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    fs::create_dir_all(&work).expect("work dir");
    let (input, output, config) = (
        work.join("in.der"),
        work.join("out"),
        work.join("empty.cnf"),
    );
    fs::write(&input, message).expect("write");
    fs::write(&config, b"").expect("write");
    oracles
        .iter()
        .map(|oracle| {
            let _ = fs::remove_file(&output);
            let run = oracle
                .command()
                .args(["cms", "-binary", "-inform", "DER", "-in"])
                .arg(&input)
                .arg("-out")
                .arg(&output)
                .args(args)
                .env("OPENSSL_CONF", &config)
                .stdin(Stdio::null())
                .output_in_time()
                .expect("oracle runs");
            if run.status.success() {
                Ok(fs::read(&output).unwrap_or_default())
            } else {
                Err(String::from_utf8_lossy(&run.stderr).into_owned())
            }
        })
        .collect()
}

/// The fixtures' KEK recipients' key and identifier.
const FIXTURE_KEK: &str = "000102030405060708090a0b0c0d0e0f";
const FIXTURE_KEK_ID: &str = "0102";

/// A fixture key for the tests that change a message: a certificate's
/// holder, by its file name in certs/ and keys/, or the fixtures' KEK.
#[derive(Clone, Copy)]
enum Key {
    Holder(&'static str),
    Kek,
}

impl Key {
    /// oxi-ssl's run with this key.
    fn run(self) -> Run {
        match self {
            Self::Holder(name) => {
                let (certificate, key) = holder(name);
                Run {
                    certificate: Some(certificate),
                    key: Some(key),
                    ..Run::default()
                }
            }
            Self::Kek => Run {
                secret: hex(FIXTURE_KEK),
                id: hex(FIXTURE_KEK_ID),
                ..Run::default()
            },
        }
    }

    /// The oracle's `cms -decrypt` arguments with this key.
    fn decrypt_args(self) -> Vec<OsString> {
        let dir = cms_dir("4.1.1");
        let mut args = vec![OsString::from("-decrypt")];
        match self {
            Self::Holder(name) => args.extend([
                "-recip".into(),
                dir.join("certs")
                    .join(format!("{name}.pem"))
                    .into_os_string(),
                "-inkey".into(),
                dir.join("keys")
                    .join(format!("{name}.pem"))
                    .into_os_string(),
            ]),
            Self::Kek => args.extend([
                "-secretkey".into(),
                FIXTURE_KEK.into(),
                "-secretkeyid".into(),
                FIXTURE_KEK_ID.into(),
            ]),
        }
        args
    }
}

/// RFC 5652 section 6.2.2 and 6.2.3: a key identifier may carry a date
/// and an OtherKeyAttribute. 4.1.1's key agreement message by key
/// identifier and its KEK message, given both: oxi-ssl and both oracles
/// decrypt each, oxi-ssl writes each RecipientInfo back as read, and prints
/// each as both oracles print it.
#[test]
fn key_identifier_attributes_are_kept_ignored_and_printed() {
    let dir = cms_dir("4.1.1");
    let content = read(&dir.join("inputs").join("msg.txt"));
    // 20261206000000Z, and OtherKeyAttribute { 1.2.3.4, OCTET STRING "test" }.
    let attributes = [
        &[0x18, 0x0f][..],
        b"20261206000000Z",
        &[
            0x30, 0x0b, 0x06, 0x03, 0x2a, 0x03, 0x04, 0x04, 0x04, b't', b'e', b's', b't',
        ],
    ]
    .concat();
    let one_octet_string = |contents: &[u8]| {
        let mut reader = Reader::new(contents);
        reader
            .read_element()
            .is_ok_and(|element| element.tag() == Tag::OCTET_STRING)
            && reader.peek_tag().is_ok_and(|tag| tag.is_none())
    };
    for (file, key, tag) in [
        (
            "enc/forms/kari-keyid.der",
            Key::Holder("ecdh"),
            Tag::context_constructed(0),
        ),
        ("enc/aes-128-cbc/kek.der", Key::Kek, Tag::SEQUENCE),
    ] {
        let bytes = rewrite(&read(&under(&dir, file)), &|element, contents| {
            (element == tag && one_octet_string(contents)).then(|| [contents, &attributes].concat())
        });
        let message = ContentInfo::from_ber(&bytes).expect("reads");
        let infos = match message.content() {
            Content::EnvelopedData(enveloped) => enveloped.recipient_infos(),
            _ => panic!("{file}: not EnvelopedData"),
        };
        let kept = match &infos[0] {
            RecipientInfo::KeyAgreement(kari) => {
                kari.recipient_encrypted_keys()[0].key_attributes().to_vec()
            }
            RecipientInfo::Kek(kekri) => kekri.key_attributes().to_vec(),
            _ => panic!("{file}: another recipient"),
        };
        assert_eq!(kept, attributes, "{file}");
        let written: Vec<Vec<u8>> = infos.iter().map(RecipientInfo::to_der).collect();
        assert_eq!(written, recipient_elements(&bytes), "{file}");
        assert_eq!(
            decrypt(&message, &key.run()).as_deref(),
            Ok(content.as_slice()),
            "{file}"
        );
        for theirs in ask_oracles("cms_decrypt_key_attributes", &bytes, &key.decrypt_args()) {
            assert_eq!(theirs.as_deref(), Ok(content.as_slice()), "{file}");
        }
        let ours = message.print().expect("prints");
        let print = ["-cmsout", "-print"].map(OsString::from);
        for theirs in ask_oracles("cms_decrypt_key_attributes", &bytes, &print) {
            assert_eq!(
                String::from_utf8_lossy(&theirs.expect("prints")),
                String::from_utf8_lossy(&ours),
                "{file}"
            );
        }
    }
}

/// RFC 3565 section 2.3.2 leaves an AES key wrap's parameters absent; NULL
/// parameters are taken as absent, as both oracles take them for a KEK
/// recipient.
#[test]
fn a_key_wraps_null_parameters_are_taken_as_absent() {
    let dir = cms_dir("4.1.1");
    let content = read(&dir.join("inputs").join("msg.txt"));
    let aes128_wrap = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x05,
    ];
    let bytes = rewrite(
        &read(&dir.join("enc").join("aes-128-cbc").join("kek.der")),
        &|tag, contents| {
            (tag == Tag::SEQUENCE && contents == aes128_wrap)
                .then(|| [&aes128_wrap[..], &[0x05, 0x00]].concat())
        },
    );
    let message = ContentInfo::from_ber(&bytes).expect("reads");
    assert_eq!(
        decrypt(&message, &Key::Kek.run()).as_deref(),
        Ok(content.as_slice())
    );
    for theirs in ask_oracles("cms_decrypt_null_wrap", &bytes, &Key::Kek.decrypt_args()) {
        assert_eq!(theirs.as_deref(), Ok(content.as_slice()));
    }
}

/// RFC 5084 section 3.2: aes-ICVlen is 12 to 16. 4.1.1's crafted message
/// with aes-ICVlen 8 for its 16-byte tag: both oracles decrypt it, and
/// oxi-ssl refuses its parameters.
#[test]
fn a_gcm_icvlen_outside_12_to_16_is_refused() {
    let dir = cms_dir("4.1.1");
    let content = read(&dir.join("inputs").join("msg.txt"));
    let gcm = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x06,
    ];
    let bytes = rewrite(
        &read(&dir.join("enc").join("crafted").join("gcm-icvlen.der")),
        &|tag, contents| {
            (tag == Tag::SEQUENCE && contents.starts_with(&gcm)).then(|| {
                let mut changed = contents.to_vec();
                let last = changed.len() - 1;
                changed[last] = 8;
                changed
            })
        },
    );
    let message = ContentInfo::from_ber(&bytes).expect("reads");
    let key = Key::Holder("RSA");
    assert_eq!(
        decrypt(&message, &key.run()).map_err(|error| error.reason()),
        Err("cipher parameter initialisation error")
    );
    for theirs in ask_oracles("cms_decrypt_icvlen", &bytes, &key.decrypt_args()) {
        assert_eq!(theirs.as_deref(), Ok(content.as_slice()));
    }
}
