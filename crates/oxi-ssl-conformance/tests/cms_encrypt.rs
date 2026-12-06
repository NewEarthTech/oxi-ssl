//! Messages oxi-ssl encrypts, decrypted by both oracles' `openssl cms
//! -decrypt` (and `smime -decrypt` for PKCS #7) and by oxi-ssl itself: every
//! recipient kind and form under AES-256-CBC, every content cipher with
//! each recipient kind, all of them in one message, and detached content.
//! An oracle may refuse only what `REFUSED` lists, with its reason.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use oxi_ssl::cms::{
    AgreementKdf, ContentCipher, ContentInfo, DecryptOptions, DecryptionKey, EnvelopedDataBuilder,
    KeyTransportPadding, KeyWrap, Recipient,
};
use oxi_ssl::hash::Algorithm as Digest;
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::Certificate;
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, oracles};

/// Decryptions an oracle refuses: the oracle's version prefix, a part of
/// the case's name and decrypt arguments, a part of the oracle's error, and
/// why.
const REFUSED: &[(&str, &str, &str, &str)] = &[
    (
        "3.5",
        "kem",
        "",
        "3.5.10 has no KEMRecipientInfo and writes none either (enc-refused.tsv)",
    ),
    (
        "",
        "ccm",
        "cipher parameter initialisation error",
        "OpenSSL reads no AES-CCM content (openssl-cms(1): AES-GCM is the only authenticated cipher); oxi-ssl writes it by RFC 5084",
    ),
    (
        "",
        "chacha20-poly1305",
        "unknown cipher",
        "OpenSSL reads no ChaCha20-Poly1305 content; oxi-ssl writes it by RFC 8103",
    ),
    (
        "",
        "kari-hkdf",
        "kdf parameter error",
        "OpenSSL reads none of RFC 8418's ECDH-with-HKDF schemes; oxi-ssl writes them by RFC 8418 section 2.2",
    ),
    (
        "4.1",
        "x25519.pem",
        "missing key",
        "4.1.1 neither writes (enc-refused.tsv) nor reads X25519 and X448 key agreement; oxi-ssl writes it by RFC 8418",
    ),
    ("4.1", "x448.pem", "missing key", "as for X25519"),
    (
        "3.5",
        "x25519.pem",
        "no matching recipient",
        "3.5.10 takes X25519 and X448 recipients for key transport (enc-refused.tsv) and finds no key agreement recipient",
    ),
    ("3.5", "x448.pem", "no matching recipient", "as for X25519"),
];

fn cms_dir() -> PathBuf {
    vectors_dir().join("oracle").join("4.1.1").join("cms")
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn workdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    fs::create_dir_all(&dir).expect("work dir");
    dir
}

const KEK16: &[u8] = &[0; 16];
const KEK24: &[u8] = &[1; 24];
const KEK32: &[u8] = &[2; 32];
const KEK_ID: &[u8] = &[1, 2];
const PASSWORD: &[u8] = b"fixture";

/// One recipient of a case, and how the oracle and oxi-ssl decrypt for it.
#[derive(Clone)]
enum Spec {
    /// A certificate's holder, by the name of its file in certs/ and
    /// keys/, with the builder's options applied.
    Holder(&'static str, fn(Recipient<'_>) -> Recipient<'_>),
    Kek(&'static [u8]),
    Password,
}

fn same(recipient: Recipient<'_>) -> Recipient<'_> {
    recipient
}

impl Spec {
    /// The oracle's decrypt arguments for this recipient.
    fn args(&self) -> Vec<String> {
        match self {
            Self::Holder(name, _) => vec![
                "-recip".into(),
                format!("certs/{name}.pem"),
                "-inkey".into(),
                format!("keys/{name}.pem"),
            ],
            Self::Kek(key) => vec![
                "-secretkey".into(),
                hex(key),
                "-secretkeyid".into(),
                hex(KEK_ID),
            ],
            Self::Password => vec![
                "-pwri_password".into(),
                String::from_utf8(PASSWORD.to_vec()).expect("ascii"),
            ],
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One message to build.
struct Case {
    name: String,
    cipher: ContentCipher,
    recipients: Vec<Spec>,
    pkcs7: bool,
    detached: bool,
}

fn case(name: &str, cipher: ContentCipher, recipients: Vec<Spec>) -> Case {
    Case {
        name: name.to_owned(),
        cipher,
        recipients,
        pkcs7: false,
        detached: false,
    }
}

fn cases() -> Vec<Case> {
    let forms: Vec<(&str, Spec)> = vec![
        ("ktri", Spec::Holder("RSA", same)),
        (
            "ktri-keyid",
            Spec::Holder("RSA", |r| r.subject_key_identifier()),
        ),
        (
            "oaep",
            Spec::Holder("RSA", |r| r.padding(KeyTransportPadding::oaep())),
        ),
        (
            "oaep-params",
            Spec::Holder("RSA", |r| {
                r.padding(KeyTransportPadding::Oaep {
                    digest: Digest::Sha256,
                    mgf1_digest: Digest::Sha384,
                    label: vec![1, 2, 3, 4, 5],
                })
            }),
        ),
        ("kari-p256", Spec::Holder("ecdh", same)),
        ("kari-p384", Spec::Holder("p384", same)),
        ("kari-p521", Spec::Holder("p521", same)),
        (
            "kari-keyid",
            Spec::Holder("ecdh", |r| r.subject_key_identifier()),
        ),
        (
            "kari-sha256",
            Spec::Holder("ecdh", |r| {
                r.agreement_kdf(AgreementKdf::X963(Digest::Sha256))
            }),
        ),
        (
            "kari-sha512",
            Spec::Holder("p521", |r| {
                r.agreement_kdf(AgreementKdf::X963(Digest::Sha512))
            }),
        ),
        (
            "kari-hkdf",
            Spec::Holder("ecdh", |r| {
                r.agreement_kdf(AgreementKdf::Hkdf(Digest::Sha256))
            }),
        ),
        ("kari-ukm", Spec::Holder("ecdh", |r| r.ukm(&[9; 16]))),
        (
            "kari-aes128-wrap",
            Spec::Holder("ecdh", |r| r.wrap(KeyWrap::Aes128)),
        ),
        (
            "kari-wrap-pad",
            Spec::Holder("ecdh", |r| r.wrap(KeyWrap::Aes256Pad)),
        ),
        ("kari-x25519", Spec::Holder("x25519", same)),
        ("kari-x448", Spec::Holder("x448", same)),
        (
            "kari-x25519-hkdf",
            Spec::Holder("x25519", |r| {
                r.agreement_kdf(AgreementKdf::Hkdf(Digest::Sha256))
            }),
        ),
        ("kek-128", Spec::Kek(KEK16)),
        ("kek-192", Spec::Kek(KEK24)),
        ("kek-256", Spec::Kek(KEK32)),
        ("pwri", Spec::Password),
        ("kem-512", Spec::Holder("kem512", same)),
        ("kem-768", Spec::Holder("kem", same)),
        ("kem-1024", Spec::Holder("kem1024", same)),
        (
            "kem-keyid",
            Spec::Holder("kem", |r| r.subject_key_identifier()),
        ),
        (
            "kem-sha384",
            Spec::Holder("kem", |r| r.kem_kdf(Digest::Sha384)),
        ),
        (
            "kem-sha512-ukm",
            Spec::Holder("kem", |r| r.kem_kdf(Digest::Sha512).ukm(&[1, 2, 3, 4, 5])),
        ),
        (
            "kem-aes128-wrap",
            Spec::Holder("kem", |r| r.wrap(KeyWrap::Aes128)),
        ),
    ];
    let mut cases: Vec<Case> = forms
        .iter()
        .map(|(name, spec)| case(name, ContentCipher::Aes256Cbc, vec![spec.clone()]))
        .collect();
    let all = vec![
        Spec::Holder("RSA", same),
        Spec::Holder("ecdh", same),
        Spec::Holder("kem", same),
        Spec::Kek(KEK16),
        Spec::Password,
    ];
    for cipher in [
        ContentCipher::Aes128Cbc,
        ContentCipher::Aes192Cbc,
        ContentCipher::Aes256Cbc,
        ContentCipher::DesEde3Cbc,
        ContentCipher::Aes128Gcm,
        ContentCipher::Aes192Gcm,
        ContentCipher::Aes256Gcm,
        ContentCipher::Aes128Ccm,
        ContentCipher::Aes256Ccm,
        ContentCipher::ChaCha20Poly1305,
    ] {
        for (kind, spec) in ["ktri", "kari", "kem", "kek", "pwri"].iter().zip(&all) {
            cases.push(case(
                &format!("{}/{kind}", cipher.name()),
                cipher,
                vec![spec.clone()],
            ));
        }
        cases.push(case(
            &format!("{}/multi", cipher.name()),
            cipher,
            all.clone(),
        ));
    }
    let mut pkcs7 = case(
        "pkcs7",
        ContentCipher::Aes256Cbc,
        vec![Spec::Holder("RSA", same)],
    );
    pkcs7.pkcs7 = true;
    cases.push(pkcs7);
    let mut pkcs7 = case(
        "pkcs7-des3",
        ContentCipher::DesEde3Cbc,
        vec![Spec::Holder("RSA", same)],
    );
    pkcs7.pkcs7 = true;
    cases.push(pkcs7);
    let mut detached = case(
        "detached",
        ContentCipher::Aes128Cbc,
        vec![Spec::Holder("RSA", same)],
    );
    detached.detached = true;
    cases.push(detached);
    cases
}

/// The certificates and keys of certs/ and keys/, by name.
struct Holders {
    certificates: BTreeMap<String, Certificate>,
    keys: BTreeMap<String, PrivateKey>,
}

fn holders(dir: &Path) -> Holders {
    let mut holders = Holders {
        certificates: BTreeMap::new(),
        keys: BTreeMap::new(),
    };
    for name in [
        "RSA", "ecdh", "p384", "p521", "x25519", "x448", "kem", "kem512", "kem1024",
    ] {
        holders.certificates.insert(
            name.to_owned(),
            Certificate::from_pem(&read(&dir.join(format!("certs/{name}.pem")))).expect("cert"),
        );
        holders.keys.insert(
            name.to_owned(),
            PrivateKey::from_pem(&read(&dir.join(format!("keys/{name}.pem")))).expect("key"),
        );
    }
    holders
}

/// Builds `case` over `content`: the message and its ciphertext.
fn build(case: &Case, holders: &Holders, content: &[u8]) -> (ContentInfo, Vec<u8>) {
    let mut builder = EnvelopedDataBuilder::new(content).cipher(case.cipher);
    for spec in &case.recipients {
        builder = builder.recipient(match spec {
            Spec::Holder(name, options) => {
                options(Recipient::certificate(&holders.certificates[*name]))
            }
            Spec::Kek(key) => Recipient::kek(key, KEK_ID),
            Spec::Password => Recipient::password(PASSWORD),
        });
    }
    if case.pkcs7 {
        builder = builder.pkcs7();
    }
    if case.detached {
        builder = builder.detached();
    }
    builder
        .build_detached(&mut SystemRng)
        .unwrap_or_else(|error| panic!("{}: {error}", case.name))
}

/// oxi-ssl's own decryption of `message` for `spec`.
fn decrypt_here(
    message: &ContentInfo,
    spec: &Spec,
    holders: &Holders,
    ciphertext: &[u8],
    detached: bool,
) -> Vec<u8> {
    let key = match spec {
        Spec::Holder(name, _) => DecryptionKey::PrivateKey {
            key: &holders.keys[*name],
            certificate: Some(&holders.certificates[*name]),
        },
        Spec::Kek(key) => DecryptionKey::Secret {
            key,
            id: Some(KEK_ID),
        },
        Spec::Password => DecryptionKey::Password(PASSWORD),
    };
    let mut options = DecryptOptions::default();
    if detached {
        options.content = Some(ciphertext);
    }
    message
        .decrypt(&key, &options, &mut SystemRng)
        .expect("oxi-ssl decrypts its own message")
        .to_vec()
}

/// The oracle's decryption: its output, or its error reasons.
fn decrypt_there(
    oracle: &Oracle,
    work: &Path,
    dir: &Path,
    message: &ContentInfo,
    case: &Case,
    spec: &Spec,
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    let file = work.join("message.der");
    fs::write(&file, message.to_ber()).expect("write");
    let out = work.join("out.bin");
    let _ = fs::remove_file(&out);
    let mut command = oracle.command();
    command
        .current_dir(dir)
        .arg(if case.pkcs7 { "smime" } else { "cms" })
        .args(["-decrypt", "-binary", "-inform", "DER", "-in"])
        .arg(&file)
        .arg("-out")
        .arg(&out)
        .args(spec.args());
    if case.detached {
        let content = work.join("content.bin");
        fs::write(&content, ciphertext).expect("write");
        command.arg("-content").arg(&content);
    }
    let output = command
        .env("OPENSSL_CONF", "/dev/null")
        .stdin(Stdio::null())
        .output()
        .expect("oracle runs");
    if output.status.success() {
        Ok(fs::read(&out).unwrap_or_default())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

#[test]
fn both_oracles_decrypt_what_oxi_ssl_encrypts() {
    let dir = cms_dir();
    let holders = holders(&dir);
    let content = read(&dir.join("inputs/msg.txt"));
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no oracle to decrypt oxi-ssl's messages");
    }
    let work = workdir("cms_encrypt");
    let (mut decrypted, mut refused) = (0, 0);
    let mut failures = Vec::new();
    for case in cases() {
        let (message, ciphertext) = build(&case, &holders, &content);
        for spec in &case.recipients {
            assert_eq!(
                decrypt_here(&message, spec, &holders, &ciphertext, case.detached),
                content,
                "{}",
                case.name
            );
            for oracle in &oracles {
                let version = format!(
                    "{}.{}.{}",
                    oracle.release.0, oracle.release.1, oracle.release.2
                );
                let named = format!("{} {} ", case.name, spec.args().join(" "));
                let known = REFUSED.iter().find(|(prefix, part, _, _)| {
                    version.starts_with(prefix) && named.contains(part)
                });
                match (
                    decrypt_there(oracle, &work, &dir, &message, &case, spec, &ciphertext),
                    known,
                ) {
                    (Ok(out), None) if out == content => decrypted += 1,
                    (Err(error), Some((_, _, reason, _))) if error.contains(reason) => refused += 1,
                    (outcome, _) => failures.push(format!(
                        "{version} {} [{}]: {:?}",
                        case.name,
                        spec.args().join(" "),
                        outcome.map(|out| out == content)
                    )),
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
    eprintln!(
        "{decrypted} oracle decryptions of oxi-ssl's messages, {refused} refusals REFUSED lists"
    );
}
