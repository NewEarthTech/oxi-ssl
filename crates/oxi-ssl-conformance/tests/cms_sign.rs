//! Signing SignedData against OpenSSL: with the same key, certificate,
//! content, options, and signing time, oxi-ssl writes 4.1.1's bytes for
//! every message `scripts/cms-fixtures.sh` made with `cms -sign` and
//! `smime -sign`, wherever the signature is deterministic (EdDSA,
//! RSASSA-PKCS1-v1_5, ECDSA with `-keyopt nonce-type:1`), and every byte
//! but the signature's elsewhere (ML-DSA, SLH-DSA, and RSASSA-PSS sign
//! with fresh randomness). Then every message oxi-ssl signs, for each key
//! type and option, must pass both oracles' `cms -verify`.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use oxi_ssl::asn1::{DateTime, ObjectIdentifier};
use oxi_ssl::cms::{
    AlgorithmIdentifier, AlgorithmProtection, Attribute, ContentInfo, SignedData,
    SignedDataBuilder, Signer, oid,
};
use oxi_ssl::hash::Algorithm as Digest;
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::Certificate;
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::{Oracle, kat::vectors_dir, oracles};

const FAMILIES: [&str; 23] = [
    "RSA",
    "RSA+PSS",
    "RSA-PSS",
    "P-256",
    "P-384",
    "P-521",
    "ED25519",
    "ED448",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
];

/// The families whose signatures are deterministic in both
/// implementations, so their messages compare whole.
fn deterministic(family: &str) -> bool {
    matches!(
        family,
        "RSA" | "P-256" | "P-384" | "P-521" | "ED25519" | "ED448"
    )
}

fn cms_dir(version: &str) -> PathBuf {
    vectors_dir().join("oracle").join(version).join("cms")
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// A family's certificate and key.
struct Keys {
    certificate: Certificate,
    key: PrivateKey,
    intermediate: Certificate,
}

fn keys(dir: &Path, family: &str) -> Keys {
    let name = if family == "RSA+PSS" { "RSA" } else { family };
    Keys {
        certificate: Certificate::from_pem(&read(&dir.join("certs").join(format!("{name}.pem"))))
            .expect("certificate"),
        key: PrivateKey::from_pem(&read(&dir.join("keys").join(format!("{name}.pem"))))
            .expect("key"),
        intermediate: Certificate::from_pem(&read(&dir.join("certs").join("int.pem")))
            .expect("int"),
    }
}

/// A message's options, as the fixture's file name gives them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Variant {
    Detached,
    Attached,
    NoAttr,
    DetachedNoAttr,
    NoCerts,
    Plain,
    KeyId,
    Cades,
    Sha384,
    AlgorithmProtection,
}

impl Variant {
    fn file(self) -> &'static str {
        match self {
            Self::Detached => "detached.der",
            Self::Attached => "attached.der",
            Self::NoAttr => "noattr.der",
            Self::DetachedNoAttr => "detached-noattr.der",
            Self::NoCerts => "nocerts.der",
            Self::Plain => "plain.der",
            Self::KeyId => "keyid.der",
            Self::Cades => "cades.der",
            Self::Sha384 => "sha384.der",
            Self::AlgorithmProtection => "protected.der",
        }
    }

    fn detached(self) -> bool {
        matches!(self, Self::Detached | Self::DetachedNoAttr)
    }
}

const VARIANTS: [Variant; 9] = [
    Variant::Detached,
    Variant::Attached,
    Variant::NoAttr,
    Variant::DetachedNoAttr,
    Variant::NoCerts,
    Variant::Plain,
    Variant::KeyId,
    Variant::Cades,
    Variant::Sha384,
];

/// Builds the message `variant` of `family` asks for, the signing time
/// taken from `time`.
fn build<'a>(
    keys: &'a Keys,
    family: &str,
    variant: Variant,
    content: &'a [u8],
    time: Option<DateTime>,
) -> SignedDataBuilder<'a> {
    let mut signer = Signer::new(&keys.certificate, &keys.key).expect("signer");
    if family == "RSA+PSS" {
        signer = signer.rsa_pss();
    }
    if let Some(time) = time {
        signer = signer.signing_time(time);
    }
    signer = match variant {
        Variant::NoAttr | Variant::DetachedNoAttr => signer.no_attributes(),
        Variant::Plain => signer.no_smime_capabilities(),
        Variant::KeyId => signer.subject_key_identifier(),
        Variant::Cades => signer.signing_certificate(),
        Variant::Sha384 => signer.digest(Digest::Sha384),
        Variant::AlgorithmProtection => signer.algorithm_protection(),
        Variant::Detached | Variant::Attached | Variant::NoCerts => signer,
    };
    let mut builder = SignedDataBuilder::new(content).signer(signer);
    if !variant.detached() {
        builder = builder.attached();
    }
    if variant == Variant::NoCerts {
        builder.no_signer_certificates()
    } else {
        builder.certificate(keys.intermediate.clone())
    }
}

fn sign(builder: &SignedDataBuilder<'_>, family: &str) -> ContentInfo {
    if matches!(family, "P-256" | "P-384" | "P-521" | "ED25519" | "ED448")
        || family.starts_with("ML-DSA")
        || family.starts_with("SLH-DSA")
    {
        builder.sign_deterministic().expect("signed")
    } else {
        builder.sign(&mut SystemRng).expect("signed")
    }
}

/// `encoding` with every signature value zeroed.
fn without_signatures(encoding: &[u8], signed: &SignedData) -> Vec<u8> {
    let mut masked = encoding.to_vec();
    for signer in signed.signer_infos() {
        let signature = signer.signature();
        if let Some(at) = masked
            .windows(signature.len())
            .position(|window| window == signature)
        {
            masked[at..at + signature.len()].fill(0);
        }
    }
    masked
}

#[test]
fn signing_writes_what_openssl_writes() {
    let dir = cms_dir("4.1.1");
    let content = read(&dir.join("inputs").join("msg.txt"));
    let (mut whole, mut masked, mut typed) = (0, 0, 0);
    for family in FAMILIES {
        if family == "RSA-PSS" {
            continue;
        }
        let keys = keys(&dir, family);
        for variant in VARIANTS {
            for top in ["sign", "smime"] {
                let path = dir.join(top).join(family).join(variant.file());
                if !path.exists() {
                    continue;
                }
                let theirs = ContentInfo::from_ber(&read(&path)).expect("oracle message");
                let signed = theirs.signed_data().expect("SignedData");
                let time = signed.signer_infos()[0]
                    .signed_attributes()
                    .and_then(|attributes| attributes.signing_time());
                let mut builder = build(&keys, family, variant, &content, time);
                if top == "smime" {
                    builder = builder.pkcs7();
                }
                let mine = sign(&builder, family);
                let name = format!("{top}/{family}/{}", variant.file());
                if top == "smime" && family.starts_with("P-") {
                    same_but_signatures(&mine, &theirs, &name);
                    typed += 1;
                } else if deterministic(family) {
                    assert_eq!(mine.to_ber(), theirs.to_ber(), "{name}");
                    whole += 1;
                } else {
                    let ours = mine.signed_data().expect("SignedData");
                    assert_eq!(
                        without_signatures(mine.to_ber(), ours),
                        without_signatures(theirs.to_ber(), signed),
                        "{name}"
                    );
                    masked += 1;
                }
            }
        }
    }
    eprintln!(
        "{whole} messages equal 4.1.1's byte for byte, {masked} equal but for the signature bytes, {typed} (smime ECDSA, whose nonce smime cannot fix) equal in every field but the signature"
    );
    assert!(
        whole >= 40 && masked >= 40 && typed >= 12,
        "{whole} whole, {masked} masked, {typed} typed"
    );
}

#[test]
fn the_other_shapes_write_what_openssl_writes() {
    let dir = cms_dir("4.1.1");
    let content = read(&dir.join("inputs").join("msg.txt"));
    let ed = keys(&dir, "ED25519");
    let theirs = read(&dir.join("sign").join("ED25519").join("econtent-type.der"));
    let time = signing_time(&theirs);
    let signer = Signer::new(&ed.certificate, &ed.key)
        .expect("signer")
        .signing_time(time);
    let mine = SignedDataBuilder::new(&content)
        .content_type(ObjectIdentifier::from_dotted("1.2.3.4"))
        .attached()
        .signer(signer)
        .sign_deterministic()
        .expect("signed");
    assert_eq!(mine.to_ber(), theirs, "econtent-type");
    assert_eq!(mine.signed_data().expect("signed").version(), 3);

    let p256 = keys(&dir, "P-256");
    let theirs = read(&dir.join("sign").join("P-256").join("cades-sha512.der"));
    let signer = Signer::new(&p256.certificate, &p256.key)
        .expect("signer")
        .signing_time(signing_time(&theirs))
        .digest(Digest::Sha512)
        .signing_certificate();
    let mine = SignedDataBuilder::new(&content)
        .attached()
        .signer(signer)
        .sign_deterministic()
        .expect("signed");
    assert_eq!(mine.to_ber(), theirs, "cades-sha512");

    let detached = read(&dir.join("sign").join("ED25519").join("detached.pem"));
    let theirs = ContentInfo::from_pem(&detached).expect("pem");
    let builder = build(
        &ed,
        "ED25519",
        Variant::Detached,
        &content,
        Some(signing_time(theirs.to_ber())),
    );
    let mine = sign(&builder, "ED25519");
    assert_eq!(
        mine.to_pem(oxi_ssl::cms::CMS_PEM_LABEL).as_bytes(),
        detached
    );
}

fn signing_time(message: &[u8]) -> DateTime {
    ContentInfo::from_ber(message)
        .expect("message")
        .signed_data()
        .and_then(|signed| signed.signer_infos()[0].signed_attributes())
        .and_then(|attributes| attributes.signing_time())
        .expect("a signing time")
}

#[test]
fn several_signers_write_what_openssl_writes() {
    let dir = cms_dir("4.1.1");
    let content = read(&dir.join("inputs").join("msg.txt"));
    let theirs = ContentInfo::from_ber(&read(&dir.join("sign").join("multi").join("attached.der")))
        .expect("multi");
    let signed = theirs.signed_data().expect("signed");
    let families = ["RSA", "P-256", "ED25519", "ML-DSA-44"];
    let all: Vec<Keys> = families.iter().map(|family| keys(&dir, family)).collect();
    let mut builder = SignedDataBuilder::new(&content).attached();
    for keys in &all {
        let info = signed
            .signer_infos()
            .iter()
            .find(|info| info.sid().matches(&keys.certificate))
            .expect("each signer");
        let time = info
            .signed_attributes()
            .and_then(|attributes| attributes.signing_time())
            .expect("time");
        builder = builder.signer(
            Signer::new(&keys.certificate, &keys.key)
                .expect("signer")
                .signing_time(time)
                .digest(Digest::Sha512),
        );
    }
    builder = builder.certificate(all[0].intermediate.clone());
    let mine = builder.sign(&mut SystemRng).expect("signed");
    same_but_signatures(&mine, &theirs, "sign/multi/attached.der");
}

/// Every field of the two messages but the signatures is the same.
fn same_but_signatures(mine: &ContentInfo, theirs: &ContentInfo, name: &str) {
    let (ours, signed) = (
        mine.signed_data().expect("SignedData"),
        theirs.signed_data().expect("SignedData"),
    );
    assert_eq!(ours.version(), signed.version(), "{name}");
    let sids = |data: &SignedData| -> Vec<_> {
        data.signer_infos()
            .iter()
            .map(|info| info.sid().clone())
            .collect()
    };
    assert_eq!(sids(ours), sids(signed), "{name}: signers in DER order");
    assert_eq!(
        ours.digest_algorithms(),
        signed.digest_algorithms(),
        "{name}"
    );
    assert_eq!(
        ours.encapsulated_content(),
        signed.encapsulated_content(),
        "{name}"
    );
    assert_eq!(
        ours.certificates().collect::<Vec<_>>(),
        signed.certificates().collect::<Vec<_>>(),
        "{name}"
    );
    assert_eq!(
        ours.signer_infos().len(),
        signed.signer_infos().len(),
        "{name}"
    );
    for theirs in signed.signer_infos() {
        let mine = ours
            .signer_infos()
            .iter()
            .find(|info| info.sid() == theirs.sid())
            .unwrap_or_else(|| panic!("{name}: a signer"));
        assert_eq!(mine.digest_algorithm(), theirs.digest_algorithm(), "{name}");
        assert_eq!(
            mine.signed_attributes(),
            theirs.signed_attributes(),
            "{name}"
        );
        assert_eq!(
            mine.signature_algorithm(),
            theirs.signature_algorithm(),
            "{name}"
        );
    }
}

/// Runs `oracle cms -verify` on `message` and gives its error output, or
/// `None` when it verified and wrote `content` back.
fn oracle_verify(
    oracle: &Oracle,
    work: &Path,
    dir: &Path,
    message: &ContentInfo,
    detached: bool,
    content: &[u8],
    certfile: Option<&Path>,
) -> Option<String> {
    let file = work.join("message.der");
    fs::write(&file, message.to_ber()).expect("write");
    let out = work.join("out.txt");
    let mut command = oracle.command();
    command
        .args([
            "cms",
            "-verify",
            "-inform",
            "DER",
            "-binary",
            "-attime",
            "1780272000",
            "-in",
        ])
        .arg(&file)
        .arg("-CAfile")
        .arg(dir.join("certs").join("ca.pem"))
        .arg("-out")
        .arg(&out)
        .env("OPENSSL_CONF", empty_config(work))
        .stdin(std::process::Stdio::null());
    if detached {
        command
            .arg("-content")
            .arg(dir.join("inputs").join("msg.txt"));
    }
    if let Some(certfile) = certfile {
        command.arg("-certfile").arg(certfile);
    }
    let output = command.output_in_time().expect("oracle runs");
    if output.status.success() && fs::read(&out).ok().as_deref() == Some(content) {
        None
    } else {
        Some(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

/// An empty OpenSSL configuration in `work`, so no system file applies.
fn empty_config(work: &Path) -> PathBuf {
    let path = work.join("empty.cnf");
    fs::write(&path, b"").expect("write");
    path
}

fn workdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    fs::create_dir_all(&dir).expect("work dir");
    dir
}

/// Whether `oracle` is known to refuse a message oxi-ssl writes, and why.
fn known_refusal(oracle: &Oracle, family: &str, variant: Variant) -> bool {
    let pure =
        family.starts_with("ED") || family.starts_with("ML-DSA") || family.starts_with("SLH-DSA");
    let no_attributes = matches!(variant, Variant::NoAttr | Variant::DetachedNoAttr);
    // 4.1.1 loses attached content when a pure scheme signs it without
    // attributes ("no content"); cms_verify.rs lists the rule. 3.5.10
    // verifies EdDSA, ML-DSA and SLH-DSA only over signed attributes
    // ("invalid eddsa instance for attempted operation", "provider
    // signature not supported").
    if oracle.at_least(4, 0) {
        pure && variant == Variant::NoAttr
    } else {
        pure && no_attributes
    }
}

#[test]
fn both_oracles_verify_what_oxi_ssl_signs() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no oracle");
        return;
    }
    let dir = cms_dir("4.1.1");
    let content = read(&dir.join("inputs").join("msg.txt"));
    let work = workdir("cms_sign_oracle");
    let mut verified = 0;
    let mut failures = Vec::new();
    for family in FAMILIES {
        let keys = keys(&dir, family);
        let core = matches!(
            family,
            "RSA" | "RSA-PSS" | "P-256" | "ED25519" | "ED448" | "ML-DSA-44" | "SLH-DSA-SHA2-128s"
        );
        let variants: Vec<Variant> = if core {
            let mut all = VARIANTS.to_vec();
            all.push(Variant::AlgorithmProtection);
            all
        } else {
            vec![Variant::Detached, Variant::Attached, Variant::NoAttr]
        };
        for variant in variants {
            let time = DateTime::new(2026, 6, 1, 12, 0, 0).expect("time");
            let builder = build(&keys, family, variant, &content, Some(time));
            let message = sign(&builder, family);
            for oracle in &oracles {
                let certfile = (variant == Variant::NoCerts).then(|| {
                    let chain = work.join("certfile.pem");
                    let pem = [keys.certificate.to_pem(), keys.intermediate.to_pem()].concat();
                    fs::write(&chain, pem).expect("certfile");
                    chain
                });
                let refused = oracle_verify(
                    oracle,
                    &work,
                    &dir,
                    &message,
                    variant.detached(),
                    &content,
                    certfile.as_deref(),
                );
                let expected = known_refusal(oracle, family, variant);
                match (refused, expected) {
                    (None, false) => verified += 1,
                    (Some(_), true) => {}
                    (refused, _) => failures.push(format!(
                        "{} {family} {variant:?}: {}",
                        oracle.version,
                        refused.unwrap_or_else(|| "verified, but a refusal was expected".into())
                    )),
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    eprintln!("{verified} oxi-ssl messages verified by the oracles");
}

/// RFC 6211 section 3.1 makes a mismatched algorithm protection attribute
/// fail; 4.1.1 does not check the attribute and passes the message, which
/// oxi-ssl refuses with the reason 4.1.1 gives the attribute rules it
/// does check.
#[test]
fn a_wrong_algorithm_protection_passes_the_oracle_and_fails_here() {
    let Some(oracle) = oracles().into_iter().find(|oracle| oracle.at_least(4, 0)) else {
        eprintln!("SKIP: no 4.x oracle");
        return;
    };
    let dir = cms_dir("4.1.1");
    let content = read(&dir.join("inputs").join("msg.txt"));
    let work = workdir("cms_sign_protection");
    let keys = keys(&dir, "ED25519");
    let wrong = AlgorithmProtection {
        digest_algorithm: AlgorithmIdentifier::for_digest(Digest::Sha256).expect("sha256"),
        signature_algorithm: None,
        mac_algorithm: None,
    };
    let signer = Signer::new(&keys.certificate, &keys.key)
        .expect("signer")
        .signed_attribute(Attribute::single(
            oid::CMS_ALGORITHM_PROTECTION,
            wrong.to_der(),
        ));
    let message = SignedDataBuilder::new(&content)
        .attached()
        .signer(signer)
        .certificate(keys.intermediate.clone())
        .sign_deterministic()
        .expect("signed");
    let refused = oracle_verify(&oracle, &work, &dir, &message, false, &content, None);
    let mut store = oxi_ssl::x509::TrustStore::new();
    store
        .add_pem(&read(&dir.join("certs").join("ca.pem")))
        .expect("ca");
    let options =
        oxi_ssl::cms::VerifyOptions::new(DateTime::new(2026, 6, 1, 0, 0, 0).expect("time"));
    let ours = message
        .signed_data()
        .expect("signed")
        .verify(&store, &options);
    assert_eq!(refused, None, "4.1.1 passes it");
    assert_eq!(
        ours.err(),
        Some(oxi_ssl::cms::Error::AttributeError { signer: 0 })
    );
}

/// RFC 6211 section 2: the signed attributes hold one algorithm protection
/// attribute. Both oracles pass a message that holds two of the right one,
/// and oxi-ssl refuses it as it verifies a message with one.
#[test]
fn a_second_algorithm_protection_passes_the_oracles_and_fails_here() {
    let dir = cms_dir("4.1.1");
    let content = read(&dir.join("inputs").join("msg.txt"));
    let work = workdir("cms_sign_protection_twice");
    let keys = keys(&dir, "ED25519");
    let sign = |signer: Signer<'_>| {
        SignedDataBuilder::new(&content)
            .attached()
            .signer(signer)
            .certificate(keys.intermediate.clone())
            .sign_deterministic()
            .expect("signed")
    };
    let signer = || {
        Signer::new(&keys.certificate, &keys.key)
            .expect("signer")
            .algorithm_protection()
    };
    let mut store = oxi_ssl::x509::TrustStore::new();
    store
        .add_pem(&read(&dir.join("certs").join("ca.pem")))
        .expect("ca");
    let options =
        oxi_ssl::cms::VerifyOptions::new(DateTime::new(2026, 6, 1, 0, 0, 0).expect("time"));
    let once = sign(signer());
    let signed = once.signed_data().expect("signed");
    assert!(signed.verify(&store, &options).is_ok());
    let protection = signed.signer_infos()[0]
        .signed_attributes()
        .expect("attributes")
        .algorithm_protection()
        .expect("reads")
        .expect("present");
    let twice = sign(signer().signed_attribute(Attribute::single(
        oid::CMS_ALGORITHM_PROTECTION,
        protection.to_der(),
    )));
    assert_eq!(
        twice
            .signed_data()
            .expect("signed")
            .verify(&store, &options)
            .err(),
        Some(oxi_ssl::cms::Error::AttributeError { signer: 0 })
    );
    for oracle in oracles() {
        assert_eq!(
            oracle_verify(&oracle, &work, &dir, &twice, false, &content, None),
            None,
            "{} passes it",
            oracle.version
        );
    }
}

/// Signs `msg.txt` with `oracle`'s `cms -sign -nodetach` and `args`.
fn oracle_sign(oracle: &Oracle, work: &Path, dir: &Path, args: &[OsString]) -> Vec<u8> {
    let out = work.join("oracle.der");
    let status = oracle
        .command()
        .args([
            "cms",
            "-sign",
            "-binary",
            "-nodetach",
            "-outform",
            "DER",
            "-in",
        ])
        .arg(dir.join("inputs").join("msg.txt"))
        .arg("-out")
        .arg(&out)
        .args(args)
        .env("OPENSSL_CONF", empty_config(work))
        .stdin(std::process::Stdio::null())
        .status_in_time()
        .expect("oracle runs");
    assert!(status.success(), "cms -sign {args:?}");
    read(&out)
}

#[test]
fn eddsa_keeps_its_digest_and_a_repeated_certificate_goes_once() {
    let Some(oracle) = oracles().into_iter().find(|oracle| oracle.at_least(4, 1)) else {
        eprintln!("SKIP: no 4.1 oracle");
        return;
    };
    let dir = cms_dir("4.1.1");
    let content = read(&dir.join("inputs").join("msg.txt"));
    let work = workdir("cms_sign_eddsa");
    let keys = keys(&dir, "ED25519");
    let theirs = oracle_sign(
        &oracle,
        &work,
        &dir,
        &[
            "-signer".into(),
            dir.join("certs").join("ED25519.pem").into_os_string(),
            "-inkey".into(),
            dir.join("keys").join("ED25519.pem").into_os_string(),
            "-md".into(),
            "sha256".into(),
            "-certfile".into(),
            dir.join("certs").join("ED25519.pem").into_os_string(),
            "-certfile".into(),
            dir.join("certs").join("int.pem").into_os_string(),
        ],
    );
    let signer = Signer::new(&keys.certificate, &keys.key)
        .expect("signer")
        .signing_time(signing_time(&theirs))
        .digest(Digest::Sha256);
    let mine = SignedDataBuilder::new(&content)
        .attached()
        .signer(signer)
        .certificate(keys.certificate.clone())
        .certificate(keys.intermediate.clone())
        .sign_deterministic()
        .expect("signed");
    assert_eq!(mine.to_ber(), theirs);
    let signed = mine.signed_data().expect("signed");
    assert_eq!(signed.certificates().count(), 2);
    assert_eq!(
        signed.signer_infos()[0].digest_algorithm().digest(),
        Some(Digest::Sha512)
    );
}
