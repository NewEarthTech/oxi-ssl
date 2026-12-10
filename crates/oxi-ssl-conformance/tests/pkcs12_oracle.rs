//! PKCS #12 against the `openssl` binaries.
//!
//! - The appendix B key derivation equals `openssl kdf PKCS12KDF` over every
//!   MAC digest, purpose, and a grid of lengths, salts, and passwords.
//! - What `pkcs12 -info -noout` prints about every fixture (the MAC, each
//!   safe and its encryption, each bag) follows from what oxi-ssl reads.
//! - Both oracles read every file oxi-ssl writes, for every key type and
//!   every option `pkcs12 -export` has that oxi-ssl writes: `pkcs12 -info
//!   -nodes` prints the keys, certificates, and attributes written, and
//!   describes the file as oxi-ssl reads it.
//! - Files the oracles and oxi-ssl must refuse (a wrong password, a changed
//!   MAC, a changed ciphertext, a truncated file) are refused by all three.
//! - Bags `pkcs12 -export` never writes (secretBag, crlBag, nested
//!   safeContentsBag, a bag of unknown type), a BER encoding, and passwords
//!   that are empty, absent, outside ASCII, or not UTF-8 are read alike.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

use oxi_ssl::asn1::{ObjectIdentifier, OctetString, Writer};
use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkcs::pkcs12::{
    self, Attributes, BagValue, CaCertificate, CertBag, Encryption, EncryptionScheme, Error,
    Export, ExportOptions, KeyBag, KeyUsage, Limits, MacAlgorithm, MacOptions, OtherBag, Pfx,
    Pkcs12PbeCipher, SafeBag, SafeContent, SafeContents, SecretBag,
};
use oxi_ssl::pkcs::{EncryptOptions, Pbes2Cipher, Pbkdf2Prf, PrivateKey};
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::name::object_name;
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{ChildDeadline, CommandDeadline};
use oxi_ssl_conformance::{Oracle, hex, oracles, to_hex};

const PASSWORD: &[u8] = b"oxi-ssl test password";

fn fixtures(version: &str) -> PathBuf {
    vectors_dir().join("oracle").join(version).join("pkcs12")
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// A scratch folder under the target directory, on disk.
fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("pkcs12")
        .join(name);
    fs::create_dir_all(&dir).expect("scratch folder");
    dir
}

fn oracles_or_skip(test: &str) -> Vec<Oracle> {
    let found = oracles();
    if found.is_empty() {
        eprintln!("SKIP {test}: no openssl oracle");
    }
    found
}

/// `openssl ARGS` with no configuration file and no stdin, so a prompt
/// fails instead of hanging.
fn run(oracle: &Oracle, args: &[OsString]) -> Output {
    oracle
        .command()
        .args(args)
        .env("OPENSSL_CONF", "/dev/null")
        .stdin(Stdio::null())
        .output_in_time()
        .expect("runs")
}

/// `pass:PASSWORD` as one argument. Off Unix, arguments are UTF-16, so
/// only a UTF-8 password can be passed: [`non_utf8_passwords`] are Unix's.
fn pass_arg(password: Option<&[u8]>) -> OsString {
    let mut arg = b"pass:".to_vec();
    arg.extend_from_slice(password.unwrap_or_default());
    #[cfg(unix)]
    let arg = std::os::unix::ffi::OsStringExt::from_vec(arg);
    #[cfg(not(unix))]
    let arg = OsString::from(String::from_utf8(arg).expect("a UTF-8 password off Unix"));
    arg
}

/// Passwords that are not UTF-8, which an oracle can be given as an
/// argument only on Unix: Windows arguments are UTF-16.
#[cfg(unix)]
fn non_utf8_passwords() -> [(&'static str, Option<&'static [u8]>); 2] {
    [
        ("latin1", Some(b"caf\xe9 \xff")),
        ("surrogate-bytes", Some(b"\xed\xa0\x80z")),
    ]
}

/// The oracle's `pkcs12 -info -nodes` of `path`: its exit status, the
/// lines it prints on stderr, and the bags it prints on stdout.
fn oracle_reads(
    oracle: &Oracle,
    path: &Path,
    password: Option<&[u8]>,
) -> (bool, Vec<String>, Vec<Printed>) {
    let out = run(
        oracle,
        &[
            "pkcs12".into(),
            "-in".into(),
            path.into(),
            "-info".into(),
            "-nodes".into(),
            "-passin".into(),
            pass_arg(password),
        ],
    );
    let info = String::from_utf8_lossy(&out.stderr)
        .lines()
        .map(str::to_string)
        .collect();
    (out.status.success(), info, printed(&out.stdout))
}

/// Every bag of a file: through the MAC when it has one, and with the
/// password as given, as `-nomacver` reads, when it has none, which
/// `decrypt_all` refuses.
fn open(pfx: &Pfx, password: &[u8]) -> Result<Vec<SafeBag>, Error> {
    if pfx.mac_data().is_none() {
        assert_eq!(pfx.decrypt_all(password).err(), Some(Error::MissingMac));
        return pfx.decrypt_with(Some(password));
    }
    pfx.decrypt_all(password).map(|(resolved, bags)| {
        assert!(!resolved.is_legacy());
        bags
    })
}

/// One bag as `pkcs12 -nodes` printed it.
#[derive(Debug, Default)]
struct Printed {
    local_key_id: Option<Vec<u8>>,
    friendly_name: Option<Vec<u8>>,
    other_attributes: Vec<String>,
    label: String,
    der: Vec<u8>,
}

fn printed(text: &[u8]) -> Vec<Printed> {
    let mut out = Vec::new();
    let mut current: Option<Printed> = None;
    let mut pem = Vec::new();
    for line in text.split(|&byte| byte == b'\n') {
        if line.starts_with(b"Bag Attributes") {
            current = Some(Printed::default());
        } else if let Some(value) = line.strip_prefix(b"    localKeyID: ") {
            let text = String::from_utf8_lossy(value).replace(' ', "");
            current.as_mut().expect("a bag").local_key_id = hex(&text);
        } else if let Some(value) = line.strip_prefix(b"    friendlyName: ") {
            current.as_mut().expect("a bag").friendly_name = Some(value.to_vec());
        } else if line.starts_with(b"    ") && pem.is_empty() {
            if let Some(bag) = current.as_mut() {
                bag.other_attributes
                    .push(String::from_utf8_lossy(line).trim().to_string());
            }
        } else if line.starts_with(b"-----BEGIN ") {
            pem = line.to_vec();
            pem.push(b'\n');
        } else if line.starts_with(b"-----END ") {
            pem.extend_from_slice(line);
            pem.push(b'\n');
            let block = oxi_ssl::pem::decode(&pem).expect("PEM");
            let mut bag = current.take().unwrap_or_default();
            bag.label = block.label().to_string();
            bag.der = block.contents().to_vec();
            out.push(bag);
            pem.clear();
        } else if !pem.is_empty() {
            pem.extend_from_slice(line);
            pem.push(b'\n');
        }
    }
    out
}

/// A friendly name as the oracle prints it: the low byte of each code unit.
fn as_printed(name: &str) -> Vec<u8> {
    name.encode_utf16().map(|unit| unit as u8).collect()
}

/// The name `pkcs12 -info` prints for a MAC digest.
fn digest_name(digest: Algorithm) -> &'static str {
    match digest {
        Algorithm::Sha1 => "sha1",
        Algorithm::Sha224 => "sha224",
        Algorithm::Sha256 => "sha256",
        Algorithm::Sha384 => "sha384",
        Algorithm::Sha512 => "sha512",
        Algorithm::Sha512_224 => "sha512-224",
        Algorithm::Sha512_256 => "sha512-256",
        Algorithm::Sha3_224 => "sha3-224",
        Algorithm::Sha3_256 => "sha3-256",
        Algorithm::Sha3_384 => "sha3-384",
        Algorithm::Sha3_512 => "sha3-512",
        Algorithm::Md5 => "md5",
        Algorithm::Ripemd160 => "ripemd160",
        Algorithm::Blake2b512 => "blake2b512",
        Algorithm::Blake2s256 => "blake2s256",
        _ => "?",
    }
}

/// The name `pkcs12 -info` prints for a PBKDF2 PRF: OpenSSL's long name,
/// which for the SHA-3 PRFs is the `id-hmacWithSHA3-*` alias.
fn prf_name(prf: Pbkdf2Prf) -> String {
    match prf.name().strip_prefix("hmac-sha3-") {
        Some(bits) => format!("id-hmacWithSHA3-{bits}"),
        None => prf.name().to_string(),
    }
}

fn scheme_text(scheme: &EncryptionScheme) -> String {
    match scheme {
        // The cipher by its object's short name, which for a key wrap,
        // `id-aes128-wrap`, is not the cipher's.
        EncryptionScheme::Pbes2(parameters) => format!(
            "PBES2, PBKDF2, {}, Iteration {}, PRF {}",
            object_name(&parameters.cipher.oid()).map_or("?", |(short, _)| short),
            parameters.iterations,
            prf_name(parameters.prf)
        ),
        EncryptionScheme::Pkcs12Pbe(parameters) => {
            format!(
                "{}, Iteration {}",
                parameters.cipher.name(),
                parameters.iterations
            )
        }
        other => format!("{other:?}"),
    }
}

/// What `pkcs12 -info -noout` prints about a file, from what oxi-ssl reads
/// of it with `password`.
fn info_lines(der: &[u8], password: Option<&[u8]>) -> Vec<String> {
    let pfx = Pfx::from_der(der, &Limits::default()).expect("reads");
    let mut lines = Vec::new();
    match pfx.mac_data() {
        None => lines.push("Warning: MAC is absent!".to_string()),
        Some(mac) => match &mac.parameters.algorithm {
            MacAlgorithm::Hmac(digest) => {
                lines.push(format!(
                    "MAC: {}, Iteration {}",
                    digest_name(*digest),
                    mac.parameters.iterations
                ));
                lines.push(format!(
                    "MAC length: {}, salt length: {}",
                    mac.mac.len(),
                    mac.parameters.salt.len()
                ));
            }
            MacAlgorithm::Pbmac1(parameters) => {
                lines.push(format!(
                    "MAC: PBMAC1 using PBKDF2, Iteration {}",
                    parameters.iterations
                ));
                lines.push(format!(
                    "Key length: {}, Salt length: {}",
                    parameters.key_len,
                    parameters.salt.len()
                ));
                lines.push(format!("PBKDF2 PRF: {}", prf_name(parameters.prf)));
            }
            other => panic!("{other:?}"),
        },
    }
    for safe in pfx.safes().expect("safes") {
        match safe.content() {
            SafeContent::Data(_) => lines.push("PKCS7 Data".to_string()),
            SafeContent::Encrypted { .. } => lines.push(format!(
                "PKCS7 Encrypted data: {}",
                scheme_text(&safe.encryption().expect("encrypted").expect("a scheme"))
            )),
            other => panic!("{other:?}"),
        }
        bag_lines(&safe.contents(password).expect("decrypts").bags, &mut lines);
    }
    lines
}

fn bag_lines(bags: &[SafeBag], lines: &mut Vec<String>) {
    for bag in bags {
        match &bag.value {
            BagValue::Key(_) => lines.push("Key bag".to_string()),
            BagValue::ShroudedKey(key) => lines.push(format!(
                "Shrouded Keybag: {}",
                scheme_text(&key.scheme().expect("a scheme"))
            )),
            BagValue::Cert(_) => lines.push("Certificate bag".to_string()),
            BagValue::Crl(_) => lines.push("CRL bag".to_string()),
            BagValue::Secret(_) => lines.push("Secret bag".to_string()),
            BagValue::SafeContents(nested) => {
                lines.push("Safe Contents bag".to_string());
                bag_lines(nested, lines);
            }
            other => lines.push(format!("{other:?}")),
        }
    }
}

#[test]
fn every_fixture_is_described_as_the_oracle_described_it() {
    let mut count = 0;
    for version in ["4.1.1", "3.5.10"] {
        let cases = String::from_utf8(read(&fixtures(version).join("cases.tsv"))).expect("UTF-8");
        for line in cases.lines().skip(1) {
            let fields: Vec<&str> = line.split('\t').collect();
            if fields[2] != "ok" {
                continue;
            }
            let path = fields[0]
                .split('/')
                .fold(fixtures(version), |path, part| path.join(part));
            let password = hex(fields[1]).expect("hex");
            let info =
                String::from_utf8(read(&path.with_extension("p12.info.txt"))).expect("UTF-8");
            let expected: Vec<&str> = info
                .lines()
                .filter(|line| !line.starts_with("exit "))
                .collect();
            assert_eq!(
                info_lines(&read(&path), Some(&password)),
                expected,
                "{}",
                path.display()
            );
            count += 1;
        }
    }
    eprintln!("pkcs12 -info: {count} fixtures described as the oracles described them");
}

#[test]
fn key_derivation_matches_the_oracle() {
    let digests = MacOptions::digests().collect::<Vec<_>>();
    for oracle in oracles_or_skip("key_derivation_matches_the_oracle") {
        let mut count = 0;
        for (index, &digest) in digests.iter().enumerate() {
            for id in 1..=3u8 {
                for (len, salt, password, iterations) in [
                    (
                        24,
                        &b"\x0a\x58\xcf\x64\x53\x0d\x82\x3f"[..],
                        &b"\x00s\x00m\x00e\x00g\x00\x00"[..],
                        1,
                    ),
                    (8, &[0xa5; 65][..], &b""[..], 3),
                    (200, &b""[..], &[0x5a; 130][..], 2),
                    (1, &[7; 1][..], &[1, 2, 3][..], 1000),
                ] {
                    if index % 3 != 0 && iterations == 1000 {
                        continue;
                    }
                    let mut ours = vec![0u8; len];
                    pkcs12::derive_key(digest, id, password, salt, iterations, &mut ours)
                        .expect("derives");
                    let out = run(
                        &oracle,
                        &[
                            "kdf".into(),
                            "-keylen".into(),
                            len.to_string().into(),
                            "-kdfopt".into(),
                            format!("digest:{}", digest.name()).into(),
                            "-kdfopt".into(),
                            format!("hexpass:{}", to_hex(password)).into(),
                            "-kdfopt".into(),
                            format!("hexsalt:{}", to_hex(salt)).into(),
                            "-kdfopt".into(),
                            format!("iter:{iterations}").into(),
                            "-kdfopt".into(),
                            format!("id:{id}").into(),
                            "PKCS12KDF".into(),
                        ],
                    );
                    assert!(
                        out.status.success(),
                        "{} {digest:?}: {}",
                        oracle.version,
                        String::from_utf8_lossy(&out.stderr)
                    );
                    let theirs = hex(&String::from_utf8_lossy(&out.stdout).trim().replace(':', ""))
                        .expect("hex");
                    assert_eq!(
                        ours, theirs,
                        "{} {digest:?} id {id} len {len}",
                        oracle.version
                    );
                    count += 1;
                }
            }
        }
        eprintln!("PKCS12KDF: {count} derivations equal {}'s", oracle.version);
    }
}

fn nz(count: u32) -> NonZeroU32 {
    NonZeroU32::new(count).expect("nonzero")
}

fn pem_der(path: &Path) -> Vec<u8> {
    oxi_ssl::pem::decode(&read(path))
        .expect("PEM")
        .contents()
        .to_vec()
}

fn fixture_key(name: &str) -> (PrivateKey, Vec<u8>) {
    let dir = fixtures("4.1.1").join("keys").join(name);
    let key = PrivateKey::from_pem(&read(&dir.join("key.pem"))).expect("key");
    (key, pem_der(&dir.join("cert.pem")))
}

fn chain() -> Vec<Vec<u8>> {
    let ca = fixtures("4.1.1").join("ca");
    vec![pem_der(&ca.join("int.pem")), pem_der(&ca.join("root.pem"))]
}

/// One file to write: what goes in it, how, and under which passwords.
struct Written {
    name: String,
    export: Export,
    options: ExportOptions,
    password: Option<Vec<u8>>,
}

fn written() -> Vec<Written> {
    let mut out = Vec::new();
    let names = [
        "RSA-2048",
        "RSA-PSS",
        "P-256",
        "P-384",
        "P-521",
        "ED25519",
        "ED448",
        "X25519",
        "X448",
        "ML-KEM-512",
        "ML-KEM-768",
        "ML-KEM-1024",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHAKE-256f",
        "DH",
        "DHX",
    ];
    for name in names {
        let (key, certificate) = fixture_key(name);
        let mut export = Export::default();
        export.key = Some(KeyBag::from_key(&key));
        export.certificate = Some(certificate);
        export.ca_certificates = chain().into_iter().map(CaCertificate::from).collect();
        export.name = Some(format!("{name} key"));
        export.ca_names = vec!["intermediate CA".into(), "root CA".into()];
        out.push(Written {
            name: name.to_string(),
            export,
            options: ExportOptions::openssl(),
            password: Some(PASSWORD.to_vec()),
        });
    }
    let (key, certificate) = fixture_key("P-256");
    let base = || {
        let mut export = Export::default();
        export.key = Some(KeyBag::from_key(&key));
        export.certificate = Some(certificate.clone());
        export
    };
    let des3 = Encryption::Pkcs12Pbe {
        cipher: Pkcs12PbeCipher::DesEde3Cbc,
        iterations: nz(2048),
    };
    let des2 = Encryption::Pkcs12Pbe {
        cipher: Pkcs12PbeCipher::DesEdeCbc,
        iterations: nz(2048),
    };
    let mut variants: Vec<(String, ExportOptions)> = Vec::new();
    let mut options = ExportOptions::openssl();
    options.cert_encryption = Some(des3);
    variants.push(("descert".into(), options));
    let mut options = ExportOptions::openssl();
    options.key_encryption = Some(des3);
    options.cert_encryption = Some(des2);
    variants.push(("3des-2des".into(), options));
    let mut options = ExportOptions::openssl();
    options.key_encryption = None;
    options.cert_encryption = None;
    variants.push(("none".into(), options));
    // KW takes only whole 8-byte semiblocks, which a certificate's or a
    // key bag's DER need not be, and a file under it fails to write, as
    // the oracle's does; KWP takes any.
    for cipher in Pbes2Cipher::ALL
        .into_iter()
        .filter(|cipher| !cipher.name().ends_with("-WRAP"))
    {
        for prf in Pbkdf2Prf::all() {
            let mut pbes2 = EncryptOptions::default();
            pbes2.cipher = cipher;
            pbes2.prf = prf;
            pbes2.iterations = nz(7);
            let mut options = ExportOptions::openssl();
            options.key_encryption = Some(Encryption::Pbes2(pbes2));
            options.cert_encryption = Some(Encryption::Pbes2(pbes2));
            variants.push((format!("pbes2-{cipher}-{prf}"), options));
        }
    }
    let mut options = ExportOptions::openssl();
    options.mac = None;
    variants.push(("nomac".into(), options));
    for digest in MacOptions::digests() {
        for (iterations, salt_len) in [(2048, 16), (1, 8)] {
            let mut options = ExportOptions::openssl();
            options.mac = Some(MacOptions::Hmac {
                digest,
                iterations: nz(iterations),
                salt_len,
            });
            variants.push((format!("mac-{digest:?}-{iterations}"), options));
        }
    }
    for prf in Pbkdf2Prf::all() {
        // PBMAC1 over HMAC-MD5 keys it with 16 bytes, which neither oracle
        // verifies (cli_pkcs12.rs); MD5 stays the PBKDF2 PRF here.
        for hmac in [Pbkdf2Prf::HMAC_SHA256, prf]
            .into_iter()
            .filter(|hmac| hmac.digest() != Algorithm::Md5)
        {
            let mut options = ExportOptions::openssl();
            options.mac = Some(MacOptions::Pbmac1 {
                prf,
                hmac,
                iterations: nz(1000),
                salt_len: 16,
            });
            variants.push((format!("pbmac1-{prf}-{hmac}"), options));
        }
    }
    for (name, options) in variants {
        out.push(Written {
            name,
            export: base(),
            options,
            password: Some(PASSWORD.to_vec()),
        });
    }
    let mut export = base();
    export.ca_certificates = chain().into_iter().map(CaCertificate::from).collect();
    export.name = Some("clé ✓ ключ".into());
    export.ca_names = vec!["intermédiaire".into()];
    export.csp_name = Some(b"Microsoft Enhanced Cryptographic Provider v1.0".to_vec());
    export.local_machine_keyset = true;
    export.key_usage = Some(KeyUsage::Exchange);
    out.push(Written {
        name: "attributes-keyex".into(),
        export,
        options: ExportOptions::openssl(),
        password: Some(PASSWORD.to_vec()),
    });
    let mut export = base();
    export.key_usage = Some(KeyUsage::Signature);
    out.push(Written {
        name: "keysig".into(),
        export,
        options: ExportOptions::openssl(),
        password: Some(PASSWORD.to_vec()),
    });
    let mut export = Export::default();
    export.certificate = Some(certificate.clone());
    export.ca_certificates = chain().into_iter().map(CaCertificate::from).collect();
    export.trusted_key_usage = vec![ObjectIdentifier::from_dotted("2.5.29.37.0")];
    out.push(Written {
        name: "jdktrust".into(),
        export,
        options: ExportOptions::openssl(),
        password: Some(PASSWORD.to_vec()),
    });
    let mut export = Export::default();
    export.key = Some(KeyBag::from_key(&key));
    export.name = Some("key alone".into());
    out.push(Written {
        name: "key-alone".into(),
        export,
        options: ExportOptions::openssl(),
        password: Some(PASSWORD.to_vec()),
    });
    let passwords: [(&str, Option<&[u8]>); 4] = [
        ("empty", Some(b"")),
        ("absent", None),
        ("non-ascii", Some("naïve €𝄞 ключ".as_bytes())),
        ("long", Some(&[b'x'; 300])),
    ];
    #[cfg(unix)]
    let passwords: Vec<(&str, Option<&[u8]>)> =
        passwords.into_iter().chain(non_utf8_passwords()).collect();
    for (name, password) in passwords {
        for (scheme, encryption) in [("aes", Encryption::default()), ("3des", des3)] {
            let mut options = ExportOptions::openssl();
            options.key_encryption = Some(encryption);
            options.cert_encryption = Some(encryption);
            out.push(Written {
                name: format!("password-{name}-{scheme}"),
                export: base(),
                options,
                password: password.map(<[u8]>::to_vec),
            });
        }
    }
    out
}

#[test]
fn the_oracles_read_what_oxi_ssl_writes() {
    let oracles = oracles_or_skip("the_oracles_read_what_oxi_ssl_writes");
    if oracles.is_empty() {
        return;
    }
    let dir = scratch("written");
    let cases = written();
    for case in &cases {
        let password = case.password.as_deref();
        let der = case
            .export
            .to_der(password, &case.options, &mut SystemRng)
            .unwrap_or_else(|err| panic!("{}: {err:?}", case.name));
        let path = dir.join(format!("{}.p12", case.name));
        fs::write(&path, &der).expect("writes");
        let pfx = Pfx::from_der(&der, &Limits::default()).expect("reads back");
        let bags = open(&pfx, password.unwrap_or_default()).expect("decrypts");
        let expected_info = info_lines(&der, password);
        for oracle in &oracles {
            let context = format!("{} {}", oracle.version, case.name);
            let (ok, info, blocks) = oracle_reads(oracle, &path, password);
            assert!(ok, "{context}: {info:?}");
            assert_eq!(info, expected_info, "{context}");
            assert_eq!(blocks.len(), bags.len(), "{context}");
            for (bag, block) in bags.iter().zip(&blocks) {
                assert_eq!(
                    bag.attributes.local_key_id(),
                    block.local_key_id.as_deref(),
                    "{context}"
                );
                assert_eq!(
                    bag.attributes.friendly_name().as_deref().map(as_printed),
                    block.friendly_name,
                    "{context}"
                );
                match &bag.value {
                    BagValue::Cert(cert) => {
                        assert_eq!(cert.x509_der(), Some(&block.der[..]), "{context}")
                    }
                    BagValue::Key(key) => {
                        let mut info = key.info().expect("PrivateKeyInfo");
                        info.attributes = None;
                        assert_eq!(info.to_der().as_slice(), block.der, "{context}");
                    }
                    other => panic!("{context}: {other:?}"),
                }
            }
            if case.name == "attributes-keyex" {
                let key = blocks.last().expect("the key");
                assert_eq!(
                    key.other_attributes,
                    [
                        "Microsoft Local Key set: <No Values>",
                        "Microsoft CSP Name: Microsoft Enhanced Cryptographic Provider v1.0",
                        "X509v3 Key Usage: 10",
                    ],
                    "{context}"
                );
            }
            if case.name == "jdktrust" {
                for block in &blocks {
                    assert_eq!(
                        block.other_attributes,
                        ["Trusted key usage (Oracle): Any Extended Key Usage (2.5.29.37.0)"],
                        "{context}"
                    );
                }
            }
        }
    }
    eprintln!(
        "pkcs12: {} files oxi-ssl wrote, each read by {} oracles as written",
        cases.len(),
        oracles.len()
    );
}

/// A file only `write` can make: every kind of bag, nested.
fn every_bag() -> Vec<SafeContents> {
    let (key, certificate) = fixture_key("ED25519");
    let mut named = Attributes::default();
    named.push_friendly_name("named").expect("a BMP name");
    named.push_local_key_id(&[1, 2, 3]);
    let mut many = Attributes::default();
    let mut writer = Writer::new();
    writer.write(&OctetString::new(b"first"));
    let first = writer.into_vec();
    let mut writer = Writer::new();
    writer.write(&OctetString::new(b"second"));
    let second = writer.into_vec();
    many.push(
        &ObjectIdentifier::from_dotted("1.2.3.4"),
        &[&first, &second],
    )
    .expect("values");
    let crl = read(
        &vectors_dir()
            .join("oracle")
            .join("4.1.1")
            .join("x509-crl")
            .join("crl")
            .join("ED25519")
            .join("v2.crl.der"),
    );
    let mut secret = Writer::new();
    secret.write(&OctetString::new(b"a secret"));
    let bags = vec![
        SafeBag {
            value: BagValue::Key(KeyBag::from_key(&key)),
            attributes: named.clone(),
        },
        SafeBag {
            value: BagValue::Cert(CertBag::x509_certificate(&certificate)),
            attributes: many,
        },
        SafeBag::new(BagValue::Crl(CertBag::x509_crl(&crl))),
        SafeBag::new(BagValue::Secret(SecretBag {
            secret_type: ObjectIdentifier::from_dotted("1.2.840.113549.1.12.10.1.2"),
            value: secret.into_vec().into(),
        })),
        SafeBag::new(BagValue::SafeContents(vec![
            SafeBag::new(BagValue::Cert(CertBag::x509_certificate(&certificate))),
            SafeBag::new(BagValue::SafeContents(vec![SafeBag {
                value: BagValue::Cert(CertBag::x509_certificate(&certificate)),
                attributes: named,
            }])),
        ])),
        SafeBag::new(BagValue::Other(OtherBag {
            bag_id: ObjectIdentifier::from_dotted("1.2.840.113549.1.12.10.1.99"),
            value: first.clone(),
        })),
    ];
    vec![SafeContents {
        encryption: None,
        bags,
    }]
}

#[test]
fn bags_export_never_writes_read_alike() {
    let oracles = oracles_or_skip("bags_export_never_writes_read_alike");
    let dir = scratch("bags");
    let safes = every_bag();
    let mac = MacOptions::default()
        .generate(&mut SystemRng)
        .expect("salt");
    let der = pkcs12::write(&safes, Some(&mac), Some(PASSWORD)).expect("writes");
    let pfx = Pfx::from_der(&der, &Limits::default()).expect("reads");
    let read = pfx.safes().expect("safes")[0]
        .contents(Some(PASSWORD))
        .expect("bags");
    assert_eq!(read.bags, safes[0].bags);
    assert_eq!(
        pkcs12::write(&[read], Some(&mac), Some(PASSWORD)).expect("writes"),
        der
    );
    let path = dir.join("every-bag.p12");
    fs::write(&path, &der).expect("writes");
    for oracle in &oracles {
        let (ok, info, blocks) = oracle_reads(oracle, &path, Some(PASSWORD));
        eprintln!(
            "{}: every bag: exit ok {ok}, -info {info:?}",
            oracle.version
        );
        let labels: Vec<&str> = blocks.iter().map(|block| block.label.as_str()).collect();
        eprintln!("{}: every bag: -nodes prints {labels:?}", oracle.version);
        assert!(ok, "{}: {info:?}", oracle.version);
    }
}

/// `bytes` with the byte at `at` flipped.
fn flipped(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[at] ^= 0x01;
    out
}

/// Where `needle` starts in `haystack`, which holds it once.
fn find(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("present")
}

/// The ciphertext of the file's first encrypted safe, and of its first
/// shrouded key.
fn ciphertexts(der: &[u8], password: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let pfx = Pfx::from_der(der, &Limits::default()).expect("reads");
    let mut safe_ciphertext = Vec::new();
    let mut key_ciphertext = Vec::new();
    for safe in pfx.safes().expect("safes") {
        match safe.content() {
            SafeContent::Encrypted { ciphertext, .. } if safe_ciphertext.is_empty() => {
                safe_ciphertext = ciphertext.clone();
            }
            _ => {
                for bag in safe.contents(Some(password)).expect("bags").bags {
                    if let BagValue::ShroudedKey(key) = bag.value {
                        let info = oxi_ssl::pkcs::EncryptedPrivateKeyInfo::from_der(key.as_der())
                            .expect("EPKI");
                        key_ciphertext = info.encrypted_data.to_vec();
                    }
                }
            }
        }
    }
    (safe_ciphertext, key_ciphertext)
}

#[test]
fn refusals_match_the_oracles() {
    const DES_EDE3_BLOCK: usize = 8;
    let oracles = oracles_or_skip("refusals_match_the_oracles");
    let dir = scratch("refused");
    let (key, certificate) = fixture_key("P-256");
    let mut export = Export::default();
    export.key = Some(KeyBag::from_key(&key));
    export.certificate = Some(certificate);
    let with_mac = export
        .to_der(Some(PASSWORD), &ExportOptions::openssl(), &mut SystemRng)
        .expect("writes");
    let des3 = Encryption::Pkcs12Pbe {
        cipher: Pkcs12PbeCipher::DesEde3Cbc,
        iterations: nz(2048),
    };
    let mut options = ExportOptions::openssl();
    options.mac = None;
    options.key_encryption = Some(des3);
    options.cert_encryption = Some(des3);
    let without_mac = export
        .to_der(Some(PASSWORD), &options, &mut SystemRng)
        .expect("writes");
    let mac = Pfx::from_der(&with_mac, &Limits::default())
        .expect("reads")
        .mac_data()
        .expect("a MAC")
        .clone();
    let mac_at = find(&with_mac, &mac.mac);
    let salt_at = find(&with_mac, &mac.parameters.salt);
    let (safe_ct, key_ct) = ciphertexts(&with_mac, PASSWORD);
    let (plain_safe_ct, plain_key_ct) = ciphertexts(&without_mac, PASSWORD);
    // A flip in CBC's next-to-last block flips the same bit of the padding,
    // which then never pads validly. A flip in the last block garbles the
    // whole block, which now and then still pads validly, and an oracle
    // then reads the file.
    let in_the_padding = |ciphertext: &[u8]| {
        flipped(
            &without_mac,
            find(&without_mac, ciphertext) + ciphertext.len() - 1 - DES_EDE3_BLOCK,
        )
    };
    let last = with_mac.len() - 1;
    let cases: Vec<(&str, Vec<u8>, &[u8], Error)> = vec![
        (
            "wrong password",
            with_mac.clone(),
            b"wrong",
            Error::MacMismatch,
        ),
        (
            "empty password for a file with one",
            with_mac.clone(),
            b"",
            Error::MacMismatch,
        ),
        (
            "MAC changed",
            flipped(&with_mac, mac_at + 5),
            PASSWORD,
            Error::MacMismatch,
        ),
        (
            "MAC's last byte changed",
            flipped(&with_mac, mac_at + mac.mac.len() - 1),
            PASSWORD,
            Error::MacMismatch,
        ),
        (
            "MAC salt changed",
            flipped(&with_mac, salt_at),
            PASSWORD,
            Error::MacMismatch,
        ),
        (
            "MAC iteration count changed",
            flipped(&with_mac, last),
            PASSWORD,
            Error::MacMismatch,
        ),
        (
            "certificate ciphertext changed",
            flipped(&with_mac, find(&with_mac, &safe_ct) + safe_ct.len() / 2),
            PASSWORD,
            Error::MacMismatch,
        ),
        (
            "key ciphertext changed",
            flipped(&with_mac, find(&with_mac, &key_ct) + key_ct.len() - 1),
            PASSWORD,
            Error::MacMismatch,
        ),
        (
            "wrong password, no MAC",
            without_mac.clone(),
            b"wrong",
            Error::DecryptionFailed,
        ),
        (
            "certificate ciphertext changed, no MAC",
            in_the_padding(&plain_safe_ct),
            PASSWORD,
            Error::DecryptionFailed,
        ),
        (
            "key ciphertext changed, no MAC",
            in_the_padding(&plain_key_ct),
            PASSWORD,
            Error::DecryptionFailed,
        ),
        (
            "truncated by one byte",
            with_mac[..last].to_vec(),
            PASSWORD,
            Error::Der(oxi_ssl::asn1::Error::Truncated),
        ),
        (
            "truncated to half",
            with_mac[..with_mac.len() / 2].to_vec(),
            PASSWORD,
            Error::Der(oxi_ssl::asn1::Error::Truncated),
        ),
        (
            "truncated to its header",
            with_mac[..4].to_vec(),
            PASSWORD,
            Error::Der(oxi_ssl::asn1::Error::Truncated),
        ),
    ];
    for (name, der, password, expected) in &cases {
        let ours =
            Pfx::from_der(der, &Limits::default()).and_then(|pfx| open(&pfx, password).map(|_| ()));
        assert_eq!(ours, Err(*expected), "{name}");
        let path = dir.join(format!("{}.p12", name.replace([' ', ',', '\''], "-")));
        fs::write(&path, der).expect("writes");
        for oracle in &oracles {
            let out = run(
                oracle,
                &[
                    "pkcs12".into(),
                    "-in".into(),
                    path.clone().into(),
                    "-nodes".into(),
                    "-passin".into(),
                    pass_arg(Some(password)),
                ],
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success(),
                "{} {name}: the oracle read it",
                oracle.version
            );
            eprintln!(
                "refused | {name} | {expected:?} | {} | {}",
                oracle.version.split_whitespace().nth(1).unwrap_or_default(),
                stderr
                    .lines()
                    .find(|line| !line.starts_with("Warning"))
                    .unwrap_or_default()
            );
        }
    }
}

#[test]
fn what_the_oracles_read_past_is_read_alike() {
    let oracles = oracles_or_skip("what_the_oracles_read_past_is_read_alike");
    let dir = scratch("read-past");
    let (key, certificate) = fixture_key("ED25519");
    let mut export = Export::default();
    export.key = Some(KeyBag::from_key(&key));
    export.certificate = Some(certificate);
    let der = export
        .to_der(Some(PASSWORD), &ExportOptions::openssl(), &mut SystemRng)
        .expect("writes");
    assert_eq!(&der[4..7], [0x02, 0x01, 0x03], "version 3 where expected");
    let mut trailing = der.clone();
    trailing.extend_from_slice(b"\x00 trailing bytes");
    let mut cases = vec![("trailing bytes", trailing)];
    for version in [0u8, 4, 0x7f] {
        let mut changed = der.clone();
        changed[6] = version;
        cases.push(("another version", changed));
    }
    for (name, der) in &cases {
        let pfx = Pfx::from_der(der, &Limits::default()).expect(name);
        assert_eq!(pfx.decrypt_all(PASSWORD).expect(name).1.len(), 2, "{name}");
        let path = dir.join(format!("{}-{}.p12", name.replace(' ', "-"), der[6]));
        fs::write(&path, der).expect("writes");
        for oracle in &oracles {
            let (ok, info, blocks) = oracle_reads(oracle, &path, Some(PASSWORD));
            assert!(
                ok && blocks.len() == 2,
                "{} {name}: {info:?}",
                oracle.version
            );
        }
    }
}

/// `der` re-encoded as BER, as Java and Windows write PKCS #12 files: every
/// constructed element with an indefinite length, and every OCTET STRING
/// and `[0] IMPLICIT OCTET STRING` of more than 8 bytes cut into segments
/// of 8. An OCTET STRING that holds one SEQUENCE is first re-encoded inside
/// too, `octet_depth` levels deep, which a MAC over it rules out.
fn to_ber(der: &[u8], octet_depth: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut reader = oxi_ssl::asn1::Reader::new(der);
    while !reader.is_empty() {
        let element = reader.read_element().expect("DER");
        let tag = element.tag();
        let contents = element.contents();
        let number = u8::try_from(tag.number()).expect("a low tag number");
        let class = match tag.class() {
            oxi_ssl::asn1::Class::Universal => 0x00,
            oxi_ssl::asn1::Class::Application => 0x40,
            oxi_ssl::asn1::Class::ContextSpecific => 0x80,
            oxi_ssl::asn1::Class::Private => 0xc0,
        };
        let octets =
            tag == oxi_ssl::asn1::Tag::OCTET_STRING || tag == oxi_ssl::asn1::Tag::context(0);
        if tag.is_constructed() {
            out.extend_from_slice(&[class | 0x20 | number, 0x80]);
            out.extend_from_slice(&to_ber(contents, octet_depth));
            out.extend_from_slice(&[0, 0]);
        } else if octets && contents.len() > 8 {
            let inner = if octet_depth > 0
                && contents.first() == Some(&0x30)
                && oxi_ssl::asn1::Reader::new(contents).read_sequence().is_ok()
            {
                to_ber(contents, octet_depth - 1)
            } else {
                contents.to_vec()
            };
            out.extend_from_slice(&[class | 0x20 | number, 0x80]);
            for segment in inner.chunks(8) {
                out.extend_from_slice(&[0x04, segment.len() as u8]);
                out.extend_from_slice(segment);
            }
            out.extend_from_slice(&[0, 0]);
        } else {
            let mut writer = Writer::new();
            writer.element(tag, contents);
            out.extend_from_slice(&writer.into_vec());
        }
    }
    out
}

#[test]
fn ber_reads_as_its_der() {
    let oracles = oracles_or_skip("ber_reads_as_its_der");
    let dir = scratch("ber");
    let (key, certificate) = fixture_key("ML-DSA-44");
    let mut export = Export::default();
    export.key = Some(KeyBag::from_key(&key));
    export.certificate = Some(certificate);
    export.ca_certificates = chain().into_iter().map(CaCertificate::from).collect();
    export.name = Some("BER".into());
    let des3 = Encryption::Pkcs12Pbe {
        cipher: Pkcs12PbeCipher::DesEde3Cbc,
        iterations: nz(2048),
    };
    let mut clear = ExportOptions::openssl();
    clear.mac = None;
    clear.key_encryption = None;
    clear.cert_encryption = None;
    let mut no_mac = ExportOptions::openssl();
    no_mac.mac = None;
    no_mac.cert_encryption = Some(des3);
    let cases = [
        ("outer", ExportOptions::openssl(), 0),
        ("in-the-clear", clear, 2),
        ("encrypted-no-mac", no_mac, 1),
    ];
    for (name, options, depth) in cases {
        let der = export
            .to_der(Some(PASSWORD), &options, &mut SystemRng)
            .expect("writes");
        let ber = to_ber(&der, depth);
        assert_ne!(ber, der, "{name}");
        let expected = Pfx::from_der(&der, &Limits::default())
            .and_then(|pfx| open(&pfx, PASSWORD))
            .expect("DER reads");
        let read = Pfx::from_der(&ber, &Limits::default())
            .and_then(|pfx| open(&pfx, PASSWORD))
            .unwrap_or_else(|err| panic!("{name}: {err:?}"));
        assert_eq!(read, expected, "{name}");
        let path = dir.join(format!("{name}.p12"));
        fs::write(&path, &ber).expect("writes");
        for oracle in &oracles {
            let (ok, info, blocks) = oracle_reads(oracle, &path, Some(PASSWORD));
            assert!(ok, "{} {name}: {info:?}", oracle.version);
            let ders: Vec<&[u8]> = blocks.iter().map(|block| block.der.as_slice()).collect();
            let ours: Vec<Vec<u8>> = read
                .iter()
                .map(|bag| match &bag.value {
                    BagValue::Cert(cert) => cert.x509_der().expect("X.509").to_vec(),
                    BagValue::Key(key) => key.as_der().to_vec(),
                    other => panic!("{other:?}"),
                })
                .collect();
            assert_eq!(ders, ours, "{} {name}", oracle.version);
        }
        eprintln!(
            "pkcs12 BER {name}: {} bytes of BER for {} of DER read alike",
            ber.len(),
            der.len()
        );
    }
}

/// A file written under the legacy form of a password outside ASCII, its
/// bytes read as ISO 8859-1 (what OpenSSL before 1.1.0 wrote), opens with
/// the password itself: oxi-ssl resolves to the legacy form, and both
/// oracles warn "using broken algorithm" and read it.
#[test]
fn the_legacy_password_form_opens_alike() {
    let oracles = oracles_or_skip("the_legacy_password_form_opens_alike");
    let dir = scratch("legacy-password");
    let password = "naïve €𝄞".as_bytes();
    let legacy: Vec<u8> = password
        .iter()
        .map(|&byte| char::from(byte))
        .collect::<String>()
        .into_bytes();
    let (key, certificate) = fixture_key("X25519");
    let mut export = Export::default();
    export.key = Some(KeyBag::from_key(&key));
    export.certificate = Some(certificate);
    let des3 = Encryption::Pkcs12Pbe {
        cipher: Pkcs12PbeCipher::DesEde3Cbc,
        iterations: nz(2048),
    };
    for (name, encryption) in [("aes", Encryption::default()), ("3des", des3)] {
        let mut options = ExportOptions::openssl();
        options.key_encryption = Some(encryption);
        options.cert_encryption = Some(encryption);
        let der = export
            .to_der(Some(&legacy), &options, &mut SystemRng)
            .expect("writes");
        let pfx = Pfx::from_der(&der, &Limits::default()).expect("reads");
        let (resolved, bags) = pfx.decrypt_all(password).expect("opens");
        assert!(resolved.is_legacy(), "{name}");
        assert_eq!(resolved.password(), Some(&legacy[..]), "{name}");
        assert_eq!(bags.len(), 2, "{name}");
        let path = dir.join(format!("{name}.p12"));
        fs::write(&path, &der).expect("writes");
        for oracle in &oracles {
            let (ok, info, blocks) = oracle_reads(oracle, &path, Some(password));
            assert!(
                ok && blocks.len() == 2,
                "{} {name}: {info:?}",
                oracle.version
            );
            assert!(
                info.iter()
                    .any(|line| line == "Warning: using broken algorithm"),
                "{info:?}"
            );
        }
    }
}

/// PBMAC1 with a key length OpenSSL 4.1 refuses, below 20 or above 64
/// bytes, is refused by oxi-ssl too; 20 and 64 read in both. The writer
/// derives no key past 64 bytes, so the file of 65 is the file of 64 with
/// its key length edited.
#[test]
fn pbmac1_key_lengths_match_the_oracles() {
    use oxi_ssl::pkcs::pkcs12::{MacParameters, Pbmac1Parameters};
    let oracles = oracles_or_skip("pbmac1_key_lengths_match_the_oracles");
    let dir = scratch("pbmac1-key-length");
    let (key, _) = fixture_key("ED25519");
    let safes = [SafeContents {
        encryption: None,
        bags: vec![SafeBag::new(BagValue::Key(KeyBag::from_key(&key)))],
    }];
    let mac = |key_len| MacParameters {
        algorithm: MacAlgorithm::Pbmac1(Pbmac1Parameters {
            salt: vec![7; 16],
            iterations: nz(2048),
            key_len,
            prf: Pbkdf2Prf::HMAC_SHA256,
            hmac: Pbkdf2Prf::HMAC_SHA256,
        }),
        salt: vec![7; 16],
        iterations: nz(2048),
    };
    assert_eq!(
        pkcs12::write(&safes, Some(&mac(65)), Some(PASSWORD)),
        Err(Error::InvalidParameters)
    );
    for key_len in [16, 19, 20, 64, 65] {
        let der = if key_len == 65 {
            let der = pkcs12::write(&safes, Some(&mac(64)), Some(PASSWORD)).expect("writes");
            // The PBKDF2 parameters' iteration count, 2048, then the key
            // length, 64.
            let field = [0x02, 0x02, 0x08, 0x00, 0x02, 0x01, 0x40];
            let at = der
                .windows(field.len())
                .position(|window| window == field)
                .expect("the key length");
            let mut edited = der.clone();
            edited[at + field.len() - 1] = 0x41;
            edited
        } else {
            pkcs12::write(&safes, Some(&mac(key_len)), Some(PASSWORD)).expect("writes")
        };
        let ours = Pfx::from_der(&der, &Limits::default())
            .and_then(|pfx| pfx.decrypt_all(PASSWORD).map(|_| ()));
        let readable = (20..=64).contains(&key_len);
        assert_eq!(ours.is_ok(), readable, "{key_len}: {ours:?}");
        if !readable {
            assert_eq!(ours, Err(Error::InvalidParameters), "{key_len}");
        }
        let path = dir.join(format!("{key_len}.p12"));
        fs::write(&path, &der).expect("writes");
        for oracle in &oracles {
            let (ok, info, _) = oracle_reads(oracle, &path, Some(PASSWORD));
            assert_eq!(ok, readable, "{} {key_len}: {info:?}", oracle.version);
        }
    }
}

/// The time to read and to write 4.1.1's default file (three derivations of
/// 2,048 iterations each), next to `openssl pkcs12` reading it and to
/// `openssl version`, which is the process's own start-up; the minimum of
/// 20 runs each (`pkcs12_oracle -- --ignored --nocapture`, on an idle core).
#[test]
#[ignore = "a measurement"]
fn speed_next_to_the_oracle() {
    use std::time::{Duration, Instant};
    let dir = fixtures("4.1.1");
    let path = dir.join("files").join("default.p12");
    let der = read(&path);
    let password = read(&dir.join("passphrase.txt"));
    let fastest = |f: &mut dyn FnMut()| {
        (0..20)
            .map(|_| {
                let start = Instant::now();
                f();
                start.elapsed()
            })
            .min()
            .unwrap_or(Duration::MAX)
    };
    let read_time = fastest(&mut || {
        let pfx = Pfx::from_der(&der, &Limits::default()).expect("reads");
        std::hint::black_box(pfx.decrypt_all(&password).expect("decrypts"));
    });
    let (key, certificate) = fixture_key("P-256");
    let mut export = Export::default();
    export.key = Some(KeyBag::from_key(&key));
    export.certificate = Some(certificate);
    let write_time = fastest(&mut || {
        std::hint::black_box(
            export
                .to_der(Some(&password), &ExportOptions::openssl(), &mut SystemRng)
                .expect("writes"),
        );
    });
    eprintln!("oxi-ssl: read {read_time:?}, write {write_time:?}");
    for oracle in oracles_or_skip("speed_next_to_the_oracle") {
        let pkcs12 = fastest(&mut || {
            let out = run(
                &oracle,
                &[
                    "pkcs12".into(),
                    "-in".into(),
                    path.clone().into(),
                    "-noout".into(),
                    "-passin".into(),
                    pass_arg(Some(&password)),
                ],
            );
            assert!(out.status.success());
        });
        let version = fastest(&mut || {
            run(&oracle, &["version".into()]);
        });
        eprintln!(
            "{}: pkcs12 -noout {pkcs12:?}, version {version:?}",
            oracle.version
        );
    }
}

/// Runs `openssl ARGS` on a terminal that `script` gives it, answering each
/// password prompt in turn as it appears, and returns whether it succeeded
/// and what it printed. `-twopass` reads its passwords from the terminal
/// only. `None` when `script` is not installed or is not util-linux's,
/// which only Linux has.
fn run_on_a_terminal(oracle: &Oracle, args: &[String], answers: &[&str]) -> Option<(bool, String)> {
    use std::io::{Read, Write};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    if !cfg!(target_os = "linux") {
        return None;
    }
    let command = std::iter::once(oracle.path.display().to_string())
        .chain(args.iter().cloned())
        .collect::<Vec<_>>()
        .join(" ");
    let mut child = std::process::Command::new("script")
        .args(["-q", "-e", "-c", &command, "/dev/null"])
        .env("OPENSSL_CONF", "/dev/null")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take().expect("piped");
    let (send, receive) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        while let Ok(read) = stdout.read(&mut chunk) {
            if read == 0 || send.send(chunk[..read].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut stdin = child.stdin.take().expect("piped");
    let mut seen = String::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    for (index, answer) in answers.iter().enumerate() {
        while seen.matches("Password:").count() <= index {
            let left = deadline.saturating_duration_since(Instant::now());
            let chunk = receive.recv_timeout(left).expect("the prompt in time");
            seen.push_str(&String::from_utf8_lossy(&chunk));
        }
        stdin
            .write_all(format!("{answer}\n").as_bytes())
            .expect("answers");
    }
    drop(stdin);
    while let Ok(chunk) = receive.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        seen.push_str(&String::from_utf8_lossy(&chunk));
    }
    let status = child.wait_in_time().expect("exits");
    let _ = reader.join();
    Some((status.success(), seen.replace('\r', "")))
}

/// A file whose MAC and contents are under two passwords, as `-twopass`
/// writes it, reads alike: both oracles read one oxi-ssl writes, and
/// oxi-ssl reads one each oracle writes, checking the MAC with the one and
/// decrypting with the other.
#[test]
fn two_passwords_read_alike() {
    let oracles = oracles_or_skip("two_passwords_read_alike");
    let dir = scratch("twopass");
    let (mac_password, password) = ("the MAC password", "the encryption password");
    let (key, certificate) = fixture_key("ML-KEM-768");
    let mut export = Export::default();
    export.key = Some(KeyBag::from_key(&key));
    export.certificate = Some(certificate);
    let ours = export
        .to_der_twopass(
            Some(mac_password.as_bytes()),
            Some(password.as_bytes()),
            &ExportOptions::openssl(),
            &mut SystemRng,
        )
        .expect("writes");
    let pfx = Pfx::from_der(&ours, &Limits::default()).expect("reads");
    assert_eq!(
        pfx.decrypt_all(password.as_bytes()).err(),
        Some(Error::MacMismatch)
    );
    pfx.verify_mac(Some(mac_password.as_bytes()))
        .expect("the MAC password");
    assert_eq!(
        pfx.decrypt_with(Some(password.as_bytes()))
            .expect("decrypts")
            .len(),
        2
    );
    let path = dir.join("ours.p12");
    fs::write(&path, &ours).expect("writes");
    let key_dir = fixtures("4.1.1").join("keys").join("ML-KEM-768");
    for oracle in &oracles {
        let reading = [
            "pkcs12",
            "-in",
            &path.display().to_string(),
            "-twopass",
            "-nodes",
        ]
        .map(String::from);
        let Some((ok, printed)) = run_on_a_terminal(oracle, &reading, &[mac_password, password])
        else {
            eprintln!("SKIP two_passwords_read_alike: no script(1)");
            return;
        };
        assert!(
            ok && printed.matches("-----BEGIN").count() == 2,
            "{}: {printed}",
            oracle.version
        );
        let theirs = dir.join(format!("theirs-{}.p12", oracle.release.0));
        let export = [
            "pkcs12".to_string(),
            "-export".into(),
            "-twopass".into(),
            "-in".into(),
            key_dir.join("cert.pem").display().to_string(),
            "-inkey".into(),
            key_dir.join("key.pem").display().to_string(),
            "-out".into(),
            theirs.display().to_string(),
        ];
        let answers = [mac_password, mac_password, password, password];
        let (ok, printed) = run_on_a_terminal(oracle, &export, &answers).expect("script");
        assert!(ok, "{}: {printed}", oracle.version);
        let pfx = Pfx::from_der(&read(&theirs), &Limits::default()).expect("reads");
        pfx.verify_mac(Some(mac_password.as_bytes()))
            .expect("the MAC password");
        assert_eq!(
            pfx.verify_mac(Some(password.as_bytes())),
            Err(Error::MacMismatch)
        );
        let bags = pfx
            .decrypt_with(Some(password.as_bytes()))
            .expect("decrypts");
        assert_eq!(bags.len(), 2, "{}", oracle.version);
    }
}
