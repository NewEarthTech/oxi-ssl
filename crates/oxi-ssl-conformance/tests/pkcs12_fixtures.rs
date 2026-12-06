//! PKCS #12 files against the ones OpenSSL 4.1.1 and 3.5.10 wrote with
//! `pkcs12 -export` (`scripts/pkcs12-fixtures.sh`).
//!
//! Every file the oracles read is read here: each key and certificate, in
//! the oracle's order, is the one `pkcs12 -nodes` printed from it, with the
//! same `localKeyID` and `friendlyName`; each key reads as a key of its
//! algorithm whose public key is the certificate's. Every one of them is
//! then written again from what was read, with its own salts, IVs, and
//! iteration counts ([`pkcs12::write`], the deterministic writer), and the
//! bytes equal the oracle's. The files oxi-ssl refuses are refused with
//! the error their `cases.tsv` line names.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use oxi_ssl::pkcs::pkcs12::{
    self, BagValue, Error, Limits, Pfx, SafeBag, SafeContents, ShroudedKeyBag,
};
use oxi_ssl::pkcs::{DecodeOptions, PrivateKey};
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::Certificate;
use oxi_ssl_conformance::hex;
use oxi_ssl_conformance::kat::vectors_dir;

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

fn root(version: &str) -> PathBuf {
    vectors_dir().join("oracle").join(version).join("pkcs12")
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// One line of `cases.tsv`.
struct Case {
    file: String,
    password: Vec<u8>,
    expect: String,
}

fn cases(version: &str) -> Vec<Case> {
    let text = String::from_utf8(read(&root(version).join("cases.tsv"))).expect("UTF-8");
    text.lines()
        .skip(1)
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            Case {
                file: fields[0].to_string(),
                password: hex(fields[1]).expect("hex password"),
                expect: fields[2].to_string(),
            }
        })
        .collect()
}

/// One bag as `pkcs12 -nodes` printed it.
#[derive(Debug)]
struct Printed {
    local_key_id: Option<Vec<u8>>,
    friendly_name: Option<Vec<u8>>,
    label: String,
    der: Vec<u8>,
}

/// The bags of a `-nodes` printout, in order: each "Bag Attributes" block,
/// its `localKeyID` and `friendlyName` lines, and the PEM block after it.
fn printed(text: &[u8]) -> Vec<Printed> {
    let mut out = Vec::new();
    let mut current: Option<Printed> = None;
    let mut pem = Vec::new();
    for line in text.split(|&byte| byte == b'\n') {
        if line.starts_with(b"Bag Attributes") {
            current = Some(Printed {
                local_key_id: None,
                friendly_name: None,
                label: String::new(),
                der: Vec::new(),
            });
        } else if let Some(value) = line.strip_prefix(b"    localKeyID: ") {
            let text = String::from_utf8_lossy(value).replace(' ', "");
            current.as_mut().expect("a bag").local_key_id = hex(&text);
        } else if let Some(value) = line.strip_prefix(b"    friendlyName: ") {
            current.as_mut().expect("a bag").friendly_name = Some(value.to_vec());
        } else if line.starts_with(b"-----BEGIN ") {
            pem = line.to_vec();
            pem.push(b'\n');
        } else if line.starts_with(b"-----END ") {
            pem.extend_from_slice(line);
            pem.push(b'\n');
            let block = oxi_ssl::pem::decode(&pem).expect("PEM");
            let mut bag = current.take().expect("a bag before its PEM");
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

/// A friendly name as the oracle prints it: the low byte of each UTF-16
/// code unit of the BMPString.
fn as_printed(name: &str) -> Vec<u8> {
    name.encode_utf16().map(|unit| unit as u8).collect()
}

fn read_ok(version: &str, case: &Case) {
    let path = root(version).join(&case.file);
    let der = read(&path);
    let pfx = Pfx::from_der(&der, &Limits::default())
        .unwrap_or_else(|err| panic!("{}: {err:?}", path.display()));
    let (resolved, bags) = pfx
        .decrypt_all(&case.password)
        .unwrap_or_else(|err| panic!("{}: {err:?}", path.display()));
    assert!(!resolved.is_legacy(), "{}", path.display());
    let expected = printed(&read(&path.with_extension("p12.nodes.pem")));
    assert_eq!(bags.len(), expected.len(), "{}: bag count", path.display());
    let mut certificates = Vec::new();
    let mut keys = Vec::new();
    for (bag, printed) in bags.iter().zip(&expected) {
        let context = format!("{}, {} bag", path.display(), printed.label);
        assert_eq!(
            bag.attributes.local_key_id(),
            printed.local_key_id.as_deref(),
            "{context}: localKeyID"
        );
        assert_eq!(
            bag.attributes.friendly_name().as_deref().map(as_printed),
            printed.friendly_name,
            "{context}: friendlyName"
        );
        match &bag.value {
            BagValue::Cert(cert) => {
                assert_eq!(printed.label, "CERTIFICATE", "{context}");
                let der = cert.x509_der().expect("an X.509 certificate");
                assert_eq!(der, printed.der, "{context}");
                certificates.push(Certificate::from_der(der).expect("parses"));
            }
            BagValue::Key(key) => {
                assert_eq!(printed.label, "PRIVATE KEY", "{context}");
                let read = key
                    .private_key_with(&DecodeOptions::default(), &mut SystemRng)
                    .unwrap_or_else(|err| panic!("{context}: {err:?}"));
                // The oracle prints the key as it encodes it, without the
                // PKCS #8 attributes `-keyex` and `-keysig` add.
                let mut info = key.info().expect("PrivateKeyInfo");
                info.attributes = None;
                assert_eq!(info.to_der().as_slice(), printed.der, "{context}");
                assert_eq!(
                    read.to_der().as_slice(),
                    printed.der,
                    "{context}: re-encoded"
                );
                keys.push((read, bag.attributes.local_key_id().map(<[u8]>::to_vec)));
            }
            other => panic!("{context}: unexpected {other:?}"),
        }
    }
    // A key's certificate, the one with its localKeyID, holds its public key.
    for (key, id) in &keys {
        let Some(id) = id else { continue };
        let certificate = bags
            .iter()
            .filter(|bag| matches!(bag.value, BagValue::Cert(_)))
            .zip(&certificates)
            .find(|(bag, _)| bag.attributes.local_key_id() == Some(id))
            .map(|(_, certificate)| certificate)
            .expect("the key's certificate");
        assert_eq!(
            certificate.subject_public_key_info(),
            key.public_key().to_der(),
            "{}: the key's certificate",
            path.display()
        );
    }
}

/// Writes the file again from what it holds, with its own parameters, and
/// returns the bytes: every safe re-encrypted with its scheme, every
/// shrouded key with its own, and the MAC with its salt.
fn rewrite(der: &[u8], password: &[u8]) -> Vec<u8> {
    let pfx = Pfx::from_der(der, &Limits::default()).expect("reads");
    let resolved = pfx.resolve_password(password).expect("resolves");
    let password = resolved.password();
    let safes: Vec<SafeContents> = pfx
        .safes()
        .expect("safes")
        .iter()
        .map(|safe| {
            let mut contents = safe.contents(password).expect("decrypts");
            contents.bags = contents
                .bags
                .into_iter()
                .map(|bag| reshroud(&pfx, bag, password))
                .collect();
            contents
        })
        .collect();
    let mac = pfx.mac_data().map(|mac| &mac.parameters);
    pkcs12::write(&safes, mac, password).expect("writes")
}

/// A shrouded key decrypted and encrypted again with its own scheme, which
/// must give back its bytes.
fn reshroud(pfx: &Pfx, bag: SafeBag, password: Option<&[u8]>) -> SafeBag {
    let BagValue::ShroudedKey(shrouded) = &bag.value else {
        return bag;
    };
    let key = pfx.decrypt_key(shrouded, password).expect("decrypts");
    let again = ShroudedKeyBag::encrypt(&key, password, &shrouded.scheme().expect("scheme"))
        .expect("encrypts");
    assert_eq!(again.as_der(), shrouded.as_der(), "the shrouded key");
    SafeBag {
        value: BagValue::ShroudedKey(again),
        attributes: bag.attributes,
    }
}

#[test]
fn every_fixture_reads_as_the_oracle_read_it() {
    for version in VERSIONS {
        let (mut read_count, mut refused) = (0, 0);
        for case in cases(version) {
            let path = root(version).join(&case.file);
            let der = read(&path);
            match case.expect.as_str() {
                "ok" => {
                    read_ok(version, &case);
                    read_count += 1;
                }
                expect => {
                    let error = Pfx::from_der(&der, &Limits::default())
                        .and_then(|pfx| pfx.decrypt_all(&case.password).map(|_| ()))
                        .expect_err(&case.file);
                    let refused_as_named = match expect {
                        "unsupported-mac" => error == Error::UnsupportedMac,
                        "unsupported-encryption" => error == Error::UnsupportedEncryption,
                        legacy => matches!(
                            error,
                            Error::LegacyAlgorithm(name) if Some(name) == legacy.strip_prefix("legacy:")
                        ),
                    };
                    assert!(
                        refused_as_named,
                        "{}: {error:?}, not {expect}",
                        path.display()
                    );
                    refused += 1;
                }
            }
        }
        eprintln!(
            "pkcs12 fixtures {version}: {read_count} read as the oracle read them, {refused} refused"
        );
        assert!(
            read_count >= 70 && refused >= 13,
            "{version}: {read_count} read, {refused} refused"
        );
    }
}

#[test]
fn every_fixture_writes_back_byte_for_byte() {
    for version in VERSIONS {
        let mut count = 0;
        for case in cases(version).iter().filter(|case| case.expect == "ok") {
            let path = root(version).join(&case.file);
            let der = read(&path);
            assert!(rewrite(&der, &case.password) == der, "{}", path.display());
            count += 1;
        }
        eprintln!("pkcs12 fixtures {version}: {count} written back byte for byte");
        assert!(count >= 70);
    }
}

/// RFC 9579, appendix A: the three files that must read do, under the
/// password "1234", and the three that must not are refused, by their MAC
/// (a changed iteration count, a changed salt) and by PBMAC1 parameters
/// without a key length.
#[test]
fn rfc_9579_vectors() {
    let dir = vectors_dir().join("rfc9579");
    for n in 1..=6 {
        let der = read(&dir.join(format!("A.{n}.p12")));
        let result = Pfx::from_der(&der, &Limits::default())
            .and_then(|pfx| pfx.decrypt_all(b"1234").map(|(_, bags)| bags.len()));
        match n {
            1..=3 => assert_eq!(result, Ok(2), "A.{n}"),
            4 | 5 => assert_eq!(result, Err(Error::MacMismatch), "A.{n}"),
            _ => assert_eq!(result, Err(Error::InvalidParameters), "A.{n}"),
        }
    }
}

/// What `Export` writes with `ExportOptions::openssl()` has the parameters
/// 4.1.1's `pkcs12 -export` gives its files: an HMAC-SHA-256 MAC over 2,048
/// iterations with a 16-byte salt, and PBES2 with AES-256-CBC, HMAC-SHA-256,
/// 2,048 iterations, and a 16-byte salt for certificates and key alike;
/// `-descert` draws an 8-byte salt, and `-pbmac1_pbkdf2` a 16-byte salt for
/// a 32-byte HMAC-SHA-256 key that the MacData repeats. The key and its
/// certificate carry the same localKeyID as 4.1.1's, the SHA-1 of the
/// certificate's DER.
#[test]
fn export_defaults_are_4_1_1s() {
    use oxi_ssl::pkcs::Pbkdf2Prf;
    use oxi_ssl::pkcs::pkcs12::{
        Encryption, EncryptionScheme, Export, ExportOptions, KeyBag, MacAlgorithm, MacOptions,
        Pkcs12PbeCipher,
    };

    /// The MAC parameters and every scheme of a file, salts and IVs
    /// replaced by their lengths, and every bag's localKeyID.
    fn shape(der: &[u8], password: &[u8]) -> (String, Vec<String>, Vec<Option<Vec<u8>>>) {
        let pfx = Pfx::from_der(der, &Limits::default()).expect("reads");
        let mac = pfx.mac_data().expect("a MAC");
        let mac_shape = match &mac.parameters.algorithm {
            MacAlgorithm::Hmac(digest) => format!(
                "HMAC {digest:?} {} salt {}",
                mac.parameters.iterations,
                mac.parameters.salt.len()
            ),
            MacAlgorithm::Pbmac1(parameters) => format!(
                "PBMAC1 {} {} key {} salt {} {} macdata salt {} {}",
                parameters.prf,
                parameters.hmac,
                parameters.key_len,
                parameters.salt.len(),
                parameters.iterations,
                parameters.salt == mac.parameters.salt,
                parameters.iterations == mac.parameters.iterations
            ),
            other => format!("{other:?}"),
        };
        let mut schemes = Vec::new();
        let mut ids = Vec::new();
        let scheme_shape = |scheme: EncryptionScheme| match scheme {
            EncryptionScheme::Pbes2(p) => {
                format!(
                    "PBES2 {} {} {} salt {}",
                    p.cipher,
                    p.prf,
                    p.iterations,
                    p.salt.len()
                )
            }
            EncryptionScheme::Pkcs12Pbe(p) => {
                format!("{} {} salt {}", p.cipher, p.iterations, p.salt.len())
            }
            other => format!("{other:?}"),
        };
        for safe in pfx.safes().expect("safes") {
            if let Some(scheme) = safe.encryption() {
                schemes.push(scheme_shape(scheme.expect("a scheme")));
            }
            for bag in safe.contents(Some(password)).expect("decrypts").bags {
                ids.push(bag.attributes.local_key_id().map(<[u8]>::to_vec));
                if let BagValue::ShroudedKey(key) = bag.value {
                    schemes.push(scheme_shape(key.scheme().expect("a scheme")));
                }
            }
        }
        (mac_shape, schemes, ids)
    }

    let dir = root("4.1.1");
    let password = read(&dir.join("passphrase.txt"));
    let key = PrivateKey::from_pem(&read(&dir.join("keys/P-256/key.pem"))).expect("key");
    let certificate = oxi_ssl::pem::decode(&read(&dir.join("keys/P-256/cert.pem")))
        .expect("PEM")
        .contents()
        .to_vec();
    let mut export = Export::default();
    export.key = Some(KeyBag::from_key(&key));
    export.certificate = Some(certificate);
    let defaults = ExportOptions::openssl();
    let mut descert = defaults;
    descert.cert_encryption = Some(Encryption::Pkcs12Pbe {
        cipher: Pkcs12PbeCipher::DesEde3Cbc,
        iterations: std::num::NonZeroU32::new(2048).expect("nonzero"),
    });
    let mut pbmac1 = defaults;
    pbmac1.mac = Some(MacOptions::Pbmac1 {
        prf: Pbkdf2Prf::HMAC_SHA256,
        hmac: Pbkdf2Prf::HMAC_SHA256,
        iterations: std::num::NonZeroU32::new(2048).expect("nonzero"),
        salt_len: 16,
    });
    for (file, options) in [
        ("default", defaults),
        ("descert", descert),
        ("pbmac1-sha256", pbmac1),
    ] {
        let ours = export
            .to_der(Some(&password), &options, &mut SystemRng)
            .expect("writes");
        let theirs = read(&dir.join(format!("files/{file}.p12")));
        assert_eq!(shape(&ours, &password), shape(&theirs, &password), "{file}");
    }
}
