//! Every certificate under `oracle/<version>/x509/`, from both oracle
//! versions, read by oxi-ssl, written back byte for byte, and checked
//! against its issuer.
//!
//! For each certificate the test reads the file (PEM or DER), checks that
//! the DER and PEM oxi-ssl writes are the file's bytes, rebuilds the whole
//! TBSCertificate from the typed fields and compares it with the bytes read,
//! re-encodes every extension through its typed view, checks the
//! subjectKeyIdentifier against SHA-1 of the key and the
//! authorityKeyIdentifier against the issuer's, and verifies the signature
//! with the issuer's key. A certificate whose signature verifies is changed
//! in its last signature byte and its last TBSCertificate byte, and neither
//! change verifies. RSA certificates read and write back, and refuse to
//! verify with `UnsupportedKey` until oxi-ssl reads RSA keys.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use oxi_ssl::asn1::{BitString, OctetString, Reader, Tag, Writer};
use oxi_ssl::hash::{Algorithm as Digest, Hasher};
use oxi_ssl::pkcs::PublicKey;
use oxi_ssl::x509::{
    AuthorityInfoAccess, AuthorityKeyIdentifier, BasicConstraints, Certificate,
    CertificatePolicies, Error, ExtendedKeyUsage, Extension, ExtensionValue, IssuerAltName,
    KeyUsage, Name, NameConstraints, SubjectAltName, SubjectKeyIdentifier, Time, Version,
};
use oxi_ssl_conformance::kat::vectors_dir;

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

/// Signature algorithms of `self/`, by file name, and the registry name of
/// each.
fn self_signed() -> Vec<(String, &'static str)> {
    let mut names: Vec<(String, &'static str)> = vec![
        ("ML-DSA-44".into(), "ML-DSA-44"),
        ("ML-DSA-65".into(), "ML-DSA-65"),
        ("ML-DSA-87".into(), "ML-DSA-87"),
    ];
    for (set, name) in [
        ("SHA2-128s", "SLH-DSA-SHA2-128s"),
        ("SHA2-128f", "SLH-DSA-SHA2-128f"),
        ("SHA2-192s", "SLH-DSA-SHA2-192s"),
        ("SHA2-192f", "SLH-DSA-SHA2-192f"),
        ("SHA2-256s", "SLH-DSA-SHA2-256s"),
        ("SHA2-256f", "SLH-DSA-SHA2-256f"),
        ("SHAKE-128s", "SLH-DSA-SHAKE-128s"),
        ("SHAKE-128f", "SLH-DSA-SHAKE-128f"),
        ("SHAKE-192s", "SLH-DSA-SHAKE-192s"),
        ("SHAKE-192f", "SLH-DSA-SHAKE-192f"),
        ("SHAKE-256s", "SLH-DSA-SHAKE-256s"),
        ("SHAKE-256f", "SLH-DSA-SHAKE-256f"),
    ] {
        names.push((format!("SLH-DSA-{set}"), name));
    }
    names.push(("ED25519".into(), "ED25519"));
    names.push(("ED448".into(), "ED448"));
    for curve in ["P-256", "P-384", "P-521"] {
        for (digest, name) in [
            ("SHA224", "ecdsa-with-SHA224"),
            ("SHA256", "ecdsa-with-SHA256"),
            ("SHA384", "ecdsa-with-SHA384"),
            ("SHA512", "ecdsa-with-SHA512"),
            ("SHA3-224", "id-ecdsa-with-sha3-224"),
            ("SHA3-256", "id-ecdsa-with-sha3-256"),
            ("SHA3-384", "id-ecdsa-with-sha3-384"),
            ("SHA3-512", "id-ecdsa-with-sha3-512"),
        ] {
            names.push((format!("{curve}-{digest}"), name));
        }
    }
    names.push(("RSA-SHA256".into(), "sha256WithRSAEncryption"));
    names.push(("RSA-PSS-SHA256".into(), "RSASSA-PSS"));
    names.push(("RSA-PSS-KEY".into(), "RSASSA-PSS"));
    names
}

/// What one oracle version's fixtures gave.
#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    files: usize,
    verified: usize,
    unsupported_rsa: usize,
    extensions: usize,
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// Reads a fixture, checks oxi-ssl writes it back byte for byte, and
/// rebuilds its TBSCertificate and extensions from the typed fields.
fn load(path: &Path, counts: &mut Counts) -> Certificate {
    let bytes = read(path);
    let der_file = path.extension().is_some_and(|ext| ext == "der");
    let cert = if der_file {
        Certificate::from_der(&bytes)
    } else {
        Certificate::from_pem(&bytes)
    }
    .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    if der_file {
        assert_eq!(cert.to_der(), bytes, "{}", path.display());
    } else if !path.ends_with("labels/trusted.pem")
        && !path.ends_with("labels/x509-certificate.pem")
    {
        assert_eq!(cert.to_pem().as_bytes(), bytes, "{}", path.display());
    }
    let again = Certificate::from_der(cert.to_der()).expect("written DER reads");
    assert_eq!(again.to_der(), cert.to_der(), "{}", path.display());
    assert_eq!(rebuild_tbs(&cert), cert.tbs_der(), "{}", path.display());
    assert_eq!(
        cert.signature_algorithm().to_der(),
        cert.tbs_signature().to_der(),
        "{}",
        path.display()
    );
    for name in [cert.issuer(), cert.subject()] {
        assert_eq!(Name::from_der(&name.to_der()).as_ref(), Ok(name));
    }
    counts.extensions += reencode_extensions(&cert, path);
    counts.files += 1;
    cert
}

/// The TBSCertificate written from the typed fields alone.
fn rebuild_tbs(cert: &Certificate) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.sequence(|w| {
        match cert.version() {
            Version::V1 => {}
            Version::V2 => w.explicit(0, |w| w.write(&1u64)),
            Version::V3 => w.explicit(0, |w| w.write(&2u64)),
        }
        w.element(Tag::INTEGER, cert.serial_number().as_bytes());
        cert.tbs_signature().encode(w);
        cert.issuer().encode(w);
        w.sequence(|w| {
            cert.validity().not_before.encode(w);
            cert.validity().not_after.encode(w);
        });
        cert.subject().encode(w);
        let mut spki = Reader::new(cert.subject_public_key_info());
        let element = spki.read_element().expect("SPKI element");
        w.element(element.tag(), element.contents());
        if let Some(id) = cert.issuer_unique_id() {
            w.write_implicit(1, &id);
        }
        if let Some(id) = cert.subject_unique_id() {
            w.write_implicit(2, &id);
        }
        if !cert.extensions().is_empty() {
            w.explicit(3, |w| {
                w.sequence(|w| {
                    for extension in cert.extensions() {
                        w.sequence(|w| {
                            w.write(extension.oid());
                            if extension.critical() {
                                w.write(&true);
                            }
                            w.write(&OctetString::new(extension.value()));
                        });
                    }
                });
            });
        }
    });
    writer.into_vec()
}

fn reencode<T: ExtensionValue>(extension: &Extension) -> Vec<u8> {
    let view: T = extension
        .decode_value()
        .unwrap_or_else(|err| panic!("{:?}: {err}", extension.oid()));
    Extension::from_value(extension.critical(), &view)
        .value()
        .to_vec()
}

/// Decodes every extension through its typed view and checks the view
/// writes the same bytes. Returns how many it checked.
fn reencode_extensions(cert: &Certificate, path: &Path) -> usize {
    for extension in cert.extensions() {
        let oid = extension.oid();
        let again = if *oid == BasicConstraints::OID {
            reencode::<BasicConstraints>(extension)
        } else if *oid == KeyUsage::OID {
            reencode::<KeyUsage>(extension)
        } else if *oid == ExtendedKeyUsage::OID {
            reencode::<ExtendedKeyUsage>(extension)
        } else if *oid == SubjectAltName::OID {
            reencode::<SubjectAltName>(extension)
        } else if *oid == IssuerAltName::OID {
            reencode::<IssuerAltName>(extension)
        } else if *oid == SubjectKeyIdentifier::OID {
            reencode::<SubjectKeyIdentifier>(extension)
        } else if *oid == AuthorityKeyIdentifier::OID {
            reencode::<AuthorityKeyIdentifier>(extension)
        } else if *oid == NameConstraints::OID {
            reencode::<NameConstraints>(extension)
        } else if *oid == CertificatePolicies::OID {
            reencode::<CertificatePolicies>(extension)
        } else if *oid == AuthorityInfoAccess::OID {
            reencode::<AuthorityInfoAccess>(extension)
        } else {
            panic!("{}: extension {oid:?} has no view", path.display());
        };
        assert_eq!(again, extension.value(), "{}: {oid:?}", path.display());
    }
    cert.extensions().len()
}

/// SHA-1 of the subjectPublicKey BIT STRING's bytes: the key identifier
/// of RFC 5280 section 4.2.1.2, method 1, computed apart from the view.
fn key_hash(spki: &[u8]) -> Vec<u8> {
    let mut outer = Reader::new(spki);
    let mut fields = outer.read_sequence().expect("SPKI");
    fields.read_element().expect("algorithm");
    let key: BitString = fields.read().expect("subjectPublicKey");
    let mut hasher = Hasher::new(Digest::Sha1);
    hasher.update(key.as_bytes());
    let mut out = vec![0; Digest::Sha1.output_len()];
    hasher.finalize_into(&mut out).expect("SHA-1 output length");
    out
}

/// Checks `cert` against `issuer`: the key identifiers, the signature, and
/// that a changed signature byte or TBSCertificate byte does not verify.
fn check_issued(cert: &Certificate, issuer: &Certificate, path: &Path, counts: &mut Counts) {
    if let Some(skid) = cert
        .extensions()
        .find::<SubjectKeyIdentifier>()
        .expect("SKID view")
    {
        assert_eq!(skid.0, key_hash(cert.subject_public_key_info()));
        assert_eq!(
            SubjectKeyIdentifier::from_spki(cert.subject_public_key_info()).as_ref(),
            Ok(&skid)
        );
    }
    if let Some(akid) = cert
        .extensions()
        .find::<AuthorityKeyIdentifier>()
        .expect("AKID view")
    {
        assert_eq!(
            akid.key_identifier,
            Some(key_hash(issuer.subject_public_key_info())),
            "{}",
            path.display()
        );
    }
    let rsa = cert
        .signature_algorithm()
        .algorithm()
        .is_some_and(|algorithm| algorithm.key().is_none());
    if rsa {
        assert_eq!(
            cert.verify_issued_by(issuer),
            Err(Error::UnsupportedKey),
            "{}",
            path.display()
        );
        counts.unsupported_rsa += 1;
        return;
    }
    cert.verify_issued_by(issuer)
        .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let der = cert.to_der();
    let tbs_end = der
        .subslice_range(cert.tbs_der())
        .map(|range| range.end)
        .expect("TBSCertificate inside the certificate");
    for position in [der.len() - 1, tbs_end - 1] {
        let mut changed = der.to_vec();
        changed[position] ^= 0x01;
        let changed = Certificate::from_der(&changed)
            .unwrap_or_else(|err| panic!("{} byte {position}: {err}", path.display()));
        assert_eq!(
            changed.verify_issued_by(issuer),
            Err(Error::InvalidSignature),
            "{} byte {position}",
            path.display()
        );
    }
    counts.verified += 1;
}

fn check_version(version: &str) -> Counts {
    let dir: PathBuf = vectors_dir().join("oracle").join(version).join("x509");
    let mut counts = Counts::default();

    for (file, algorithm) in self_signed() {
        let pem = load(&dir.join(format!("self/{file}.pem")), &mut counts);
        let der = load(&dir.join(format!("self/{file}.der")), &mut counts);
        assert_eq!(pem.to_der(), der.to_der(), "self/{file}");
        assert_eq!(
            pem.signature_algorithm().algorithm().map(|a| a.name()),
            Some(algorithm),
            "self/{file}"
        );
        assert_eq!(pem.version(), Version::V3);
        for cert in [&pem, &der] {
            check_issued(cert, cert, &dir.join("self").join(&file), &mut counts);
        }
    }

    for family in ["ml-dsa", "slh-dsa", "mixed", "mixed-ed", "eddsa", "ecdsa"] {
        let folder = dir.join("chain").join(family);
        let root = load(&folder.join("root.pem"), &mut counts);
        let intermediate = load(&folder.join("intermediate.pem"), &mut counts);
        let leaf = load(&folder.join("leaf.pem"), &mut counts);
        check_issued(&root, &root, &folder.join("root.pem"), &mut counts);
        check_issued(
            &intermediate,
            &root,
            &folder.join("intermediate.pem"),
            &mut counts,
        );
        check_issued(&leaf, &intermediate, &folder.join("leaf.pem"), &mut counts);
        assert_eq!(intermediate.issuer(), root.subject());
        assert_eq!(leaf.issuer(), intermediate.subject());
        let skipped = if family == "ecdsa" {
            Error::InvalidSignature
        } else {
            Error::KeyMismatch
        };
        assert_eq!(
            leaf.verify_issued_by(&root),
            Err(skipped),
            "chain/{family}: the root did not sign the leaf"
        );
    }

    let ca = load(&dir.join("ext/ca.pem"), &mut counts);
    check_issued(&ca, &ca, &dir.join("ext/ca.pem"), &mut counts);
    for (file, critical, serial) in [
        ("critical", true, [&[0x7f][..], &[0xff; 19][..]].concat()),
        ("noncritical", false, vec![0x00, 0x80]),
    ] {
        let path = dir.join(format!("ext/{file}.pem"));
        let cert = load(&path, &mut counts);
        check_issued(&cert, &ca, &path, &mut counts);
        check_every_extension(&cert, critical, &ca);
        assert_eq!(cert.serial_number().as_bytes(), serial, "ext/{file}");
    }

    let kem_ca = load(&dir.join("kem/ca.pem"), &mut counts);
    check_issued(&kem_ca, &kem_ca, &dir.join("kem/ca.pem"), &mut counts);
    for file in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "X25519", "X448"] {
        let path = dir.join(format!("kem/{file}.pem"));
        let cert = load(&path, &mut counts);
        check_issued(&cert, &kem_ca, &path, &mut counts);
        let key = cert
            .public_key()
            .unwrap_or_else(|err| panic!("kem/{file}: {err}"));
        assert!(
            matches!(
                (file, key),
                ("X25519", PublicKey::X25519(_))
                    | ("X448", PublicKey::X448(_))
                    | (_, PublicKey::MlKem(_))
            ),
            "kem/{file}"
        );
        assert_eq!(
            cert.verify_issued_by(&cert),
            Err(Error::KeyMismatch),
            "kem/{file}: a KEM key does not verify"
        );
    }

    for file in ["ED25519", "P-256", "ML-DSA-44"] {
        let path = dir.join(format!("v1/{file}.pem"));
        let cert = load(&path, &mut counts);
        assert_eq!(cert.version(), Version::V1, "v1/{file}");
        assert!(cert.extensions().is_empty(), "v1/{file}");
        check_issued(&cert, &cert, &path, &mut counts);
    }

    for (file, utc_before, utc_after, year_after) in [
        ("utc-2049", true, true, 2049),
        ("gen-2050", true, false, 2050),
        ("no-expiry", true, false, 9999),
        ("utc-1950", true, true, 2036),
        ("gen-1949", false, true, 2036),
    ] {
        let path = dir.join(format!("time/{file}.pem"));
        let cert = load(&path, &mut counts);
        check_issued(&cert, &cert, &path, &mut counts);
        let validity = cert.validity();
        assert_eq!(
            matches!(validity.not_before, Time::Utc(_)),
            utc_before,
            "time/{file}"
        );
        assert_eq!(
            matches!(validity.not_after, Time::Utc(_)),
            utc_after,
            "time/{file}"
        );
        assert_eq!(validity.not_after.date_time().year(), year_after);
        for time in [validity.not_before, validity.not_after] {
            assert_eq!(Time::new(time.date_time()), time, "time/{file}");
        }
    }

    let plain = load(&dir.join("labels/certificate.pem"), &mut counts);
    check_issued(
        &plain,
        &plain,
        &dir.join("labels/certificate.pem"),
        &mut counts,
    );
    for file in ["trusted", "x509-certificate"] {
        let path = dir.join(format!("labels/{file}.pem"));
        let cert = load(&path, &mut counts);
        assert_eq!(cert.to_der(), plain.to_der(), "labels/{file}");
        check_issued(&cert, &cert, &path, &mut counts);
    }
    let all = Certificate::from_pem_all(&read(&dir.join("labels/trusted.pem"))).expect("trusted");
    assert_eq!(all.len(), 1);

    counts
}

/// The values of the ten extensions in `ext/`, as the configuration files
/// in `inputs/` give them.
fn check_every_extension(cert: &Certificate, critical: bool, issuer: &Certificate) {
    let extensions = cert.extensions();
    assert_eq!(extensions.len(), 10);
    assert!(extensions.iter().all(|e| e.critical() == critical));
    let basic = extensions.find::<BasicConstraints>().expect("view");
    assert_eq!(
        basic,
        Some(BasicConstraints {
            ca: true,
            path_len_constraint: Some(0)
        })
    );
    let usage = extensions.find::<KeyUsage>().expect("view").expect("KU");
    assert_eq!(
        usage.bits(),
        KeyUsage::DIGITAL_SIGNATURE | KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN
    );
    let eku = extensions.find::<ExtendedKeyUsage>().expect("view");
    assert_eq!(
        eku,
        Some(ExtendedKeyUsage(vec![
            ExtendedKeyUsage::SERVER_AUTH,
            ExtendedKeyUsage::CLIENT_AUTH,
            ExtendedKeyUsage::EMAIL_PROTECTION
        ]))
    );
    let san = extensions
        .find::<SubjectAltName>()
        .expect("view")
        .expect("SAN");
    assert_eq!(san.0.len(), 6);
    let ian = extensions
        .find::<IssuerAltName>()
        .expect("view")
        .expect("IAN");
    assert_eq!(ian.0.len(), 2);
    let akid = extensions
        .find::<AuthorityKeyIdentifier>()
        .expect("view")
        .expect("AKID");
    assert_eq!(
        akid.authority_cert_issuer.as_ref().map(Vec::len),
        Some(1),
        "issuer:always writes the issuer's issuer"
    );
    assert_eq!(
        akid.authority_cert_serial_number.as_ref(),
        Some(issuer.serial_number())
    );
    let constraints = extensions
        .find::<NameConstraints>()
        .expect("view")
        .expect("NC");
    assert_eq!(
        (constraints.permitted.len(), constraints.excluded.len()),
        (5, 5)
    );
    let policies = extensions
        .find::<CertificatePolicies>()
        .expect("view")
        .expect("CP");
    assert_eq!(policies.0.len(), 2);
    assert!(
        policies
            .0
            .iter()
            .flat_map(|policy| &policy.qualifiers)
            .any(|qualifier| qualifier.cps_uri() == Some("https://www.example.com/cps"))
    );
    let access = extensions
        .find::<AuthorityInfoAccess>()
        .expect("view")
        .expect("AIA");
    assert_eq!(
        access
            .0
            .iter()
            .map(|d| d.method.clone())
            .collect::<Vec<_>>(),
        vec![AuthorityInfoAccess::OCSP, AuthorityInfoAccess::CA_ISSUERS]
    );
}

#[test]
fn every_fixture_reads_writes_back_and_verifies() {
    let mut first: Option<Counts> = None;
    for version in VERSIONS {
        let counts = check_version(version);
        assert_eq!(
            (counts.files, counts.verified, counts.unsupported_rsa),
            (126, 120, 6),
            "{version}"
        );
        eprintln!(
            "x509 fixtures {version}: {} files read and written back, {} signatures verified, {} RSA refused as unsupported, {} extensions re-encoded",
            counts.files, counts.verified, counts.unsupported_rsa, counts.extensions
        );
        if let Some(first) = &first {
            assert_eq!(first, &counts);
        }
        first = Some(counts);
    }
}

/// The two oracle versions write the same bytes for every certificate but
/// the RSA ones, whose keys are new each run.
#[test]
fn both_oracle_versions_wrote_the_same_certificates() {
    let root = vectors_dir().join("oracle");
    let mut compared = 0;
    let mut stack = vec![PathBuf::new()];
    while let Some(relative) = stack.pop() {
        let folder = root.join("4.1.1/x509").join(&relative);
        let mut entries: Vec<PathBuf> = fs::read_dir(&folder)
            .unwrap_or_else(|err| panic!("{}: {err}", folder.display()))
            .map(|entry| entry.expect("entry").path())
            .collect();
        entries.sort();
        for path in entries {
            let name = path.file_name().expect("name").to_owned();
            let relative = relative.join(&name);
            if path.is_dir() {
                stack.push(relative);
                continue;
            }
            if name.to_string_lossy().starts_with("RSA") {
                continue;
            }
            let other = root.join("3.5.10/x509").join(&relative);
            assert_eq!(read(&path), read(&other), "{}", relative.display());
            compared += 1;
        }
    }
    assert_eq!(compared, 123);
}
