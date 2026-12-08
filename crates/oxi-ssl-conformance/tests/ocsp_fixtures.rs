//! Every request and response `scripts/ocsp-fixtures.sh` made with both
//! oracles: read and written back byte for byte, printed as `-req_text`
//! and `-resp_text` print it, CertIDs computed as the oracle computes
//! them, and requests built and signed to the oracle's bytes.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use oxi_ssl::hash::Algorithm as Digest;
use oxi_ssl::ocsp::{
    BasicResponse, CertId, OcspRequest, OcspResponse, RequestBuilder, ResponseBytes,
    default_signature_algorithm, print_request, print_response,
};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::x509::{Certificate, SerialNumber};
use oxi_ssl_conformance::kat::vectors_dir;

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

fn ocsp_dir(version: &str) -> PathBuf {
    vectors_dir().join("oracle").join(version).join("ocsp")
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The `.der` files under `dir`, at any depth, sorted.
fn der_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        for entry in fs::read_dir(&next).expect("fixture folder") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "der") {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

fn certificate(dir: &Path, name: &str) -> Certificate {
    Certificate::from_pem(&read(&dir.join("certs").join(format!("{name}.pem")))).expect("cert")
}

fn key(dir: &Path, name: &str) -> PrivateKey {
    PrivateKey::from_pem(&read(&dir.join("keys").join(format!("{name}.pem")))).expect("key")
}

/// The oracle's text up to the first certificate it prints, and for 3.5.10,
/// whose signature dumps take 18 octets to a line, up to the signature.
fn oracle_text(version: &str, text: &str) -> String {
    let mut kept = String::new();
    for line in text.lines() {
        if line == "Certificate:"
            || (version != "4.1.1" && line.starts_with("    Signature Value:"))
        {
            break;
        }
        kept.push_str(line);
        kept.push('\n');
    }
    kept
}

fn ours(version: &str, printed: &[u8]) -> String {
    oracle_text(version, &String::from_utf8_lossy(printed))
}

#[test]
fn every_request_reads_writes_back_and_prints_as_the_oracle_prints_it() {
    let mut count = 0;
    for version in VERSIONS {
        for path in der_files(&ocsp_dir(version).join("requests")) {
            let bytes = read(&path);
            let request = OcspRequest::from_der(&bytes)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            assert_eq!(request.to_der(), bytes, "{}", path.display());
            let text = fs::read_to_string(path.with_extension("txt")).expect("req_text");
            assert_eq!(
                ours(version, &print_request(&request)),
                oracle_text(version, &text),
                "{}",
                path.display()
            );
            count += 1;
        }
    }
    eprintln!("{count} requests");
    assert!(count >= 2 * 22);
}

#[test]
fn every_response_reads_writes_back_and_prints_as_the_oracle_prints_it() {
    let mut count = 0;
    for version in VERSIONS {
        let dir = ocsp_dir(version);
        for path in der_files(&dir.join("responses"))
            .into_iter()
            .chain(der_files(&dir.join("crafted")))
        {
            let bytes = read(&path);
            let response = OcspResponse::from_der(&bytes)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            assert_eq!(response.to_der(), bytes, "{}", path.display());
            if let Some(ResponseBytes::Basic(basic)) = response.response_bytes() {
                let again = BasicResponse::from_der(basic.to_der()).expect("basic again");
                assert_eq!(again.signed_data(), basic.signed_data());
            }
            if let Ok(text) = fs::read_to_string(path.with_extension("txt")) {
                assert_eq!(
                    ours(version, &print_response(&response)),
                    oracle_text(version, &text),
                    "{}",
                    path.display()
                );
            }
            count += 1;
        }
    }
    eprintln!("{count} responses");
    assert!(count >= 2 * 93);
}

#[test]
fn cert_ids_are_the_oracles() {
    for version in VERSIONS {
        let dir = ocsp_dir(version);
        let ca = certificate(&dir, "ca");
        let request = |name: &str| {
            OcspRequest::from_der(&read(&dir.join("requests").join(format!("{name}.der"))))
                .expect("request")
        };
        let ids = |name: &str| request(name).cert_ids().cloned().collect::<Vec<_>>();
        let leaf = |n: u32| certificate(&dir, &format!("leaf{n}"));
        let ours = |digest, n| CertId::for_certificate(digest, &leaf(n), &ca).expect("id");
        assert_eq!(ids("plain"), [ours(Digest::Sha1, 16)]);
        assert_eq!(
            ids("three"),
            [16, 17, 18].map(|n| ours(Digest::Sha1, n)).to_vec()
        );
        assert_eq!(
            ids("sha256"),
            [ours(Digest::Sha256, 16), ours(Digest::Sha256, 17)]
        );
        assert_eq!(ids("sha512"), [ours(Digest::Sha512, 16)]);
        for (name, digest) in [
            ("md5", Digest::Md5),
            ("ripemd160", Digest::Ripemd160),
            ("blake2b512", Digest::Blake2b512),
            ("blake2s256", Digest::Blake2s256),
        ] {
            assert_eq!(ids(name), [ours(digest, 16)], "{name}");
        }
        let by_serial = |serial: u64| {
            CertId::new(Digest::Sha1, &ca, &SerialNumber::from(serial)).expect("serial id")
        };
        assert_eq!(
            ids("serial"),
            [by_serial(16), by_serial(0x20), by_serial(80)]
        );
        let int = certificate(&dir, "int");
        let leaf_int = certificate(&dir, "leaf-int");
        assert_eq!(
            ids("mixed"),
            [
                ours(Digest::Sha1, 16),
                CertId::for_certificate(Digest::Sha1, &leaf_int, &int).expect("int id")
            ]
        );
        assert!(ids("mixed")[0].is_issued_by(&ca).expect("sha1"));
        assert!(!ids("mixed")[1].is_issued_by(&ca).expect("sha1"));
    }
}

/// The nonce value inside a nonce extension's OCTET STRING.
fn nonce_value(extension_value: &[u8]) -> &[u8] {
    assert_eq!(extension_value.first(), Some(&0x04));
    &extension_value[2..]
}

#[test]
fn requests_build_and_sign_to_the_oracles_bytes() {
    for version in VERSIONS {
        let dir = ocsp_dir(version);
        let ca = certificate(&dir, "ca");
        let leaf = |n: u32| certificate(&dir, &format!("leaf{n}"));
        let oracle = |name: &str| read(&dir.join("requests").join(format!("{name}.der")));
        let id = |n| CertId::for_certificate(Digest::Sha1, &leaf(n), &ca).expect("id");

        let plain = OcspRequest::from_der(&oracle("plain")).expect("plain");
        let built = RequestBuilder::new()
            .cert_id(id(16))
            .nonce(nonce_value(plain.nonce().expect("nonce")))
            .expect("nonce")
            .build()
            .expect("build");
        assert_eq!(built.to_der(), oracle("plain"), "{version} plain");
        let built = RequestBuilder::new()
            .cert_id(id(16))
            .build()
            .expect("build");
        assert_eq!(built.to_der(), oracle("no-nonce"), "{version} no-nonce");

        let three = OcspRequest::from_der(&oracle("three")).expect("three");
        let built = RequestBuilder::new()
            .cert_id(id(16))
            .cert_id(id(17))
            .cert_id(id(18))
            .nonce(nonce_value(three.nonce().expect("nonce")))
            .expect("nonce")
            .build()
            .expect("build");
        assert_eq!(built.to_der(), oracle("three"), "{version} three");

        // leaf17 signs with Ed25519, which is deterministic.
        let signer = leaf(17);
        let signer_key = key(&dir, "leaf17");
        let algorithm = default_signature_algorithm(&signer_key, None).expect("algorithm");
        let unsigned = RequestBuilder::new().cert_id(id(16));
        let built = unsigned
            .sign_deterministic(&signer, &signer_key, &algorithm, &[])
            .expect("sign");
        assert_eq!(
            built.to_der(),
            oracle("signed-nocerts"),
            "{version} signed-nocerts"
        );
        built
            .verify_signature(&signer.public_key().expect("key"))
            .expect("signature");
        for (name, extra) in [("signed", vec![]), ("signed-other", vec![ca.clone()])] {
            let request = OcspRequest::from_der(&oracle(name)).expect("signed");
            let mut certificates = vec![signer.clone()];
            certificates.extend(extra);
            let built = RequestBuilder::new()
                .cert_id(id(16))
                .nonce(nonce_value(request.nonce().expect("nonce")))
                .expect("nonce")
                .sign_deterministic(&signer, &signer_key, &algorithm, &certificates)
                .expect("sign");
            assert_eq!(built.to_der(), oracle(name), "{version} {name}");
        }

        // ECDSA request signatures carry a random nonce: everything else
        // matches, and the oracle's signature verifies.
        let request = OcspRequest::from_der(&oracle("signed-p256")).expect("p256");
        let signer = certificate(&dir, "resp-P-256");
        request
            .verify_signature(&signer.public_key().expect("key"))
            .expect("oracle's ECDSA signature");
        let p256_key = key(&dir, "resp-P-256");
        let algorithm = default_signature_algorithm(&p256_key, None).expect("algorithm");
        let built = RequestBuilder::new()
            .cert_id(id(16))
            .sign_deterministic(
                &signer,
                &p256_key,
                &algorithm,
                std::slice::from_ref(&signer),
            )
            .expect("sign");
        assert_eq!(built.signed_data(), request.signed_data());
        assert_eq!(
            built.signature().map(|s| s.algorithm()),
            request.signature().map(|s| s.algorithm())
        );
        // A changed serial number inside the TBSRequest breaks the
        // signature over it.
        let mut bytes = oracle("signed-nocerts");
        let at = bytes
            .windows(3)
            .position(|w| w == [0x02, 0x01, 0x10])
            .expect("serial");
        bytes[at + 2] = 0x11;
        let tampered = OcspRequest::from_der(&bytes).expect("tampered reads");
        assert!(
            tampered
                .verify_signature(&leaf(17).public_key().expect("key"))
                .is_err()
        );
    }
}
