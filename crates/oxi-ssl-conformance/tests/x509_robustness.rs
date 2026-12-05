//! The certificate readers never panic: on every truncation of every
//! certificate fixture and on random changes to each.
//!
//! The inputs are the certificates under `oracle/<version>/x509/` of both
//! oracle versions, each distinct DER once, with its PEM text when the
//! fixture is PEM. Every input goes through `Certificate::from_der` or
//! `from_pem` and `from_pem_all`; a certificate that reads must write back
//! to the bytes it was read from, and every extension it carries goes
//! through all ten typed views, each of which, when it decodes, must write
//! the same value back. The signature is checked against the certificate's
//! own key.
//!
//! Truncations: every prefix of the DER and of the PEM text, and every
//! prefix of the TBSCertificate's contents wrapped again in correct
//! TBSCertificate and Certificate headers, so each field reader meets its
//! input cut at every byte. Random changes come from a fixed seed, so a
//! failure repeats: replaced, flipped, inserted and deleted bytes, and
//! length-shaped bytes, three in four of them inside the TBSCertificate.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use oxi_ssl::asn1::{OctetString, Reader, Writer};
use oxi_ssl::x509::{
    AuthorityInfoAccess, AuthorityKeyIdentifier, BasicConstraints, Certificate,
    CertificatePolicies, ExtendedKeyUsage, Extension, ExtensionValue, InhibitAnyPolicy,
    IssuerAltName, KeyUsage, NameConstraints, PolicyConstraints, PolicyMappings, SubjectAltName,
    SubjectKeyIdentifier,
};
use oxi_ssl_conformance::kat::vectors_dir;

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];
/// Random changes made to each DER input.
const DER_CHANGES: usize = 2000;
/// Random changes made to each PEM input.
const PEM_CHANGES: usize = 200;
const SEED: u64 = 0x7835_3039_6669_7865;

/// SplitMix64: a fixed-seed generator for the changes.
struct Changes(u64);

impl Changes {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).expect("bound")).expect("index")
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }

    /// Changes `bytes` once, at a position below `focus` three times in
    /// four.
    fn change(&mut self, bytes: &mut Vec<u8>, focus: usize) {
        let len = bytes.len().max(1);
        let position = if self.below(4) < 3 {
            self.below(focus.clamp(1, len))
        } else {
            self.below(len)
        };
        let value = self.byte();
        match self.below(5) {
            0 if position < bytes.len() => bytes[position] = value,
            1 if position < bytes.len() => bytes[position] ^= 1 << (value % 8),
            2 => bytes.insert(position.min(bytes.len()), value),
            3 if position < bytes.len() => {
                bytes.remove(position);
            }
            _ if position < bytes.len() => {
                bytes[position] =
                    [0x00, 0x01, 0x7f, 0x80, 0x81, 0x82, 0x84, 0xff][usize::from(value % 8)];
            }
            _ => bytes.push(value),
        }
    }
}

/// One input: where it came from, its DER, and its PEM text when the
/// fixture is PEM.
struct Input {
    path: PathBuf,
    der: Vec<u8>,
    pem: Option<Vec<u8>>,
}

fn inputs() -> Vec<Input> {
    let mut seen = HashSet::new();
    let mut found = Vec::new();
    for version in VERSIONS {
        let mut stack = vec![vectors_dir().join("oracle").join(version).join("x509")];
        let mut files = Vec::new();
        while let Some(folder) = stack.pop() {
            for entry in
                fs::read_dir(&folder).unwrap_or_else(|err| panic!("{}: {err}", folder.display()))
            {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else if path
                    .extension()
                    .is_some_and(|ext| ext == "der" || ext == "pem")
                {
                    files.push(path);
                }
            }
        }
        files.sort();
        for path in files {
            let bytes = fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            let pem = path.extension().is_some_and(|ext| ext == "pem");
            let cert = if pem {
                Certificate::from_pem(&bytes)
            } else {
                Certificate::from_der(&bytes)
            }
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            let der = cert.into_der();
            let key = if pem { bytes.clone() } else { der.clone() };
            if seen.insert(key) {
                found.push(Input {
                    path,
                    der,
                    pem: pem.then_some(bytes),
                });
            }
        }
    }
    found
}

/// Decodes `extension`'s value as a `T`, and checks a value that decodes
/// writes back the same.
fn view<T: ExtensionValue>(extension: &Extension) {
    let Ok(as_t) = Extension::new(T::OID, extension.critical(), extension.value().to_vec()) else {
        return;
    };
    if let Ok(value) = as_t.decode_value::<T>() {
        assert_eq!(
            Extension::from_value(extension.critical(), &value).value(),
            extension.value(),
            "a decoded {:?} writes back",
            T::OID
        );
    }
}

/// The DER header length and contents length of the element `der` starts
/// with; `der` has read as a certificate, so the lengths are definite.
fn header(der: &[u8]) -> (usize, usize) {
    match der[1] {
        short if short < 0x80 => (2, usize::from(short)),
        long => {
            let octets = usize::from(long & 0x7f);
            let length = der[2..2 + octets]
                .iter()
                .fold(0, |length, &octet| length << 8 | usize::from(octet));
            (2 + octets, length)
        }
    }
}

/// The whole elements `contents` holds, in order.
fn elements(mut contents: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while !contents.is_empty() {
        let (head, length) = header(contents);
        let (element, rest) = contents.split_at(head + length);
        out.push(element);
        contents = rest;
    }
    out
}

fn contents_of(element: &[u8]) -> &[u8] {
    let (head, length) = header(element);
    &element[head..head + length]
}

/// Checks that each field re-encodes to the element bytes it was read
/// from: the TBSCertificate, both signature algorithm fields, the issuer,
/// the validity period, the subject, and each extension.
fn fields_write_back(cert: &Certificate, input: &[u8]) {
    let [certificate] = elements(input)[..] else {
        panic!("one certificate element");
    };
    let parts = elements(contents_of(certificate));
    assert_eq!(cert.tbs_der(), parts[0], "TBSCertificate");
    assert_eq!(
        cert.signature_algorithm().to_der(),
        parts[1],
        "signatureAlgorithm"
    );
    let tbs = elements(contents_of(parts[0]));
    let skip = usize::from(tbs[0][0] == 0xa0);
    assert_eq!(cert.tbs_signature().to_der(), tbs[skip + 1], "signature");
    assert_eq!(cert.issuer().to_der(), tbs[skip + 2], "issuer");
    let mut validity = Writer::new();
    validity.sequence(|w| {
        cert.validity().not_before.encode(w);
        cert.validity().not_after.encode(w);
    });
    assert_eq!(validity.into_vec(), tbs[skip + 3], "validity");
    assert_eq!(cert.subject().to_der(), tbs[skip + 4], "subject");
    assert_eq!(
        cert.subject_public_key_info(),
        tbs[skip + 5],
        "subjectPublicKeyInfo"
    );
    let read: Vec<&[u8]> = match tbs.last() {
        Some(last) if last[0] == 0xa3 => elements(contents_of(contents_of(last))),
        _ => Vec::new(),
    };
    assert_eq!(read.len(), cert.extensions().len(), "extensions");
    for (extension, element) in cert.extensions().iter().zip(read) {
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.write(extension.oid());
            if extension.critical() {
                w.write(&true);
            }
            w.write(&OctetString::new(extension.value()));
        });
        assert_eq!(writer.into_vec(), element, "extension {}", extension.oid());
    }
}

/// Everything a reader does with a certificate that reads.
fn exercise(cert: &Certificate, input: &[u8], check_signature: bool) {
    assert_eq!(
        cert.to_der(),
        input,
        "a certificate that reads keeps its bytes"
    );
    fields_write_back(cert, input);
    let _ = cert.public_key();
    for extension in cert.extensions() {
        view::<BasicConstraints>(extension);
        view::<KeyUsage>(extension);
        view::<ExtendedKeyUsage>(extension);
        view::<SubjectAltName>(extension);
        view::<IssuerAltName>(extension);
        view::<SubjectKeyIdentifier>(extension);
        view::<AuthorityKeyIdentifier>(extension);
        view::<NameConstraints>(extension);
        view::<CertificatePolicies>(extension);
        view::<AuthorityInfoAccess>(extension);
        view::<PolicyMappings>(extension);
        view::<PolicyConstraints>(extension);
        view::<InhibitAnyPolicy>(extension);
    }
    if check_signature {
        let _ = cert.verify_issued_by(cert);
    }
}

fn read_der(bytes: &[u8], check_signature: bool) -> bool {
    match Certificate::from_der(bytes) {
        Ok(cert) => {
            exercise(&cert, bytes, check_signature);
            true
        }
        Err(_) => false,
    }
}

/// `from_pem_all`, which `from_pem` takes its first certificate from.
fn read_pem(text: &[u8]) {
    for cert in Certificate::from_pem_all(text).unwrap_or_default() {
        let der = cert.to_der().to_vec();
        exercise(&cert, &der, false);
    }
}

/// The DER header of an element of `tag` around `contents`.
fn wrap(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = contents.len();
    if len < 0x80 {
        out.push(u8::try_from(len).expect("short"));
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&byte| byte == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).expect("octets"));
        out.extend(bytes);
    }
    out.extend_from_slice(contents);
    out
}

/// The TBSCertificate's contents, and the bytes after the TBSCertificate
/// inside the Certificate.
fn split(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let certificate = Reader::new(der).read_element().expect("Certificate");
    let contents = certificate.contents();
    let tbs = Reader::new(contents)
        .read_element()
        .expect("TBSCertificate");
    let tbs_end = contents
        .subslice_range(tbs.contents())
        .map(|range| range.end)
        .expect("TBSCertificate inside the Certificate");
    (tbs.contents().to_vec(), contents[tbs_end..].to_vec())
}

fn finish(phase: &str, inputs: usize, count: usize, start: Instant) {
    eprintln!(
        "x509 robustness {phase}: {count} over {inputs} inputs in {:.1} s",
        start.elapsed().as_secs_f64()
    );
    assert!(inputs >= 120, "{inputs} inputs");
}

/// Every prefix of each DER input is refused.
#[test]
fn der_truncations_are_refused() {
    let start = Instant::now();
    let inputs = inputs();
    let mut count = 0;
    for input in &inputs {
        for len in 0..input.der.len() {
            assert!(
                !read_der(&input.der[..len], false),
                "{}",
                input.path.display()
            );
            count += 1;
        }
    }
    finish("DER truncations", inputs.len(), count, start);
}

/// Every prefix of each TBSCertificate's contents, wrapped again in correct
/// headers, reaches the field readers without a panic.
#[test]
fn tbs_truncations_do_not_panic() {
    let start = Instant::now();
    let inputs = inputs();
    let mut count = 0;
    for input in &inputs {
        let (tbs, rest) = split(&input.der);
        for len in 0..tbs.len() {
            let mut contents = wrap(0x30, &tbs[..len]);
            contents.extend(&rest);
            read_der(&wrap(0x30, &contents), false);
            count += 1;
        }
    }
    finish("TBSCertificate truncations", inputs.len(), count, start);
}

/// Every prefix of each PEM input.
#[test]
fn pem_truncations_do_not_panic() {
    let start = Instant::now();
    let inputs = inputs();
    let mut count = 0;
    for pem in inputs.iter().filter_map(|input| input.pem.as_ref()) {
        for len in 0..pem.len() {
            read_pem(&pem[..len]);
            count += 1;
        }
    }
    finish("PEM truncations", inputs.len(), count, start);
}

/// Random changes to each PEM input.
#[test]
fn pem_changes_do_not_panic() {
    let start = Instant::now();
    let inputs = inputs();
    let mut changes = Changes(SEED);
    let mut count = 0;
    for pem in inputs.iter().filter_map(|input| input.pem.as_ref()) {
        for _ in 0..PEM_CHANGES {
            let mut text = pem.clone();
            let len = text.len();
            changes.change(&mut text, len);
            read_pem(&text);
            count += 1;
        }
    }
    finish("PEM changes", inputs.len(), count, start);
}

/// Random changes to each DER input, one to three at a time, three in four
/// inside the TBSCertificate. The signature is checked on one changed input
/// in ten, and one in a hundred for SLH-DSA, whose checks take
/// milliseconds.
#[test]
fn der_changes_do_not_panic() {
    let start = Instant::now();
    let inputs = inputs();
    let mut changes = Changes(SEED ^ 1);
    let (mut count, mut still_read) = (0, 0);
    for input in &inputs {
        let slow = Certificate::from_der(&input.der)
            .expect("fixture")
            .signature_algorithm()
            .algorithm()
            .is_some_and(|algorithm| algorithm.name().starts_with("SLH-DSA"));
        let focus = split(&input.der).0.len() + 8;
        for round in 0..DER_CHANGES {
            let mut bytes = input.der.clone();
            for _ in 0..=changes.below(3) {
                changes.change(&mut bytes, focus);
            }
            if read_der(&bytes, round % if slow { 100 } else { 10 } == 0) {
                still_read += 1;
            }
            count += 1;
        }
    }
    eprintln!("x509 robustness: {still_read} of {count} changed DER inputs still read");
    finish("DER changes", inputs.len(), count, start);
}
