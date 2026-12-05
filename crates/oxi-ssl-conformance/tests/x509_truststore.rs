//! The system trust store, `/etc/ssl/certs/ca-certificates.crt`, read
//! certificate by certificate: each one parses, writes back to the same
//! bytes, decodes every extension it has a typed view for, and, when it is
//! self-signed with an algorithm oxi-ssl verifies, verifies its own
//! signature. The test skips, saying so, when the file is absent; the count
//! is this machine's, so it is printed rather than fixed.

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use oxi_ssl::x509::{
    AuthorityInfoAccess, AuthorityKeyIdentifier, BasicConstraints, Certificate,
    CertificatePolicies, Error, ExtendedKeyUsage, Extension, ExtensionValue, IssuerAltName,
    KeyUsage, NameConstraints, SubjectAltName, SubjectKeyIdentifier,
};

const TRUST_STORE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// The PEM blocks of `text`, each with its base64 body without line breaks.
fn blocks(text: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in text.lines() {
        let line = line.trim_end();
        if line.starts_with("-----BEGIN ") {
            current = Some((format!("{line}\n"), String::new()));
        } else if let Some((block, body)) = current.as_mut() {
            block.push_str(line);
            block.push('\n');
            if line.starts_with("-----END ") {
                found.extend(current.take());
            } else {
                body.push_str(line);
            }
        }
    }
    found
}

fn base64_body(pem: &str) -> String {
    pem.lines()
        .filter(|line| !line.starts_with("-----"))
        .collect()
}

fn decode<T: ExtensionValue>(extension: &Extension) -> Result<(), Error> {
    let view: T = extension.decode_value()?;
    assert_eq!(
        Extension::from_value(extension.critical(), &view).value(),
        extension.value(),
        "{:?} writes back",
        extension.oid()
    );
    Ok(())
}

/// Decodes each extension that has a typed view. Returns how many it
/// decoded, or the first refusal.
fn decode_views(cert: &Certificate) -> Result<usize, (String, Error)> {
    let mut decoded = 0;
    for extension in cert.extensions() {
        let oid = extension.oid();
        let result = if *oid == BasicConstraints::OID {
            decode::<BasicConstraints>(extension)
        } else if *oid == KeyUsage::OID {
            decode::<KeyUsage>(extension)
        } else if *oid == ExtendedKeyUsage::OID {
            decode::<ExtendedKeyUsage>(extension)
        } else if *oid == SubjectAltName::OID {
            decode::<SubjectAltName>(extension)
        } else if *oid == IssuerAltName::OID {
            decode::<IssuerAltName>(extension)
        } else if *oid == SubjectKeyIdentifier::OID {
            decode::<SubjectKeyIdentifier>(extension)
        } else if *oid == AuthorityKeyIdentifier::OID {
            decode::<AuthorityKeyIdentifier>(extension)
        } else if *oid == NameConstraints::OID {
            decode::<NameConstraints>(extension)
        } else if *oid == CertificatePolicies::OID {
            decode::<CertificatePolicies>(extension)
        } else if *oid == AuthorityInfoAccess::OID {
            decode::<AuthorityInfoAccess>(extension)
        } else {
            continue;
        };
        result.map_err(|err| (format!("{oid:?}"), err))?;
        decoded += 1;
    }
    Ok(decoded)
}

#[test]
fn every_trust_store_certificate_reads_and_writes_back() {
    let path = Path::new(TRUST_STORE);
    let Ok(text) = fs::read_to_string(path) else {
        eprintln!("SKIP every_trust_store_certificate_reads_and_writes_back: no {TRUST_STORE}");
        return;
    };
    let mut refusals = Vec::new();
    let (mut read, mut views, mut verified, mut unsupported) = (0, 0, 0, 0);
    let all = blocks(&text);
    for (index, (block, body)) in all.iter().enumerate() {
        let cert = match Certificate::from_pem(block.as_bytes()) {
            Ok(cert) => cert,
            Err(err) => {
                refusals.push(format!("certificate {index}: {err:?}"));
                continue;
            }
        };
        read += 1;
        assert_eq!(
            base64_body(&cert.to_pem()),
            *body,
            "certificate {index} writes back"
        );
        assert_eq!(
            Certificate::from_der(cert.to_der()).map(|again| again.into_der()),
            Ok(cert.to_der().to_vec())
        );
        match decode_views(&cert) {
            Ok(count) => views += count,
            Err((oid, err)) => refusals.push(format!("certificate {index}: view {oid}: {err:?}")),
        }
        if cert.issuer() == cert.subject() {
            match cert.verify_issued_by(&cert) {
                Ok(()) => verified += 1,
                Err(Error::UnsupportedKey) => unsupported += 1,
                Err(err) => refusals.push(format!("certificate {index}: self-signature: {err:?}")),
            }
        }
    }
    eprintln!(
        "x509 trust store: {} certificates, {read} read and written back, {views} extensions decoded, {verified} self-signatures verified, {unsupported} RSA self-signatures unsupported",
        all.len()
    );
    assert!(!all.is_empty(), "{TRUST_STORE} holds no PEM block");
    assert!(refusals.is_empty(), "{}", refusals.join("\n"));
    assert_eq!(read, all.len());
}
