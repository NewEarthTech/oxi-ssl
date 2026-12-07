//! Differential test against the `openssl` oracles: the PEM that
//! `oxi_ssl::pem::encode` writes for each DER fixture equals what every
//! oracle writes for the same DER with `pkey`, `x509`, `req`, or `crl`
//! `-outform PEM`.

#![forbid(unsafe_code)]

use oxi_ssl::pem;
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, oracles};

/// The `openssl` arguments that read a DER fixture and write PEM, and the
/// label of that PEM, keyed by the part of the file name before `.der`.
fn to_pem(stem: &str) -> (&'static [&'static str], &'static str) {
    match stem.rsplit('.').next() {
        Some("pkcs8") => (
            &["pkey", "-inform", "DER", "-outform", "PEM"],
            "PRIVATE KEY",
        ),
        Some("spki") => (
            &["pkey", "-pubin", "-inform", "DER", "-outform", "PEM"],
            "PUBLIC KEY",
        ),
        Some("cert") => (
            &["x509", "-inform", "DER", "-outform", "PEM"],
            "CERTIFICATE",
        ),
        Some("csr") => (
            &["req", "-inform", "DER", "-outform", "PEM"],
            "CERTIFICATE REQUEST",
        ),
        Some("crl") => (&["crl", "-inform", "DER", "-outform", "PEM"], "X509 CRL"),
        _ => panic!("no PEM command for fixture {stem}"),
    }
}

/// The difference between the oracle's PEM for a fixture and `encode`'s, if
/// any.
fn difference(oracle: &Oracle, stem: &str, der: &[u8]) -> Option<String> {
    let (args, label) = to_pem(stem);
    let path = vectors_dir().join("oracle-der").join(format!("{stem}.der"));
    let output = match oracle
        .command()
        .args(args)
        .arg("-in")
        .arg(&path)
        .output_in_time()
    {
        Ok(output) if output.status.success() => output.stdout,
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Some(format!("oracle failed: {}", stderr.trim()));
        }
        Err(err) => return Some(format!("oracle did not run: {err}")),
    };
    (pem::encode(label, der).as_bytes() != output).then(|| "PEM text differs".into())
}

#[test]
fn encode_matches_every_oracle_for_every_fixture() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    let dir = vectors_dir().join("oracle-der");
    let mut stems: Vec<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("{}: {err}", dir.display()))
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().to_string_lossy().into_owned();
            name.strip_suffix(".der").map(str::to_owned)
        })
        .collect();
    stems.sort();
    let mut failures = Vec::new();
    for oracle in &oracles {
        let mut equal = 0;
        for stem in &stems {
            let der = std::fs::read(dir.join(format!("{stem}.der")))
                .unwrap_or_else(|err| panic!("{stem}: {err}"));
            match difference(oracle, stem, &der) {
                None => equal += 1,
                Some(why) => failures.push(format!("{} {stem}: {why}", oracle.version)),
            }
        }
        println!(
            "oracle {}: {equal} of {} fixtures byte-equal",
            oracle.version,
            stems.len()
        );
    }
    assert_eq!(failures, Vec::<String>::new());
}
