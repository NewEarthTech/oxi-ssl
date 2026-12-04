//! Single-core timings of reading certificates and verifying their
//! signatures, for comparison with `openssl speed -elapsed -seconds 1
//! -signature-algorithms ML-DSA-65` and `openssl speed -elapsed -seconds 1
//! ecdsap256`.
//!
//! Run with `cargo test --release -p oxi-ssl-conformance --test x509_speed
//! -- --ignored --nocapture`, pinned to one core with `taskset -c <core>`.
//! Each line is the median of five one-second runs: reading every
//! certificate of the system trust store, `/etc/ssl/certs/
//! ca-certificates.crt`, when it is present; reading the 4.1.1 fixtures
//! `self/ML-DSA-65.der` and `self/P-256-SHA256.der`; and verifying each one's
//! signature, with its key decoded once (`verify_signature`) and decoded on
//! every call (`verify_issued_by`).

#![forbid(unsafe_code)]

use std::fs;
use std::hint::black_box;
use std::time::{Duration, Instant};

use oxi_ssl::x509::Certificate;
use oxi_ssl_conformance::kat::vectors_dir;

const RUNS: usize = 5;
const RUN_TIME: Duration = Duration::from_secs(1);

/// Calls `operation` until [`RUN_TIME`] passes; returns calls per second.
fn run(mut operation: impl FnMut()) -> f64 {
    let start = Instant::now();
    let mut calls = 0u64;
    while start.elapsed() < RUN_TIME {
        operation();
        calls += 1;
    }
    calls as f64 / start.elapsed().as_secs_f64()
}

fn report(label: &str, mut operation: impl FnMut()) {
    let mut runs: Vec<f64> = (0..RUNS).map(|_| run(&mut operation)).collect();
    runs.sort_by(f64::total_cmp);
    let median = runs[RUNS / 2];
    println!(
        "{label}: median {:.1} us ({median:.0}/s), range {:.0} to {:.0}/s",
        1e6 / median,
        runs[0],
        runs[RUNS - 1]
    );
}

fn fixture(file: &str) -> Vec<u8> {
    let path = vectors_dir().join("oracle/4.1.1/x509/self").join(file);
    fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

#[test]
#[ignore = "timing loop; run in release with --ignored"]
fn certificate_speed() {
    match fs::read("/etc/ssl/certs/ca-certificates.crt") {
        Ok(bundle) => {
            let count = Certificate::from_pem_all(&bundle)
                .expect("trust store")
                .len();
            let ders: Vec<Vec<u8>> = Certificate::from_pem_all(&bundle)
                .expect("trust store")
                .into_iter()
                .map(Certificate::into_der)
                .collect();
            report(&format!("trust store PEM, {count} certificates"), || {
                black_box(Certificate::from_pem_all(black_box(&bundle)).is_ok());
            });
            report(&format!("trust store DER, {count} certificates"), || {
                for der in &ders {
                    black_box(Certificate::from_der(black_box(der)).is_ok());
                }
            });
        }
        Err(_) => println!("SKIP trust store: no /etc/ssl/certs/ca-certificates.crt"),
    }
    for file in ["ML-DSA-65.der", "P-256-SHA256.der"] {
        let der = fixture(file);
        let cert = Certificate::from_der(&der).expect("fixture");
        let key = cert.public_key().expect("key");
        report(&format!("{file} read"), || {
            black_box(Certificate::from_der(black_box(&der)).is_ok());
        });
        report(&format!("{file} verify_signature"), || {
            black_box(cert.verify_signature(black_box(&key)).is_ok());
        });
        report(&format!("{file} verify_issued_by"), || {
            black_box(cert.verify_issued_by(black_box(&cert)).is_ok());
        });
    }
}
