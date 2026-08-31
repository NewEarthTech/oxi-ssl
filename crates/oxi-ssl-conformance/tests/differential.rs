//! Differential tests against the `openssl` oracle.
//!
//! Every test starts with the skip-if-absent guard so the suite is runnable
//! on machines without OpenSSL installed.

#![forbid(unsafe_code)]

#[test]
fn oracle_detection() {
    match oxi_ssl_conformance::oracle() {
        Some(oracle) => println!("oracle found: {}", oracle.version),
        None => eprintln!("SKIP: no `openssl` binary on PATH; differential tests are vacuous"),
    }
}
