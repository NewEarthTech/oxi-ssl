//! Differential tests against the `openssl` oracles.
//!
//! Every test starts by listing the oracles and skips, saying so on stderr,
//! when there are none, so the suite runs on machines without OpenSSL.

#![forbid(unsafe_code)]

#[test]
fn oracle_detection() {
    let oracles = oxi_ssl_conformance::oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
    }
    for oracle in oracles {
        println!("oracle {}: {}", oracle.path.display(), oracle.version);
    }
}
