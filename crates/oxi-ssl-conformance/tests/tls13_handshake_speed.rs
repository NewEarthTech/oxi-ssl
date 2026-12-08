//! Single-core timings of whole TLS 1.3 handshakes, client and server in
//! one process over memory, and of the primitives each handshake runs, for
//! comparison with `openssl speed -elapsed -seconds 1 ecdhx25519 ecdsap256`
//! and `openssl speed -elapsed -seconds 1 -kem-algorithms ML-KEM-768
//! -signature-algorithms ML-DSA-65`.
//!
//! Run with `cargo test --release -p oxi-ssl-conformance --test
//! tls13_handshake_speed -- --ignored --nocapture`, pinned to one core
//! with `taskset -c <core>`, and state the machine's load next to the
//! numbers. Each line is the median of five one-second runs.
//!
//! A handshake with X25519MLKEM768 and an ML-DSA-65 certificate runs one
//! ML-KEM-768 key generation, encapsulation, and decapsulation, two X25519
//! key generations and two X25519 agreements, one ML-DSA-65 signature and
//! one verification, and the hashing and record protection of about 9 KB.
//! With x25519 and a P-256 certificate it runs the X25519 part and one
//! ECDSA P-256 signature and verification; with an FFDHE group, two FFDHE
//! key generations and two agreements in its place. The verifier's trust
//! store holds the self-signed certificate itself, so path validation
//! checks no signature but runs every other check.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::pkey::{ec, ml_dsa, ml_kem, x25519};
use oxi_ssl::rand::SystemRng;
use oxi_ssl::tls::{
    CertifiedKey, ClientConfig, Connection, NamedGroup, PathVerifier, ServerConfig,
    SignatureScheme, UnixTime,
};
use oxi_ssl::x509::Certificate;
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::{kat, oracle};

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

fn fixture(relative: &str) -> Vec<u8> {
    std::fs::read(kat::vectors_dir().join("oracle/4.1.1/tls").join(relative)).expect("fixture")
}

fn configs(scheme: SignatureScheme, group: NamedGroup) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let name = scheme.name();
    let certificate = Certificate::from_pem(&fixture(&format!("self/{name}.pem"))).expect("cert");
    let key = PrivateKey::from_pem(&fixture(&format!("self/{name}.key"))).expect("key");
    let mut store = oxi_ssl::x509::TrustStore::new();
    store.add(certificate.clone());
    let verifier = Arc::new(PathVerifier::for_servers(store));
    let client = ClientConfig::builder(verifier)
        .server_name("localhost")
        .groups(&[group])
        .key_shares(&[group])
        .build()
        .expect("client config");
    let server = ServerConfig::builder(vec![
        CertifiedKey::new(vec![certificate], key).expect("pair"),
    ])
    .groups(&[group])
    .build()
    .expect("server config");
    (Arc::new(client), Arc::new(server))
}

/// One whole handshake over memory; returns the bytes it moved.
fn handshake(client_config: &Arc<ClientConfig>, server_config: &Arc<ServerConfig>) -> usize {
    let now = UnixTime(1_796_400_000);
    let mut client =
        Connection::client(Arc::clone(client_config), Box::new(SystemRng), now).expect("client");
    let mut server = Connection::server(Arc::clone(server_config), Box::new(SystemRng));
    let mut moved = 0;
    while client.is_handshaking() || server.is_handshaking() {
        let to_server = client.take_output();
        moved += to_server.len();
        server.receive(&to_server, now).expect("server");
        let to_client = server.take_output();
        moved += to_client.len();
        client.receive(&to_client, now).expect("client");
    }
    moved
}

#[test]
#[ignore = "timing loop; run in release with --ignored"]
fn handshake_speed() {
    for (scheme, group) in [
        (SignatureScheme::MlDsa65, NamedGroup::X25519MlKem768),
        (SignatureScheme::EcdsaSecp256r1Sha256, NamedGroup::X25519),
        (SignatureScheme::EcdsaSecp256r1Sha256, NamedGroup::Ffdhe2048),
        (SignatureScheme::EcdsaSecp256r1Sha256, NamedGroup::Ffdhe3072),
        (SignatureScheme::EcdsaSecp256r1Sha256, NamedGroup::Ffdhe4096),
        (SignatureScheme::EcdsaSecp256r1Sha256, NamedGroup::Ffdhe6144),
        (SignatureScheme::EcdsaSecp256r1Sha256, NamedGroup::Ffdhe8192),
    ] {
        let (client, server) = configs(scheme, group);
        let bytes = handshake(&client, &server);
        report(
            &format!("handshake {group} with {scheme}, {bytes} bytes"),
            || {
                black_box(handshake(&client, &server));
            },
        );
    }

    for scheme in [
        SignatureScheme::MlDsa65,
        SignatureScheme::EcdsaSecp256r1Sha256,
    ] {
        let pem = fixture(&format!("self/{}.pem", scheme.name()));
        let der = Certificate::from_pem(&pem).expect("cert").into_der();
        report(
            &format!("{scheme} certificate read and key decoded"),
            || {
                let certificate = Certificate::from_der(black_box(&der)).expect("cert");
                black_box(certificate.public_key().is_ok());
            },
        );
        let certificate = Certificate::from_der(&der).expect("cert");
        let mut store = oxi_ssl::x509::TrustStore::new();
        store.add(certificate.clone());
        let verifier = PathVerifier::for_servers(store);
        report(&format!("{scheme} certificate path validation"), || {
            black_box(
                oxi_ssl::tls::CertificateVerifier::verify(
                    &verifier,
                    black_box(&certificate),
                    &[],
                    &[],
                    Some("localhost"),
                    UnixTime(1_796_400_000),
                )
                .is_ok(),
            );
        });
    }

    let mut rng = SystemRng;
    let kem =
        ml_kem::DecapsulationKey::generate(ml_kem::ParameterSet::MlKem768, &mut rng).expect("key");
    let (ciphertext, _) = kem
        .encapsulation_key()
        .encapsulate(&mut rng)
        .expect("encapsulates");
    report("ML-KEM-768 keygen", || {
        black_box(
            ml_kem::DecapsulationKey::generate(ml_kem::ParameterSet::MlKem768, &mut SystemRng)
                .is_ok(),
        );
    });
    report("ML-KEM-768 encaps", || {
        black_box(kem.encapsulation_key().encapsulate(&mut SystemRng).is_ok());
    });
    report("ML-KEM-768 decaps", || {
        black_box(kem.decapsulate(black_box(&ciphertext)).is_ok());
    });
    let ours = x25519::PrivateKey::generate(&mut rng).expect("key");
    let peer = x25519::PrivateKey::generate(&mut rng)
        .expect("key")
        .public_key();
    report("X25519 keygen and public key", || {
        black_box(
            x25519::PrivateKey::generate(&mut SystemRng)
                .map(|key| key.public_key())
                .is_ok(),
        );
    });
    report("X25519 agreement", || {
        black_box(ours.diffie_hellman(black_box(&peer)).is_ok());
    });
    let signer =
        ml_dsa::SigningKey::generate(ml_dsa::ParameterSet::MlDsa65, &mut rng).expect("key");
    let verifier = signer.verifying_key();
    let message = [7u8; 130];
    let signature = signer.sign(&message, &[], &mut rng).expect("signs");
    report("ML-DSA-65 sign (hedged)", || {
        black_box(
            signer
                .sign(black_box(&message), &[], &mut SystemRng)
                .is_ok(),
        );
    });
    report("ML-DSA-65 verify", || {
        black_box(
            verifier
                .verify(black_box(&message), &[], &signature)
                .is_ok(),
        );
    });
    let p256 = ec::PrivateKey::generate(ec::Curve::P256, &mut rng).expect("key");
    let digest = [9u8; 32];
    let ecdsa = p256.sign_digest(&digest, &mut rng).expect("signs");
    report("ECDSA P-256 sign", || {
        black_box(p256.sign_digest(black_box(&digest), &mut SystemRng).is_ok());
    });
    report("ECDSA P-256 verify", || {
        black_box(
            p256.public_key()
                .verify_digest(black_box(&digest), &ecdsa)
                .is_ok(),
        );
    });

    let Some(oracle) = oracle() else {
        println!("SKIP openssl speed: no oracle");
        return;
    };
    for args in [
        &[
            "speed",
            "-elapsed",
            "-seconds",
            "1",
            "ecdhx25519",
            "ecdsap256",
        ][..],
        &[
            "speed",
            "-elapsed",
            "-seconds",
            "1",
            "-kem-algorithms",
            "-signature-algorithms",
            "ML-KEM-768",
            "ML-DSA-65",
        ][..],
    ] {
        let out = Command::new(&oracle.path)
            .args(args)
            .env("OPENSSL_CONF", "/dev/null")
            .output_in_time()
            .expect("openssl speed runs");
        println!("{} {}:", oracle.version, args.join(" "));
        for line in String::from_utf8_lossy(&out.stdout).lines().filter(|line| {
            line.contains("ecdh")
                || line.contains("EC (")
                || line.contains("ML-")
                || line.contains("/s")
        }) {
            println!("  {line}");
        }
    }
}
