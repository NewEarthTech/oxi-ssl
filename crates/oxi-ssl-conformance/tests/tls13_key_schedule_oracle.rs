//! Differential tests for the TLS 1.3 key schedule under every suite's
//! hash, SHA-384 included, which no RFC 8448 trace uses.
//!
//! The oracle computes each step of RFC 9846 §7 with `openssl kdf HKDF`,
//! in EXTRACT_ONLY and EXPAND_ONLY mode, from an HkdfLabel this test
//! encodes from the RFC's text; this crate computes the same steps through
//! its type-state key schedule. Both start from the same PSK (or none),
//! shared secret, and transcript hashes, and every secret, key, IV,
//! Finished key, next generation, and ticket PSK is compared.

#![forbid(unsafe_code)]

use std::process::Stdio;

use oxi_ssl::tls::{CipherSuite, EarlySecret, PskKind, Transcript};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::{Oracle, hex, oracles, to_hex};

/// One run of `openssl kdf ... HKDF`.
fn hkdf(
    oracle: &Oracle,
    suite: CipherSuite,
    mode: &str,
    key: &[u8],
    salt: Option<&[u8]>,
    info: Option<&[u8]>,
    len: usize,
) -> Vec<u8> {
    let mut command = oracle.command();
    command.args(["kdf", "-keylen", &len.to_string()]);
    command.args(["-kdfopt", &format!("digest:{}", suite.hash().name())]);
    command.args(["-kdfopt", &format!("mode:{mode}")]);
    command.args(["-kdfopt", &format!("hexkey:{}", to_hex(key))]);
    if let Some(salt) = salt {
        command.args(["-kdfopt", &format!("hexsalt:{}", to_hex(salt))]);
    }
    if let Some(info) = info {
        command.args(["-kdfopt", &format!("hexinfo:{}", to_hex(info))]);
    }
    let out = command
        .arg("HKDF")
        .stdin(Stdio::null())
        .output_in_time()
        .expect("oracle runs");
    assert!(
        out.status.success(),
        "{} kdf: {}",
        oracle.version,
        String::from_utf8_lossy(&out.stderr)
    );
    let text: String = String::from_utf8_lossy(&out.stdout)
        .chars()
        .filter(char::is_ascii_hexdigit)
        .collect();
    hex(&text).expect("hex output")
}

/// HKDF-Extract(salt, ikm); no salt is the "0" of §7.1.
fn extract(oracle: &Oracle, suite: CipherSuite, salt: Option<&[u8]>, ikm: &[u8]) -> Vec<u8> {
    hkdf(
        oracle,
        suite,
        "EXTRACT_ONLY",
        ikm,
        salt,
        None,
        suite.hash_len(),
    )
}

/// HKDF-Expand-Label (§7.1), with HkdfLabel encoded here from the RFC:
/// uint16 length, then "tls13 " + label and the context, each with a
/// one-byte length.
fn expand_label(
    oracle: &Oracle,
    suite: CipherSuite,
    secret: &[u8],
    label: &str,
    context: &[u8],
    len: usize,
) -> Vec<u8> {
    let full = format!("tls13 {label}");
    let mut info = u16::try_from(len).expect("short").to_be_bytes().to_vec();
    info.push(u8::try_from(full.len()).expect("short label"));
    info.extend_from_slice(full.as_bytes());
    info.push(u8::try_from(context.len()).expect("short context"));
    info.extend_from_slice(context);
    hkdf(oracle, suite, "EXPAND_ONLY", secret, None, Some(&info), len)
}

/// `Hash("")` from the oracle.
fn empty_hash(oracle: &Oracle, suite: CipherSuite) -> Vec<u8> {
    let out = oracle
        .command()
        .args(["dgst", "-binary", &format!("-{}", suite.hash().name())])
        .stdin(Stdio::null())
        .output_in_time()
        .expect("oracle runs");
    assert!(out.status.success(), "{} dgst", oracle.version);
    out.stdout
}

/// The transcript hash of `messages`, as the key schedule's context.
fn transcript(suite: CipherSuite, messages: &[&[u8]]) -> oxi_ssl::tls::TranscriptHash {
    let mut transcript = Transcript::new();
    transcript.select(suite).expect("selects");
    for message in messages {
        transcript.add(message);
    }
    transcript.hash().expect("selected")
}

/// Runs the whole schedule both ways and returns how many values matched.
fn compare(oracle: &Oracle, suite: CipherSuite, psk: Option<&[u8]>) -> usize {
    let len = suite.hash_len();
    let shared_secret: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(37) ^ 0x5a).collect();
    let client_hello = transcript(suite, &[b"\x01\x00\x00\x02ch"]);
    let server_hello = transcript(suite, &[b"\x01\x00\x00\x02ch", b"\x02\x00\x00\x02sh"]);
    let server_finished = transcript(suite, &[b"\x01\x00\x00\x02ch", b"\x14\x00\x00\x02sf"]);
    let client_finished = transcript(suite, &[b"\x14\x00\x00\x02cf"]);
    let nonce = [0u8, 1];
    let empty = empty_hash(oracle, suite);
    let zeros = vec![0u8; len];

    let mut values = 0;
    let mut check = |what: &str, ours: &[u8], theirs: Vec<u8>| {
        assert_eq!(
            to_hex(ours),
            to_hex(&theirs),
            "{} {suite:?} psk {}: {what}",
            oracle.version,
            psk.is_some()
        );
        values += 1;
    };

    let early = EarlySecret::new(suite, psk);
    let their_early = extract(oracle, suite, None, psk.unwrap_or(&zeros));
    check("early secret", early.as_bytes(), their_early.clone());
    let binder = early.binder_key(PskKind::External).expect("derives");
    check(
        "binder key",
        binder.as_bytes(),
        expand_label(oracle, suite, &their_early, "ext binder", &empty, len),
    );
    check(
        "binder finished key",
        binder.finished_key().expect("derives").as_bytes(),
        expand_label(oracle, suite, binder.as_bytes(), "finished", &[], len),
    );
    let early_traffic = early
        .client_early_traffic_secret(&client_hello)
        .expect("same hash");
    check(
        "c e traffic",
        early_traffic.as_bytes(),
        expand_label(
            oracle,
            suite,
            &their_early,
            "c e traffic",
            client_hello.as_bytes(),
            len,
        ),
    );
    check(
        "e exp master",
        early
            .early_exporter_secret(&client_hello)
            .expect("same hash")
            .as_bytes(),
        expand_label(
            oracle,
            suite,
            &their_early,
            "e exp master",
            client_hello.as_bytes(),
            len,
        ),
    );

    let handshake = early
        .into_handshake_secret(Some(&shared_secret))
        .expect("derives");
    let derived = expand_label(oracle, suite, &their_early, "derived", &empty, len);
    let their_handshake = extract(oracle, suite, Some(&derived), &shared_secret);
    check(
        "handshake secret",
        handshake.as_bytes(),
        their_handshake.clone(),
    );
    let client_handshake = handshake
        .client_handshake_traffic_secret(&server_hello)
        .expect("same hash");
    let server_handshake = handshake
        .server_handshake_traffic_secret(&server_hello)
        .expect("same hash");
    let context = server_hello.as_bytes();
    check(
        "c hs traffic",
        client_handshake.as_bytes(),
        expand_label(
            oracle,
            suite,
            &their_handshake,
            "c hs traffic",
            context,
            len,
        ),
    );
    check(
        "s hs traffic",
        server_handshake.as_bytes(),
        expand_label(
            oracle,
            suite,
            &their_handshake,
            "s hs traffic",
            context,
            len,
        ),
    );
    check(
        "server finished key",
        server_handshake.finished_key().expect("derives").as_bytes(),
        expand_label(
            oracle,
            suite,
            server_handshake.as_bytes(),
            "finished",
            &[],
            len,
        ),
    );

    let main = handshake.into_main_secret().expect("derives");
    let derived = expand_label(oracle, suite, &their_handshake, "derived", &empty, len);
    let their_main = extract(oracle, suite, Some(&derived), &zeros);
    check("main secret", main.as_bytes(), their_main.clone());
    let context = server_finished.as_bytes();
    let mut client_application = main
        .client_application_traffic_secret(&server_finished)
        .expect("same hash");
    check(
        "c ap traffic",
        client_application.as_bytes(),
        expand_label(oracle, suite, &their_main, "c ap traffic", context, len),
    );
    check(
        "s ap traffic",
        main.server_application_traffic_secret(&server_finished)
            .expect("same hash")
            .as_bytes(),
        expand_label(oracle, suite, &their_main, "s ap traffic", context, len),
    );
    check(
        "exp master",
        main.exporter_secret(&server_finished)
            .expect("same hash")
            .as_bytes(),
        expand_label(oracle, suite, &their_main, "exp master", context, len),
    );
    let resumption = main.resumption_secret(&client_finished).expect("same hash");
    let their_resumption = expand_label(
        oracle,
        suite,
        &their_main,
        "res master",
        client_finished.as_bytes(),
        len,
    );
    check(
        "res master",
        resumption.as_bytes(),
        their_resumption.clone(),
    );
    check(
        "ticket psk",
        resumption.ticket_psk(&nonce).expect("derives").as_bytes(),
        expand_label(oracle, suite, &their_resumption, "resumption", &nonce, len),
    );

    let keys = client_application.traffic_keys().expect("derives");
    let secret = client_application.as_bytes().to_vec();
    check(
        "key",
        keys.key(),
        expand_label(oracle, suite, &secret, "key", &[], suite.key_len()),
    );
    check(
        "iv",
        keys.iv(),
        expand_label(oracle, suite, &secret, "iv", &[], suite.iv_len()),
    );
    client_application.update().expect("derives");
    check(
        "traffic upd",
        client_application.as_bytes(),
        expand_label(oracle, suite, &secret, "traffic upd", &[], len),
    );
    values
}

#[test]
fn key_schedule_matches_openssl_kdf_for_every_suite() {
    let found = oracles();
    if found.is_empty() {
        eprintln!(
            "SKIP tls13_key_schedule_oracle: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH"
        );
        return;
    }
    let psk: Vec<u8> = (0..40u8).collect();
    for oracle in &found {
        for &suite in CipherSuite::ALL {
            for psk in [None, Some(&psk[..])] {
                assert_eq!(compare(oracle, suite, psk), 18, "{suite:?}");
            }
        }
    }
}
