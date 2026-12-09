//! A client's GREASE values (RFC 8701), placed as `s_client -grease`
//! places them, kept by a second ClientHello but for the key share, and
//! never taken back from a server; and `TLS_FALLBACK_SCSV` (RFC 7507), which
//! a server of a higher version refuses.

use alloc::vec::Vec;

use super::refusals::{ClientHelloParts, rewrite_client_hello_parts, rewrite_flight};
use super::tls12::key_for;
use super::{NOW, Pair, connect, ml_dsa_key, pair_with, pump};
use crate::extension::{KEY_SHARE, SIGNATURE_ALGORITHMS, SUPPORTED_GROUPS, SUPPORTED_VERSIONS};
use crate::message::kind;
use crate::{CipherSuite, Error, NamedGroup, ProtocolVersion, Tls12CipherSuite};

const SUITE: CipherSuite = crate::tests::DEFAULT_SUITE;
const TLS12: &[ProtocolVersion] = &[ProtocolVersion::Tls12];

fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 12 == (value >> 4) & 0x0f
}

/// The ClientHello at the start of `bytes`, taken apart.
fn hello_parts(bytes: &[u8]) -> ClientHelloParts {
    let mut parts = None;
    let _ = rewrite_client_hello_parts(bytes, |hello| parts = Some(hello.clone()));
    parts.expect("a ClientHello")
}

fn u16s(list: &[u8]) -> Vec<u16> {
    list.chunks(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect()
}

fn extension(parts: &ClientHelloParts, code: u16) -> &[u8] {
    &parts
        .extensions
        .iter()
        .find(|(seen, _)| *seen == code)
        .expect("extension")
        .1
}

/// The key share entries: (group, share length).
fn shares(parts: &ClientHelloParts) -> Vec<(u16, usize)> {
    let data = &extension(parts, KEY_SHARE)[2..];
    let mut out = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let group = u16::from_be_bytes([data[at], data[at + 1]]);
        let len = usize::from(u16::from_be_bytes([data[at + 2], data[at + 3]]));
        out.push((group, len));
        at += 4 + len;
    }
    out
}

/// Checks the placement of every GREASE value, and returns the values.
fn check_grease(parts: &ClientHelloParts, share: bool) -> Vec<u16> {
    let suite = parts.suites[0];
    assert!(is_grease(suite), "the suites start with GREASE");
    assert!(parts.suites[1..].iter().all(|&code| !is_grease(code)));
    let groups = u16s(&extension(parts, SUPPORTED_GROUPS)[2..]);
    assert!(is_grease(groups[0]), "the groups start with GREASE");
    let schemes = u16s(&extension(parts, SIGNATURE_ALGORITHMS)[2..]);
    let scheme = *schemes.last().expect("schemes");
    assert!(is_grease(scheme), "the schemes end with GREASE");
    let versions = u16s(&extension(parts, SUPPORTED_VERSIONS)[1..]);
    assert!(is_grease(versions[0]), "the versions start with GREASE");
    assert_eq!(&versions[1..], [0x0304, 0x0303]);
    let entries = shares(parts);
    assert_eq!(entries[0] == (groups[0], 1), share, "{entries:?}");
    let n = parts.extensions.len();
    let (first, second) = (&parts.extensions[n - 2], &parts.extensions[n - 1]);
    assert!(is_grease(first.0) && first.1.is_empty(), "{first:?}");
    assert!(is_grease(second.0) && second.1 == [0], "{second:?}");
    assert_ne!(first.0, second.0);
    assert_eq!(
        parts
            .extensions
            .iter()
            .filter(|(code, _)| is_grease(*code))
            .count(),
        2
    );
    alloc::vec![suite, groups[0], scheme, versions[0], first.0, second.0]
}

#[test]
fn a_greasing_client_places_its_values_and_completes_a_handshake() {
    let pair = pair_with(ml_dsa_key(130), |c| c.grease(true), |s| s);
    let (mut client, mut server, _) = connect(pair, 1200);
    let hello = client.take_output();
    let values = check_grease(&hello_parts(&hello), true);
    server
        .receive(&hello, NOW)
        .expect("the server passes GREASE over");
    pump(&mut client, &mut server).expect("handshake");
    assert!(client.is_connected() && server.is_connected());
    assert_eq!(server.group(), Some(NamedGroup::X25519MlKem768));

    // Each connection draws its own values.
    let pair = pair_with(ml_dsa_key(130), |c| c.grease(true), |s| s);
    let (mut client, _, _) = connect(pair, 1201);
    let other = check_grease(&hello_parts(&client.take_output()), true);
    assert_ne!(values, other);
}

#[test]
fn a_second_client_hello_keeps_the_values_but_the_share() {
    let pair = pair_with(
        ml_dsa_key(131),
        |c| c.grease(true),
        |s| s.groups(&[NamedGroup::Secp384r1]),
    );
    let (mut client, mut server, _) = connect(pair, 1210);
    let first = client.take_output();
    let values = check_grease(&hello_parts(&first), true);
    server.receive(&first, NOW).expect("asks for a share");
    client
        .receive(&server.take_output(), NOW)
        .expect("a HelloRetryRequest");
    let second = client.take_output();
    let records = super::refusals::records(&second);
    let hello = records
        .iter()
        .find(|(content_type, _)| *content_type == 22)
        .expect("the second ClientHello");
    let mut bytes = alloc::vec![22, 3, 3];
    bytes.extend_from_slice(&(hello.1.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&hello.1);
    let parts = hello_parts(&bytes);
    assert_eq!(check_grease(&parts, false), values);
    assert_eq!(shares(&parts), [(NamedGroup::Secp384r1.code(), 97)]);
    server.receive(&second, NOW).expect("the second hello");
    pump(&mut client, &mut server).expect("handshake");
    assert!(client.is_connected());
}

#[test]
fn a_server_that_answers_a_grease_extension_is_refused() {
    let pair = pair_with(ml_dsa_key(132), |c| c.grease(true), |s| s);
    let (mut client, mut server, pair) = connect(pair, 1220);
    let hello = client.take_output();
    let parts = hello_parts(&hello);
    let grease = parts.extensions[parts.extensions.len() - 2].0;
    server.receive(&hello, NOW).expect("answers");
    let secret = pair.server_log.secret("SERVER_HANDSHAKE_TRAFFIC_SECRET");
    let flight = rewrite_flight(&server.take_output(), SUITE, &secret, |messages| {
        assert_eq!(messages[0][0], kind::ENCRYPTED_EXTENSIONS);
        let mut block = messages[0][6..].to_vec();
        block.extend_from_slice(&grease.to_be_bytes());
        block.extend_from_slice(&[0, 0]);
        let mut body = (block.len() as u16).to_be_bytes().to_vec();
        body.extend(block);
        let mut ee = alloc::vec![kind::ENCRYPTED_EXTENSIONS, 0];
        ee.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ee.extend(body);
        messages[0] = ee;
    });
    assert_eq!(
        client.receive(&flight, NOW),
        Err(Error::UnsolicitedExtension)
    );
}

#[test]
fn a_greasing_client_of_tls12_alone_completes_a_handshake() {
    let suite = Tls12CipherSuite::EcdheEcdsaAes128GcmSha256;
    let pair = pair_with(
        key_for(suite),
        |c| c.protocol_versions(TLS12).grease(true),
        |s| s.protocol_versions(TLS12),
    );
    let (mut client, mut server, _) = connect(pair, 1230);
    let hello = client.take_output();
    let parts = hello_parts(&hello);
    assert!(is_grease(parts.suites[0]));
    let n = parts.extensions.len();
    assert!(is_grease(parts.extensions[n - 2].0) && is_grease(parts.extensions[n - 1].0));
    server.receive(&hello, NOW).expect("answers");
    pump(&mut client, &mut server).expect("handshake");
    assert!(client.is_connected() && server.is_connected());
}

/// A TLS 1.2 client that sends the fallback SCSV, against `server`.
fn fallback(server: Pair) -> Result<(), Error> {
    let (mut client, mut server, _) = connect(server, 1240);
    let hello = client.take_output();
    let parts = hello_parts(&hello);
    assert_eq!(parts.suites.last(), Some(&0x5600), "the SCSV goes last");
    server.receive(&hello, NOW)?;
    pump(&mut client, &mut server)
}

#[test]
fn the_fallback_scsv_is_refused_by_a_server_of_a_higher_version() {
    let suite = Tls12CipherSuite::EcdheEcdsaAes128GcmSha256;
    let both = pair_with(
        key_for(suite),
        |c| c.protocol_versions(TLS12).fallback_scsv(true),
        |s| s,
    );
    assert_eq!(fallback(both), Err(Error::InappropriateFallback));
    let pair = pair_with(
        key_for(suite),
        |c| c.protocol_versions(TLS12).fallback_scsv(true),
        |s| s.protocol_versions(TLS12),
    );
    assert_eq!(fallback(pair), Ok(()));
}
