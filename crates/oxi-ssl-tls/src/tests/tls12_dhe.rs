//! TLS 1.2's DHE and DHE_PSK key exchanges (RFC 5246 §7.4.3, RFC 4279 §3,
//! RFC 7919): the groups each side lists, picks, and takes, the checks of
//! each public value, a fresh key pair for every handshake, and the
//! refusals of a ServerKeyExchange or ClientKeyExchange gone wrong.

use alloc::vec::Vec;

use oxi_ssl_pkey::dh;

use super::refusals::{find, record, records, rewrite_client_hello};
use super::tls12::{BOTH, TLS12, key_for, test_psk};
use super::{NOW, Pair, connect, pair_with, pump};
use crate::extension::SUPPORTED_GROUPS;
use crate::message::kind;
use crate::tls12::message::PskServerKeyExchange;
use crate::{AlertDescription, Connection, Error, NamedGroup, Tls12CipherSuite, Tls12KeyExchange};

const DHE_RSA: Tls12CipherSuite = Tls12CipherSuite::DheRsaAes128GcmSha256;
const DHE_PSK: Tls12CipherSuite = Tls12CipherSuite::DhePskAes128GcmSha256;

/// A client of TLS 1.2 alone and a server, both offering only `suite`,
/// with the test PSK, the client's groups `client`, and the server's
/// `server`.
fn dhe_pair(suite: Tls12CipherSuite, client: &[NamedGroup], server: &[NamedGroup]) -> Pair {
    pair_with(
        key_for(suite),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[suite])
                .psk(test_psk())
                .groups(client)
        },
        |s| {
            s.protocol_versions(TLS12)
                .tls12_cipher_suites(&[suite])
                .psk(test_psk())
                .groups(server)
        },
    )
}

fn default_pair(suite: Tls12CipherSuite) -> Pair {
    dhe_pair(
        suite,
        &[NamedGroup::Ffdhe2048, NamedGroup::Ffdhe3072],
        &[NamedGroup::Ffdhe2048, NamedGroup::Ffdhe3072],
    )
}

/// The ClientHello, and the server's first flight, of `pair`.
fn first_flight(pair: Pair, seed: u64) -> (Connection, Connection, Vec<u8>, Vec<u8>) {
    let (mut client, mut server, _) = connect(pair, seed);
    let hello = client.take_output();
    server.receive(&hello, NOW).expect("hello");
    let flight = server.take_output();
    (client, server, hello, flight)
}

/// The FFDHE code points of the ClientHello at the start of `hello`.
fn listed_groups(hello: &[u8]) -> Vec<u16> {
    let mut groups = Vec::new();
    rewrite_client_hello(hello, |extensions| {
        let data = &extensions[find(extensions, SUPPORTED_GROUPS)].1;
        groups = data[2..]
            .chunks(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
    });
    groups
}

/// `flight` with the DHE_PSK ServerKeyExchange, its second record,
/// rebuilt with `p`, `g`, and `ys`.
fn forge_psk_exchange(flight: &[u8], p: &[u8], g: &[u8], ys: &[u8]) -> Vec<u8> {
    let all = records(flight);
    assert_eq!(all[1].1[0], kind::SERVER_KEY_EXCHANGE);
    let exchange = PskServerKeyExchange::decode(Tls12KeyExchange::DhePsk, &all[1].1[4..])
        .expect("a DHE_PSK ServerKeyExchange");
    let mut dh = exchange.dhe.expect("DH parameters");
    dh.p = p;
    dh.g = g;
    dh.ys = ys;
    let forged = PskServerKeyExchange {
        dhe: Some(dh),
        ..exchange
    }
    .encode()
    .expect("encodes");
    all.iter()
        .enumerate()
        .flat_map(|(at, (content_type, fragment))| {
            record(*content_type, if at == 1 { &forged } else { fragment })
        })
        .collect()
}

/// `p` less `by`, for a named group's prime.
fn p_minus(group: dh::Group, by: u8) -> Vec<u8> {
    let mut value = group.p().to_vec();
    let last = value.len() - 1;
    value[last] -= by;
    value
}

#[test]
fn a_client_of_tls_1_2_lists_its_ffdhe_groups_when_it_offers_dhe() {
    let (_, _, hello, _) = first_flight(default_pair(DHE_RSA), 400);
    let groups = listed_groups(&hello);
    assert_eq!(
        groups[groups.len() - 2..],
        [0x0100, 0x0101],
        "after the ECDHE ones"
    );
    // Without a DHE suite, none.
    let pair = pair_with(
        key_for(DHE_RSA),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[Tls12CipherSuite::EcdheRsaAes128GcmSha256])
        },
        |s| s,
    );
    let (mut client, _, _) = connect(pair, 401);
    let groups = listed_groups(&client.take_output());
    assert!(
        groups.iter().all(|&code| !(0x0100..0x0200).contains(&code)),
        "{groups:x?}"
    );
    // Offering TLS 1.3 too, every group, the FFDHE ones in their place.
    let pair = pair_with(
        key_for(DHE_RSA),
        |c| {
            c.protocol_versions(BOTH)
                .tls12_cipher_suites(&[DHE_RSA])
                .groups(&[NamedGroup::Ffdhe3072, NamedGroup::X25519])
                .key_shares(&[NamedGroup::X25519])
        },
        |s| s,
    );
    let (mut client, _, _) = connect(pair, 401);
    assert_eq!(listed_groups(&client.take_output()), [0x0101, 0x001d]);
    // No FFDHE group, no DHE suite; and the builder takes each group once.
    let suites = [DHE_RSA, Tls12CipherSuite::EcdheRsaAes128GcmSha256];
    let pair = pair_with(
        key_for(DHE_RSA),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&suites)
                .groups(&[NamedGroup::X25519])
        },
        |s| s,
    );
    let (mut client, _, _) = connect(pair, 402);
    let hello = client.take_output();
    let offered = crate::message::ClientHello::decode(&records(&hello)[0].1[4..])
        .expect("a hello")
        .cipher_suites
        .iter()
        .collect::<Vec<u16>>();
    assert_eq!(offered, [suites[1].code()]);
    let built = crate::ServerConfig::builder(alloc::vec![super::identity(key_for(DHE_RSA), 3).0])
        .groups(&[NamedGroup::Ffdhe2048, NamedGroup::Ffdhe2048])
        .build();
    assert_eq!(built.err(), Some(Error::InvalidConfig));
}

#[test]
fn a_server_picks_the_clients_first_ffdhe_group_it_takes_or_its_own_first() {
    // The client's order wins.
    let pair = dhe_pair(
        DHE_RSA,
        &[NamedGroup::Ffdhe3072, NamedGroup::Ffdhe2048],
        &[NamedGroup::Ffdhe2048, NamedGroup::Ffdhe3072],
    );
    let (mut client, mut server, _) = connect(pair, 410);
    pump(&mut client, &mut server).expect("handshake");
    assert_eq!(client.group(), Some(NamedGroup::Ffdhe3072));
    assert_eq!(server.group(), Some(NamedGroup::Ffdhe3072));

    // A client that lists none (a ClientHello stripped of them) gets the
    // server's first.
    let (mut client, mut server, _) = connect(
        dhe_pair(DHE_RSA, &[NamedGroup::Ffdhe2048], &[NamedGroup::Ffdhe4096]),
        411,
    );
    let hello = rewrite_client_hello(&client.take_output(), |extensions| {
        let at = find(extensions, SUPPORTED_GROUPS);
        extensions[at].1 = alloc::vec![0, 2, 0, 0x1d];
    });
    server.receive(&hello, NOW).expect("hello");
    let flight = records(&server.take_output());
    let exchange = &flight[2].1;
    assert_eq!(exchange[0], kind::SERVER_KEY_EXCHANGE);
    assert_eq!(&exchange[4..6], &512u16.to_be_bytes(), "ffdhe4096's prime");
    let _ = client;

    // A client whose FFDHE groups the server takes none of: no DHE suite
    // (RFC 7919 §4), so none at all here, and with an ECDHE suite too, that.
    let pair = dhe_pair(DHE_RSA, &[NamedGroup::Ffdhe4096], &[NamedGroup::Ffdhe2048]);
    let (mut client, mut server, _) = connect(pair, 412);
    assert_eq!(
        pump(&mut client, &mut server),
        Err(Error::NoCommonGroup),
        "handshake_failure"
    );
    let suites = [DHE_RSA, Tls12CipherSuite::EcdheRsaAes128GcmSha256];
    let pair = pair_with(
        key_for(DHE_RSA),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&suites)
                .groups(&[NamedGroup::X25519, NamedGroup::Ffdhe4096])
        },
        |s| s.protocol_versions(TLS12).tls12_cipher_suites(&suites),
    );
    let (mut client, mut server, _) = connect(pair, 413);
    pump(&mut client, &mut server).expect("handshake");
    assert_eq!(client.tls12_cipher_suite(), Some(suites[1]));

    // A code point of the FFDHE range counts though the server does not
    // know it (RFC 7919 §4).
    let (mut client, mut server, _) = connect(default_pair(DHE_RSA), 414);
    let hello = rewrite_client_hello(&client.take_output(), |extensions| {
        let at = find(extensions, SUPPORTED_GROUPS);
        extensions[at].1 = alloc::vec![0, 4, 0, 0x1d, 0x01, 0xfc];
    });
    assert_eq!(server.receive(&hello, NOW), Err(Error::NoCommonGroup));
    let _ = client;

    // DHE_PSK needs a pre-shared key on the server as well as a group.
    let pair = pair_with(
        key_for(DHE_PSK),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[DHE_PSK])
                .psk(test_psk())
        },
        |s| s.protocol_versions(TLS12).tls12_cipher_suites(&[DHE_PSK]),
    );
    let (mut client, mut server, _) = connect(pair, 415);
    assert_eq!(
        pump(&mut client, &mut server),
        Err(Error::NoCommonCipherSuite)
    );
}

#[test]
fn every_handshake_has_a_fresh_key_pair_on_each_side() {
    // The server's public value differs from one handshake to the next
    // with one configuration and one generator seed for its certificate's
    // signatures: a key pair is made for each handshake and consumed by
    // its agreement, never kept (the Raccoon attack needs one kept).
    let pair = default_pair(DHE_RSA);
    let values = |seed: u64| {
        let (mut client, mut server, _) = connect(
            Pair {
                client: alloc::sync::Arc::clone(&pair.client),
                server: alloc::sync::Arc::clone(&pair.server),
                client_log: alloc::sync::Arc::clone(&pair.client_log),
                server_log: alloc::sync::Arc::clone(&pair.server_log),
            },
            seed,
        );
        server.receive(&client.take_output(), NOW).expect("hello");
        let flight = server.take_output();
        let ys = records(&flight)[2].1[4 + 2 + 256 + 2 + 1 + 2..][..256].to_vec();
        client.receive(&flight, NOW).expect("flight");
        let yc = records(&client.take_output())[0].1[6..][..256].to_vec();
        (ys, yc)
    };
    let (first_ys, first_yc) = values(420);
    let (second_ys, second_yc) = values(422);
    assert_ne!(first_ys, second_ys);
    assert_ne!(first_yc, second_yc);
}

#[test]
fn a_server_group_the_client_does_not_take_is_insufficient_security() {
    for (name, p, g) in [
        ("modp_1536", dh::Group::Modp1536.p(), &[2u8][..]),
        (
            "RFC 5114's 2048-bit group",
            dh::Group::Dh2048_256.p(),
            dh::Group::Dh2048_256.g(),
        ),
        (
            "ffdhe2048 with generator 5",
            dh::Group::Ffdhe2048.p(),
            &[5][..],
        ),
        (
            "a prime of 2047 bits",
            &dh::Group::Ffdhe2048.p()[1..],
            &[2][..],
        ),
    ] {
        let (mut client, _, _, flight) = first_flight(default_pair(DHE_PSK), 430);
        let forged = forge_psk_exchange(&flight, p, g, &[4]);
        assert_eq!(
            client.receive(&forged, NOW),
            Err(Error::InsufficientSecurity),
            "{name}"
        );
        let alert = records(&client.take_output()).pop().expect("an alert");
        assert_eq!(
            alert.1,
            [2, AlertDescription::InsufficientSecurity.code()],
            "{name}"
        );
    }
}

#[test]
fn an_ffdhe_group_the_client_did_not_offer_is_illegal_parameter() {
    // Unsigned, in DHE_PSK.
    let (mut client, _, _, flight) = first_flight(
        dhe_pair(DHE_PSK, &[NamedGroup::Ffdhe2048], &[NamedGroup::Ffdhe2048]),
        440,
    );
    let ffdhe3072 = dh::Group::Ffdhe3072;
    let forged = forge_psk_exchange(&flight, ffdhe3072.p(), ffdhe3072.g(), &[4]);
    assert_eq!(client.receive(&forged, NOW), Err(Error::IllegalParameter));

    // Signed, in DHE_RSA: the ClientHello the server read listed ffdhe4096
    // in place of the client's ffdhe2048, so the signature checks and the
    // group does not.
    let pair = dhe_pair(
        DHE_RSA,
        &[NamedGroup::Ffdhe2048],
        &[NamedGroup::Ffdhe2048, NamedGroup::Ffdhe4096],
    );
    let (mut client, mut server, _) = connect(pair, 441);
    let hello = rewrite_client_hello(&client.take_output(), |extensions| {
        let at = find(extensions, SUPPORTED_GROUPS);
        let data = &mut extensions[at].1;
        let last = data.len() - 2;
        data[last..].copy_from_slice(&0x0102u16.to_be_bytes());
    });
    server.receive(&hello, NOW).expect("hello");
    assert_eq!(
        client.receive(&server.take_output(), NOW),
        Err(Error::IllegalParameter)
    );
}

#[test]
fn a_server_value_out_of_range_or_out_of_the_subgroup_is_handshake_failure() {
    let group = dh::Group::Ffdhe2048;
    let mut long = alloc::vec![1];
    long.extend_from_slice(group.p());
    for (name, ys) in [
        ("0", alloc::vec![0]),
        ("1", alloc::vec![1]),
        ("p - 1", p_minus(group, 1)),
        ("p", group.p().to_vec()),
        ("over p", long),
        ("p - 2, a non-residue", p_minus(group, 2)),
    ] {
        let (mut client, _, _, flight) = first_flight(default_pair(DHE_PSK), 450);
        let forged = forge_psk_exchange(&flight, group.p(), group.g(), &ys);
        assert_eq!(
            client.receive(&forged, NOW),
            Err(Error::InvalidDhPublicKey),
            "{name}"
        );
        let alert = records(&client.take_output()).pop().expect("an alert");
        assert_eq!(
            alert.1,
            [2, AlertDescription::HandshakeFailure.code()],
            "{name}"
        );
    }
}

#[test]
fn a_client_value_out_of_range_or_out_of_the_subgroup_is_handshake_failure() {
    let group = dh::Group::Ffdhe2048;
    for suite in [DHE_RSA, DHE_PSK] {
        for (name, yc) in [
            ("1", alloc::vec![1]),
            ("p - 1", p_minus(group, 1)),
            ("p", group.p().to_vec()),
            ("p - 2, a non-residue", p_minus(group, 2)),
            ("256 zeros", alloc::vec![0; 256]),
        ] {
            let (mut client, mut server, _, flight) = first_flight(default_pair(suite), 460);
            client.receive(&flight, NOW).expect("the server's flight");
            let mut all = records(&client.take_output());
            let exchange = &mut all[0].1;
            assert_eq!(exchange[0], kind::CLIENT_KEY_EXCHANGE);
            // A PSK identity first in DHE_PSK.
            let at = if suite == DHE_PSK {
                4 + 2 + usize::from(u16::from_be_bytes([exchange[4], exchange[5]]))
            } else {
                4
            };
            exchange.truncate(at);
            exchange.extend_from_slice(&u16::try_from(yc.len()).expect("fits").to_be_bytes());
            exchange.extend_from_slice(&yc);
            let len = u32::try_from(exchange.len() - 4).expect("fits");
            exchange[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
            let forged: Vec<u8> = all
                .iter()
                .flat_map(|(content_type, fragment)| record(*content_type, fragment))
                .collect();
            assert_eq!(
                server.receive(&forged, NOW),
                Err(Error::InvalidDhPublicKey),
                "{suite:?} {name}"
            );
            let alert = records(&server.take_output()).pop().expect("an alert");
            assert_eq!(
                alert.1,
                [2, AlertDescription::HandshakeFailure.code()],
                "{suite:?} {name}"
            );
        }
    }
}

#[test]
fn a_missing_or_badly_signed_server_key_exchange_is_refused() {
    for (suite, at) in [(DHE_RSA, 2), (DHE_PSK, 1)] {
        let (mut client, _, _, flight) = first_flight(default_pair(suite), 470);
        let without: Vec<u8> = records(&flight)
            .into_iter()
            .enumerate()
            .filter(|(index, _)| *index != at)
            .flat_map(|(_, (content_type, fragment))| record(content_type, &fragment))
            .collect();
        assert_eq!(
            client.receive(&without, NOW),
            Err(Error::UnexpectedMessage),
            "{suite:?}"
        );
    }
    let (mut client, _, _, flight) = first_flight(default_pair(DHE_RSA), 471);
    let mut all = records(&flight);
    let exchange = &mut all[2].1;
    let last = exchange.len() - 1;
    exchange[last] ^= 1;
    let forged: Vec<u8> = all
        .iter()
        .flat_map(|(content_type, fragment)| record(*content_type, fragment))
        .collect();
    assert_eq!(client.receive(&forged, NOW), Err(Error::BadSignature));
}

#[test]
fn dhe_rsa_takes_a_client_certificate_and_dhe_psk_does_not() {
    for (suite, asks) in [(DHE_RSA, true), (DHE_PSK, false)] {
        let (certified, verifier) = super::identity(super::p256_key(480), 9);
        let pair = pair_with(
            key_for(suite),
            |c| {
                c.protocol_versions(TLS12)
                    .tls12_cipher_suites(&[suite])
                    .psk(test_psk())
                    .client_certificate(certified)
            },
            |s| {
                s.protocol_versions(TLS12)
                    .tls12_cipher_suites(&[suite])
                    .psk(test_psk())
                    .client_auth(crate::ClientAuth::Optional(verifier))
            },
        );
        let (_, _, _, flight) = first_flight(pair, 481);
        let kinds: Vec<u8> = records(&flight).iter().map(|(_, m)| m[0]).collect();
        assert_eq!(
            kinds.contains(&kind::CERTIFICATE_REQUEST),
            asks,
            "{suite:?}: {kinds:?}"
        );
    }
    // A CertificateRequest in DHE_PSK is unexpected.
    let (mut client, _, _, flight) = first_flight(default_pair(DHE_PSK), 482);
    let request = crate::tls12::message::encode_certificate_request(
        &[crate::tls12::message::RSA_SIGN],
        [0x0804],
        &[],
    )
    .expect("encodes");
    let mut forged = Vec::new();
    for (at, (content_type, fragment)) in records(&flight).into_iter().enumerate() {
        if at == 2 {
            forged.extend(record(22, &request));
        }
        forged.extend(record(content_type, &fragment));
    }
    assert_eq!(client.receive(&forged, NOW), Err(Error::UnexpectedMessage));
}
