//! TLS 1.3 over the FFDHE groups (RFC 9846 §4.3.8.1, §7.4.1, RFC 7919):
//! the groups a default client lists and shares, the group a server picks
//! by its tuples, as OpenSSL 4.1.1's server picks it, a HelloRetryRequest
//! for an FFDHE share, and the shares and secrets each side sends and
//! derives.

use alloc::vec::Vec;

use super::refusals::{find, record, records, rewrite_client_hello};
use super::{NOW, Pair, connect, ml_dsa_key, pair_with, pump};
use crate::extension::{KEY_SHARE, SUPPORTED_GROUPS};
use crate::{Error, NamedGroup, ServerConfigBuilder};

use NamedGroup::{
    Ffdhe2048, Ffdhe3072, Ffdhe4096, Ffdhe8192, SecP256r1MlKem768, SecP384r1MlKem1024, Secp256r1,
    Secp521r1, X448, X25519, X25519MlKem768,
};

/// The code points of a `u16` list's entries, after its two-byte length.
fn codes(list: &[u8]) -> Vec<u16> {
    list[2..]
        .chunks(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect()
}

/// The groups of the ClientHello in `flight`'s `supported_groups`, and the
/// groups and lengths of its key shares.
fn offered(flight: &[u8]) -> (Vec<u16>, Vec<(u16, usize)>) {
    let (_, fragment) = records(flight)
        .into_iter()
        .find(|(content_type, _)| *content_type == 22)
        .expect("a ClientHello");
    let mut listed = Vec::new();
    let mut shared = Vec::new();
    rewrite_client_hello(&record(22, &fragment), |extensions| {
        listed = codes(&extensions[find(extensions, SUPPORTED_GROUPS)].1);
        let data = &extensions[find(extensions, KEY_SHARE)].1[2..];
        let mut at = 0;
        while at < data.len() {
            let group = u16::from_be_bytes([data[at], data[at + 1]]);
            let len = usize::from(u16::from_be_bytes([data[at + 2], data[at + 3]]));
            shared.push((group, len));
            at += 4 + len;
        }
    });
    (listed, shared)
}

#[test]
fn a_default_client_lists_ffdhe2048_and_ffdhe3072_last_and_shares_neither() {
    // OpenSSL 4.1.1's default ClientHello lists X25519MLKEM768,
    // SecP256r1MLKEM768, curveSM2MLKEM768, x25519, secp256r1, x448,
    // secp384r1, secp521r1, curveSM2, ffdhe2048, ffdhe3072, and shares
    // X25519MLKEM768 and x25519.
    let (mut client, _, _) = connect(pair_with(ml_dsa_key(60), |c| c, |s| s), 600);
    let (listed, shared) = offered(&client.take_output());
    let expected: Vec<u16> = [
        X25519MlKem768,
        SecP256r1MlKem768,
        SecP384r1MlKem1024,
        X25519,
        Secp256r1,
        X448,
        NamedGroup::Secp384r1,
        Secp521r1,
        Ffdhe2048,
        Ffdhe3072,
    ]
    .iter()
    .map(|group| group.code())
    .collect();
    assert_eq!(listed, expected);
    assert_eq!(shared, [(0x11ec, 1216), (0x001d, 32)]);
}

#[test]
fn an_ffdhe_share_is_the_public_value_at_the_length_of_the_prime() {
    for (group, len) in [
        (Ffdhe2048, 256),
        (Ffdhe3072, 384),
        (Ffdhe4096, 512),
        (NamedGroup::Ffdhe6144, 768),
        (Ffdhe8192, 1024),
    ] {
        let pair = pair_with(
            ml_dsa_key(61),
            |c| c.groups(&[group]).key_shares(&[group]),
            |s| s.groups(&[group]),
        );
        let (mut client, mut server, _) = connect(pair, 610);
        let hello = client.take_output();
        assert_eq!(offered(&hello).1, [(group.code(), len)], "{group}");
        server.receive(&hello, NOW).expect("a ServerHello");
        let flight = server.take_output();
        let server_hello = &records(&flight)[0].1;
        // The ServerHello's key_share is its last extension: the group, the
        // share's length, and the share.
        let tail = &server_hello[server_hello.len() - len - 4..];
        assert_eq!(&tail[..2], &group.code().to_be_bytes(), "{group}");
        assert_eq!(usize::from(u16::from_be_bytes([tail[2], tail[3]])), len);
        client.receive(&flight, NOW).expect("the flight");
        pump(&mut client, &mut server).expect("handshake");
        assert_eq!((client.group(), server.group()), (Some(group), Some(group)));
    }
}

/// A client listing `groups` with shares for `shares`, against a server
/// set up by `server`.
fn picked(
    groups: &[NamedGroup],
    shares: &[NamedGroup],
    server: impl FnOnce(ServerConfigBuilder) -> ServerConfigBuilder,
) -> Result<(NamedGroup, bool), Error> {
    let pair: Pair = pair_with(
        ml_dsa_key(62),
        |c| c.groups(groups).key_shares(shares),
        server,
    );
    let (mut client, mut server, _) = connect(pair, 620);
    pump(&mut client, &mut server)?;
    let group = server.group().ok_or(Error::NoCommonGroup)?;
    assert_eq!(client.group(), Some(group));
    assert_eq!(client.hello_retried(), server.hello_retried());
    Ok((group, server.hello_retried()))
}

/// A client's groups, its shares, and the group a server answers with and
/// whether after a HelloRetryRequest, or `None` for no group in common.
type Case = (
    &'static [NamedGroup],
    &'static [NamedGroup],
    Option<(NamedGroup, bool)>,
);

/// A server of OpenSSL's default.
fn default(server: ServerConfigBuilder) -> ServerConfigBuilder {
    server
}

#[test]
fn a_server_picks_by_tuple_then_by_the_clients_order_as_openssl_does() {
    // Each row is a case run against `openssl s_server` 4.1.1 and 3.5.10
    // (docs/research/tls13-oracle.md, "FFDHE"), with the oracle's answer:
    // the group, and whether it came after a HelloRetryRequest.
    let retry = true;
    let cases: [Case; 16] = [
        // An FFDHE share alone, in the default tuple of FFDHE groups.
        (&[Ffdhe2048], &[Ffdhe2048], Some((Ffdhe2048, !retry))),
        (&[Ffdhe3072], &[Ffdhe3072], Some((Ffdhe3072, !retry))),
        // Not a default group.
        (&[Ffdhe4096], &[Ffdhe4096], None),
        // An FFDHE share loses to a stronger tuple the client lists.
        (&[Ffdhe2048, X25519], &[Ffdhe2048], Some((X25519, retry))),
        (
            &[Ffdhe2048, Secp521r1],
            &[Ffdhe2048],
            Some((Secp521r1, retry)),
        ),
        (
            &[Ffdhe2048, SecP256r1MlKem768],
            &[Ffdhe2048],
            Some((SecP256r1MlKem768, retry)),
        ),
        (&[X25519, Ffdhe2048], &[X25519], Some((X25519, !retry))),
        (
            &[Ffdhe2048, X25519],
            &[Ffdhe2048, X25519],
            Some((X25519, !retry)),
        ),
        // Within a tuple the client's share, in its order.
        (
            &[Ffdhe3072, Ffdhe2048],
            &[Ffdhe3072],
            Some((Ffdhe3072, !retry)),
        ),
        (
            &[Secp256r1, X25519],
            &[Secp256r1],
            Some((Secp256r1, !retry)),
        ),
        (&[Secp521r1, X448], &[Secp521r1], Some((Secp521r1, !retry))),
        // The share wins over a group the client lists before it there.
        (
            &[X25519, Secp256r1],
            &[Secp256r1],
            Some((Secp256r1, !retry)),
        ),
        (
            &[Ffdhe2048, Ffdhe3072],
            &[Ffdhe3072],
            Some((Ffdhe3072, !retry)),
        ),
        // The stronger tuple without a share: a HelloRetryRequest.
        (&[X448, X25519], &[X448], Some((X25519, retry))),
        (&[X448, Secp256r1], &[X448], Some((Secp256r1, retry))),
        (
            &[X25519, X25519MlKem768],
            &[X25519],
            Some((X25519MlKem768, retry)),
        ),
    ];
    for (groups, shares, expected) in cases {
        let got = picked(groups, shares, default).ok();
        assert_eq!(got, expected, "{groups:?} sharing {shares:?}");
    }
}

#[test]
fn a_server_of_one_tuple_takes_the_clients_share_and_tuples_rank_it() {
    // `-groups ffdhe2048:ffdhe3072` against a client sharing both, ffdhe3072
    // first: the client's order, as OpenSSL's server takes it.
    let one = |s: ServerConfigBuilder| s.groups(&[Ffdhe2048, Ffdhe3072]);
    assert_eq!(
        picked(&[Ffdhe3072, Ffdhe2048], &[Ffdhe3072, Ffdhe2048], one),
        Ok((Ffdhe3072, false))
    );
    // `-groups x25519:ffdhe2048` takes the client's ffdhe2048 share;
    // `-groups x25519/ffdhe2048` asks for x25519.
    let flat = |s: ServerConfigBuilder| s.groups(&[X25519, Ffdhe2048]);
    let ranked = |s: ServerConfigBuilder| s.group_tuples(&[&[X25519], &[Ffdhe2048]]);
    assert_eq!(
        picked(&[Ffdhe2048, X25519], &[Ffdhe2048], flat),
        Ok((Ffdhe2048, false))
    );
    assert_eq!(
        picked(&[Ffdhe2048, X25519], &[Ffdhe2048], ranked),
        Ok((X25519, true))
    );
    // `-groups ffdhe2048:ffdhe3072` against a client sharing x448 and
    // listing ffdhe3072: a HelloRetryRequest for it; and against one that
    // lists x448, ffdhe3072, and ffdhe2048 and shares ffdhe2048, that.
    assert_eq!(
        picked(&[X448, Ffdhe3072], &[X448], one),
        Ok((Ffdhe3072, true))
    );
    assert_eq!(
        picked(&[X448, Ffdhe3072, Ffdhe2048], &[Ffdhe2048], one),
        Ok((Ffdhe2048, false))
    );
}

#[test]
fn a_client_listing_an_ffdhe_group_it_did_not_share_is_asked_for_it() {
    // A default client against `s_server -groups ffdhe2048`.
    let pair = pair_with(ml_dsa_key(63), |c| c, |s| s.groups(&[Ffdhe2048]));
    let (mut client, mut server, _) = connect(pair, 630);
    server.receive(&client.take_output(), NOW).expect("retry");
    client
        .receive(&server.take_output(), NOW)
        .expect("second ClientHello");
    let second = client.take_output();
    let (_, shared) = offered(&second);
    assert_eq!(shared, [(Ffdhe2048.code(), 256)]);
    server.receive(&second, NOW).expect("a ServerHello");
    pump(&mut client, &mut server).expect("handshake");
    assert!(client.hello_retried() && server.hello_retried());
    assert_eq!(client.group(), Some(Ffdhe2048));
}

#[test]
fn a_client_that_refuses_the_servers_share_still_names_its_group() {
    // `s_client` prints the group of a ServerHello whose share it refused
    // (`Negotiated TLS1.3 group: ffdhe2048`), so the connection keeps it.
    let pair = pair_with(
        ml_dsa_key(65),
        |c| c.groups(&[Ffdhe2048]).key_shares(&[Ffdhe2048]),
        |s| s.groups(&[Ffdhe2048]),
    );
    let (mut client, mut server, _) = connect(pair, 650);
    server
        .receive(&client.take_output(), NOW)
        .expect("a ServerHello");
    let mut flight = server.take_output();
    // The ServerHello's share ends its first record: make its Y = 1.
    let end = 5 + usize::from(u16::from_be_bytes([flight[3], flight[4]]));
    flight[end - 256..end - 1].fill(0);
    flight[end - 1] = 1;
    assert_eq!(client.receive(&flight, NOW), Err(Error::InvalidKeyShare));
    assert_eq!(client.group(), Some(Ffdhe2048));
}

#[test]
fn tuples_must_each_hold_a_group_and_name_each_group_once() {
    for tuples in [
        &[&[X25519][..], &[]][..],
        &[&[][..], &[X25519]],
        &[&[X25519, Ffdhe2048][..], &[Ffdhe2048]],
        &[],
    ] {
        let built = crate::ServerConfig::builder(alloc::vec![super::identity(ml_dsa_key(64), 3).0])
            .group_tuples(tuples)
            .build();
        assert_eq!(built.err(), Some(Error::InvalidConfig), "{tuples:?}");
    }
}
