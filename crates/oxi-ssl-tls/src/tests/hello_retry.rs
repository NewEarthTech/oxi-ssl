//! The HelloRetryRequest rules (§4.2.4, §4.3.2, §4.3.8, §4.3.10): what a
//! server checks in the second ClientHello, and what a client checks in a
//! HelloRetryRequest and in the ServerHello after it. Each refusal is
//! `illegal_parameter`.

use alloc::vec::Vec;

use super::refusals::{
    ClientHelloParts, alert, find, record, records, rewrite_client_hello_parts,
    rewrite_server_hello, single_group,
};
use super::{NOW, Pair, connect, ml_dsa_key, pair_with};
use crate::extension::{COOKIE, EARLY_DATA, KEY_SHARE, SUPPORTED_VERSIONS};
use crate::message::HELLO_RETRY_RANDOM;
use crate::{AlertDescription, CipherSuite, Error, NamedGroup};

const REFUSED: Result<(), (Error, AlertDescription)> =
    Err((Error::IllegalParameter, AlertDescription::IllegalParameter));

/// A client with an x25519 share and secp256r1 as well, against a server
/// that takes only secp256r1: the HelloRetryRequest asks for a secp256r1
/// share and carries no cookie.
fn group_retry() -> Pair {
    pair_with(
        ml_dsa_key(30),
        |c| {
            c.groups(&[NamedGroup::X25519, NamedGroup::Secp256r1])
                .key_shares(&[NamedGroup::X25519])
        },
        |s| s.groups(&[NamedGroup::Secp256r1]),
    )
}

/// A client with an x25519 share and ffdhe2048 as well, against a server
/// that takes only ffdhe2048.
fn ffdhe_retry() -> Pair {
    pair_with(
        ml_dsa_key(30),
        |c| {
            c.groups(&[NamedGroup::X25519, NamedGroup::Ffdhe2048])
                .key_shares(&[NamedGroup::X25519])
        },
        |s| s.groups(&[NamedGroup::Ffdhe2048]),
    )
}

/// A server that answers every first ClientHello with a cookie, and asks
/// for no share.
fn cookie_retry() -> Pair {
    pair_with(ml_dsa_key(30), |c| c, |s| s.hello_retry_cookie(true))
}

/// Runs a handshake to the second ClientHello, lets `change` rewrite it,
/// and returns what the server did: go on, or end with an error and the
/// alert it sent.
fn second_hello(
    pair: Pair,
    change: impl FnOnce(&mut ClientHelloParts),
) -> Result<(), (Error, AlertDescription)> {
    let (mut client, mut server, _) = connect(pair, 140);
    server.receive(&client.take_output(), NOW).expect("retry");
    client
        .receive(&server.take_output(), NOW)
        .expect("second ClientHello");
    let output = records(&client.take_output());
    let mut change = Some(change);
    let mut bytes = Vec::new();
    for (content_type, fragment) in &output {
        bytes.extend(if *content_type == 22 {
            rewrite_client_hello_parts(
                &record(22, fragment),
                change.take().expect("one ClientHello"),
            )
        } else {
            record(*content_type, fragment)
        });
    }
    match server.receive(&bytes, NOW) {
        Ok(()) => {
            assert!(server.has_output(), "a ServerHello");
            Ok(())
        }
        Err(error) => Err((error, alert(&server.take_output(), None))),
    }
}

/// A `key_share` list of `entries`.
fn shares(entries: &[(NamedGroup, Vec<u8>)]) -> Vec<u8> {
    let mut list = Vec::new();
    for (group, key) in entries {
        list.extend(group.code().to_be_bytes());
        list.extend(u16::try_from(key.len()).expect("fits").to_be_bytes());
        list.extend(key);
    }
    let mut data = u16::try_from(list.len())
        .expect("fits")
        .to_be_bytes()
        .to_vec();
    data.extend(list);
    data
}

fn share_data(hello: &mut ClientHelloParts) -> &mut Vec<u8> {
    let at = find(&hello.extensions, KEY_SHARE);
    &mut hello.extensions[at].1
}

#[test]
fn an_unchanged_second_client_hello_goes_on() {
    assert_eq!(second_hello(group_retry(), |_| {}), Ok(()));
    assert_eq!(second_hello(cookie_retry(), |_| {}), Ok(()));
}

#[test]
fn the_cookie_must_come_back_unchanged_and_only_when_sent() {
    let dropped = second_hello(cookie_retry(), |hello| {
        hello.extensions.retain(|(code, _)| *code != COOKIE);
    });
    let changed = second_hello(cookie_retry(), |hello| {
        let at = find(&hello.extensions, COOKIE);
        let last = hello.extensions[at].1.len() - 1;
        hello.extensions[at].1[last] ^= 1;
    });
    let added = second_hello(group_retry(), |hello| {
        hello.extensions.push((COOKIE, alloc::vec![0, 1, 9]));
    });
    assert_eq!((dropped, changed, added), (REFUSED, REFUSED, REFUSED));
}

#[test]
fn the_random_and_the_session_id_must_not_change() {
    let random = second_hello(group_retry(), |hello| hello.random[0] ^= 1);
    let session_id = second_hello(group_retry(), |hello| hello.session_id[0] ^= 1);
    assert_eq!((random, session_id), (REFUSED, REFUSED));
}

#[test]
fn the_second_client_hello_holds_one_share_of_the_group_asked_for() {
    let extra = second_hello(group_retry(), |hello| {
        let data = share_data(hello);
        let asked = data[2..].to_vec();
        let mut both = shares(&[(NamedGroup::X25519, alloc::vec![9; 32])]);
        both.extend(asked);
        let len = u16::try_from(both.len() - 2).expect("fits").to_be_bytes();
        both[..2].copy_from_slice(&len);
        *data = both;
    });
    let other = second_hello(group_retry(), |hello| {
        *share_data(hello) = shares(&[(NamedGroup::X25519, alloc::vec![9; 32])]);
    });
    assert_eq!((extra, other), (REFUSED, REFUSED));
}

#[test]
fn an_ffdhe_retry_is_answered_once_with_a_share_of_its_group() {
    // The share the server asked for goes on; the first ClientHello's
    // share again, or none, is refused, never asked for a second time.
    assert_eq!(second_hello(ffdhe_retry(), |_| {}), Ok(()));
    let again = second_hello(ffdhe_retry(), |hello| {
        *share_data(hello) = shares(&[(NamedGroup::X25519, alloc::vec![9; 32])]);
    });
    let none = second_hello(ffdhe_retry(), |hello| *share_data(hello) = shares(&[]));
    assert_eq!((again, none), (REFUSED, REFUSED));
}

#[test]
fn the_second_client_hello_offers_no_early_data() {
    let refused = second_hello(group_retry(), |hello| {
        hello.extensions.push((EARLY_DATA, Vec::new()));
    });
    assert_eq!(refused, REFUSED);
}

#[test]
fn the_second_client_hello_keeps_the_suite_the_server_chose() {
    // The server prefers TLS_AES_256_GCM_SHA384.
    let refused = second_hello(group_retry(), |hello| {
        hello.suites = alloc::vec![CipherSuite::Aes128GcmSha256.code()];
    });
    assert_eq!(refused, REFUSED);
}

/// The first record of `bytes`, a ServerHello, as its own record.
fn first_record(bytes: &[u8]) -> Vec<u8> {
    let (content_type, fragment) = &records(bytes)[0];
    record(*content_type, fragment)
}

#[test]
fn a_hello_retry_request_with_neither_a_group_nor_a_cookie_is_refused() {
    let (mut client, mut server, _) = connect(single_group(NamedGroup::X25519), 141);
    server.receive(&client.take_output(), NOW).expect("flight");
    let retry = rewrite_server_hello(&first_record(&server.take_output()), |hello| {
        hello.random = HELLO_RETRY_RANDOM;
        hello
            .extensions
            .retain(|(code, _)| *code == SUPPORTED_VERSIONS);
    });
    let error = client.receive(&retry, NOW).expect_err("refused");
    assert_eq!(
        (error, alert(&client.take_output(), None)),
        (
            Error::HelloRetryUnchanged,
            AlertDescription::IllegalParameter
        )
    );
}

/// Runs a handshake through the second ClientHello, lets `change` rewrite
/// the ServerHello that answers it, and returns the client's error and
/// alert.
fn server_hello_after_retry(
    pair: Pair,
    change: impl FnOnce(&mut super::refusals::ServerHelloParts),
) -> (Error, AlertDescription) {
    let (mut client, mut server, _) = connect(pair, 142);
    server.receive(&client.take_output(), NOW).expect("retry");
    client
        .receive(&server.take_output(), NOW)
        .expect("second ClientHello");
    server
        .receive(&client.take_output(), NOW)
        .expect("ServerHello");
    let server_hello = rewrite_server_hello(&first_record(&server.take_output()), change);
    let error = client.receive(&server_hello, NOW).expect_err("refused");
    (error, alert(&client.take_output(), None))
}

#[test]
fn the_server_hello_after_a_retry_keeps_its_suite_and_group() {
    let suite = server_hello_after_retry(cookie_retry(), |hello| {
        hello.suite = CipherSuite::Aes128GcmSha256.code();
    });
    assert_eq!(
        suite,
        (Error::IllegalParameter, AlertDescription::IllegalParameter)
    );
    // The retry asked for secp256r1; the first ClientHello's x25519 share
    // is gone.
    let group = server_hello_after_retry(group_retry(), |hello| {
        let at = find(&hello.extensions, KEY_SHARE);
        let data = &mut hello.extensions[at].1;
        *data = NamedGroup::X25519.code().to_be_bytes().to_vec();
        data.extend(32u16.to_be_bytes());
        data.extend([9; 32]);
    });
    assert_eq!(
        group,
        (Error::UnofferedGroup, AlertDescription::IllegalParameter)
    );
}
