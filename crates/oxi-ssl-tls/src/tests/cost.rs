//! What a hostile ClientHello costs a server next to a normal one. A
//! ClientHello at the size limit, its lists as long as they can be, must
//! cost about what a normal handshake does.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use std::time::{Duration, Instant};

use super::refusals::rewrite_client_hello;
use super::{NOW, connect, ml_dsa_key, pair_with};
use crate::codec::Writer;
use crate::extension::{KEY_SHARE, PRE_SHARED_KEY, SUPPORTED_GROUPS};
use crate::test_support::TestRng;
use crate::{Connection, MemorySessionStore, NamedGroup, ServerConfig, TicketKey};

/// The data of extension `code`.
fn data(extensions: &mut [(u16, Vec<u8>)], code: u16) -> &mut Vec<u8> {
    let (_, data) = extensions
        .iter_mut()
        .find(|(seen, _)| *seen == code)
        .expect("extension present");
    data
}

/// Replaces a list with a two-byte length by `items`.
fn set_list(data: &mut Vec<u8>, items: &[u8]) {
    let len = u16::try_from(items.len()).expect("fits");
    *data = len.to_be_bytes().to_vec();
    data.extend_from_slice(items);
}

/// The ClientHello in `hello` with its extension block filled to the limit
/// with empty extensions of unknown types, ahead of its own.
fn many_extensions(hello: &[u8]) -> Vec<u8> {
    rewrite_client_hello(hello, |extensions| {
        let own = core::mem::take(extensions);
        let mut used: usize = own.iter().map(|(_, data)| data.len() + 4).sum();
        let mut code = 0x1000u16;
        while used + 4 < 0xffff {
            extensions.push((code, Vec::new()));
            code += 1;
            used += 4;
        }
        extensions.extend(own);
    })
}

/// The ClientHello in `hello` offering 16,000 unknown groups and 6,000
/// one-byte shares for them, ahead of its own group and share.
fn many_shares(hello: &[u8]) -> Vec<u8> {
    rewrite_client_hello(hello, |extensions| {
        let groups = data(extensions, SUPPORTED_GROUPS);
        let mut list: Vec<u8> = (0..16_000u16)
            .flat_map(|i| (0x2000 + i).to_be_bytes())
            .collect();
        list.extend_from_slice(&groups[2..]);
        set_list(groups, &list);
        let shares = data(extensions, KEY_SHARE);
        let mut list: Vec<u8> = (0..6_000u16)
            .flat_map(|i| {
                let [high, low] = (0x2000 + 15_999 - i).to_be_bytes();
                [high, low, 0, 1, 7]
            })
            .collect();
        list.extend_from_slice(&shares[2..]);
        set_list(shares, &list);
    })
}

/// The ClientHello in `hello` with a `pre_shared_key` that fills the rest
/// of its extension block: identities of `ticket_len` bytes, each starting
/// with the server's ticket key name `name`, so the server tries to open
/// every one, and a 32-byte binder for each. It returns the ClientHello and
/// how many identities it offers.
fn many_identities(hello: &[u8], name: [u8; 16], ticket_len: usize) -> (Vec<u8>, usize) {
    let mut count = 0;
    let hello = rewrite_client_hello(hello, |extensions| {
        let used: usize = extensions.iter().map(|(_, data)| data.len() + 4).sum();
        let room = 0xffff - used - 4 - 2 - 2;
        count = room / (2 + ticket_len + 4 + 1 + 32);
        let mut ticket = alloc::vec![0x5a; ticket_len];
        ticket[..16].copy_from_slice(&name);
        let mut w = Writer::new();
        w.vec16(|w| {
            for index in 0..count {
                ticket[16..20].copy_from_slice(&(index as u32).to_be_bytes());
                w.vec16(|w| w.bytes(&ticket));
                w.u32(0);
            }
        });
        w.vec16(|w| {
            for _ in 0..count {
                w.vec8(|w| w.bytes(&[0; 32]));
            }
        });
        extensions.push((PRE_SHARED_KEY, w.finish().expect("fits")));
    });
    (hello, count)
}

/// The handshake message of the one oversized record in `bytes`, in
/// records of at most 2^14 bytes.
fn reframe(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for fragment in bytes[5..].chunks(1 << 14) {
        out.extend_from_slice(&[22, 3, 1]);
        out.extend_from_slice(&u16::try_from(fragment.len()).expect("fits").to_be_bytes());
        out.extend_from_slice(fragment);
    }
    out
}

/// How long a fresh server takes to answer `hello`.
fn answer_time(config: &Arc<ServerConfig>, hello: &[u8]) -> Duration {
    let mut server = Connection::server(Arc::clone(config), Box::new(TestRng::new(3)));
    let start = Instant::now();
    server.receive(hello, NOW).expect("answers");
    let elapsed = start.elapsed();
    assert!(server.has_output(), "a ServerHello");
    elapsed
}

#[test]
fn a_client_hello_at_the_size_limit_costs_about_a_normal_handshake() {
    let pair = pair_with(
        ml_dsa_key(30),
        |c| {
            c.groups(&[NamedGroup::X25519])
                .key_shares(&[NamedGroup::X25519])
        },
        |s| s.groups(&[NamedGroup::X25519]),
    );
    let (mut client, _, pair) = connect(pair, 1);
    let normal = client.take_output();
    let hostile = [
        ("16,383 extensions", reframe(&many_extensions(&normal))),
        ("6,000 shares", reframe(&many_shares(&normal))),
    ];
    // Alternate, and keep each one's fastest run, so that load on the
    // machine counts against neither.
    let mut fastest_normal = Duration::MAX;
    let mut fastest = [Duration::MAX; 2];
    for _ in 0..7 {
        fastest_normal = fastest_normal.min(answer_time(&pair.server, &normal));
        for ((_, hello), best) in hostile.iter().zip(&mut fastest) {
            *best = (*best).min(answer_time(&pair.server, hello));
        }
    }
    for ((name, hello), time) in hostile.iter().zip(fastest) {
        std::eprintln!(
            "{name}, {} bytes: {time:?}; a normal ClientHello, {} bytes: {fastest_normal:?}",
            hello.len(),
            normal.len()
        );
        assert!(hello.len() > 60_000, "{name}");
        assert!(
            time < fastest_normal * 3,
            "{name}: {time:?} against {fastest_normal:?} for a normal ClientHello"
        );
    }
}

#[test]
fn a_client_hello_full_of_psk_identities_costs_about_a_normal_handshake() {
    let name = [7u8; 16];
    let store = alloc::sync::Arc::new(MemorySessionStore::new(1));
    let pair = pair_with(
        ml_dsa_key(31),
        |c| {
            c.groups(&[NamedGroup::X25519])
                .key_shares(&[NamedGroup::X25519])
                .session_store(store)
        },
        |s| {
            s.groups(&[NamedGroup::X25519])
                .ticket_key(TicketKey::new(name, &[8; 32]))
        },
    );
    let (mut client, _, pair) = connect(pair, 2);
    let normal = client.take_output();
    let hostile: Vec<(String, Vec<u8>)> = [44usize, 200, 4000, 65_000]
        .into_iter()
        .map(|ticket_len| {
            let (hello, count) = many_identities(&normal, name, ticket_len);
            let label = alloc::format!("{count} identities of {ticket_len} bytes");
            (label, reframe(&hello))
        })
        .collect();
    let mut fastest_normal = Duration::MAX;
    let mut fastest = alloc::vec![Duration::MAX; hostile.len()];
    for _ in 0..7 {
        fastest_normal = fastest_normal.min(answer_time(&pair.server, &normal));
        for ((_, hello), best) in hostile.iter().zip(&mut fastest) {
            *best = (*best).min(answer_time(&pair.server, hello));
        }
    }
    // The server tries the first 8 identities, so many small ones cost
    // about what a normal ClientHello does; a few long ones cost the
    // AES-GCM check of their bytes, linear in the ClientHello's length.
    for (((name, hello), time), many) in hostile.iter().zip(fastest).zip([true, true, false, false])
    {
        let extra = time.saturating_sub(fastest_normal);
        std::eprintln!(
            "{name}, {} bytes: {time:?}, {:.1} ns a byte over a normal ClientHello, {} bytes: {fastest_normal:?}",
            hello.len(),
            extra.as_nanos() as f64 / hello.len() as f64,
            normal.len()
        );
        assert!(hello.len() > 60_000, "{name}");
        if many {
            assert!(
                time < fastest_normal * 3,
                "{name}: {time:?} against {fastest_normal:?} for a normal ClientHello"
            );
        }
        assert!(
            extra < Duration::from_nanos(50) * u32::try_from(hello.len()).expect("fits"),
            "{name}: {extra:?} over a normal ClientHello"
        );
    }
}
