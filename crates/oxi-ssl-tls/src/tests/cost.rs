//! What a hostile ClientHello costs a server. A ClientHello at the size
//! limit, its lists as long as they can be, must cost a server time linear
//! in its length: four times the entries, at most four times the time.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use std::time::{Duration, Instant};

use super::refusals::rewrite_client_hello;
use super::{NOW, connect, p256_key, pair_with};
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

/// The ClientHello in `hello` with `count` empty extensions of unknown
/// types ahead of its own; 16,000 come close to filling its extension
/// block.
fn many_extensions(hello: &[u8], count: u16) -> Vec<u8> {
    rewrite_client_hello(hello, |extensions| {
        let own = core::mem::take(extensions);
        extensions.extend((0..count).map(|index| (0x1000 + index, Vec::new())));
        extensions.extend(own);
    })
}

/// The ClientHello in `hello` offering `groups` unknown groups and
/// `shares` one-byte shares for them, ahead of its own group and share;
/// 16,000 and 6,000 come close to filling it.
fn many_shares(hello: &[u8], groups: u16, shares: u16) -> Vec<u8> {
    rewrite_client_hello(hello, |extensions| {
        let list_of_groups = data(extensions, SUPPORTED_GROUPS);
        let mut list: Vec<u8> = (0..groups)
            .flat_map(|i| (0x2000 + i).to_be_bytes())
            .collect();
        list.extend_from_slice(&list_of_groups[2..]);
        set_list(list_of_groups, &list);
        let list_of_shares = data(extensions, KEY_SHARE);
        let mut list: Vec<u8> = (0..shares)
            .flat_map(|i| {
                let [high, low] = (0x2000 + groups - 1 - i).to_be_bytes();
                [high, low, 0, 1, 7]
            })
            .collect();
        list.extend_from_slice(&list_of_shares[2..]);
        set_list(list_of_shares, &list);
    })
}

/// The ClientHello in `hello` with a `pre_shared_key` that fills the rest
/// of its extension block: identities of `ticket_len` bytes, each starting
/// with the server's ticket key name `name` and carrying the header of a
/// TLS 1.3 ticket of TLS_AES_128_GCM_SHA256, so the server tries to open
/// every one, and a 32-byte binder for each: as many as fit, divided by
/// `divisor`. It returns the ClientHello and how many identities it
/// offers.
fn many_identities(
    hello: &[u8],
    name: [u8; 16],
    ticket_len: usize,
    divisor: usize,
) -> (Vec<u8>, usize) {
    let mut count = 0;
    let hello = rewrite_client_hello(hello, |extensions| {
        let used: usize = extensions.iter().map(|(_, data)| data.len() + 4).sum();
        let room = 0xffff - used - 4 - 2 - 2;
        count = room / (2 + ticket_len + 4 + 1 + 32) / divisor;
        let mut ticket = alloc::vec![0x5a; ticket_len];
        ticket[..16].copy_from_slice(&name);
        ticket[28..31].copy_from_slice(&[1, 0x13, 0x01]);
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

/// How many times its time a hostile list may cost at four times its
/// entries.
///
/// Work linear in the entries costs at most four times as much at four
/// times the entries, and less, as both carry the handshake's fixed cost
/// (1.3 to 3.0 times here); work quadratic in them costs sixteen times as
/// much once it outweighs that cost. Before the handshake fix round,
/// duplicate checks that scanned every earlier entry made a 64 KB
/// ClientHello cost 150 times a normal one, and a quadratic scan planted in
/// the set of codes (a vectorized search of the codes seen, about the
/// cheapest quadratic parser there is) costs 7.7 times for extensions and
/// 12.8 for TLS 1.2's groups, and fails. Twice the
/// entries left too little room: linear work measured up to 2.1 times
/// there on a loaded machine, and the planted parser 3.1. Bounding the
/// growth, not a multiple of a normal ClientHello, leaves out how fast the
/// machine's handshake signature is: a fixed multiple failed on a macOS
/// runner with fast signatures and a linear parser (10.6 times a normal
/// ClientHello against a bound of 10).
///
/// The servers sign with P-256, whose signature takes the same time for
/// every ClientHello. An ML-DSA signature, which the first version of these
/// tests used, repeats its rejection loop a number of times that depends
/// on the message, so two ClientHellos' handshakes could differ by twice
/// the time of the parsing they measured: 2,000 extensions cost more than
/// 8,000.
const GROWTH: u32 = 6;

/// How many interleaved runs make one round. Each input keeps its fastest
/// time over every round, so that load on the machine counts against none
/// of them.
const RUNS: usize = 15;

/// How long a test may go on looking for a quiet machine. A test stops
/// after the first round in which every hostile list is within its bound,
/// and fails only when [`MIN_ROUNDS`] rounds have run, and this long, with
/// one out of bound: a busy machine slows some runs, or a stretch of
/// seconds, but not every run of every round for this long, while work
/// that grows faster than the ClientHello stays over the bound in each. A
/// round of a quadratic parser takes seconds, so it fails after its eight
/// rounds.
const PATIENCE: Duration = Duration::from_secs(20);

/// The fewest rounds a test runs before it may fail.
const MIN_ROUNDS: usize = 8;

/// Held while a cost test times, so that the cost tests, which run in
/// parallel threads of one process, do not slow one another.
static TIMING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// One hostile list: its name, and the ClientHello carrying it at a
/// quarter of its entries and at all of them.
type Hostile = (String, Vec<u8>, Vec<u8>);

/// Times a fresh server answering `normal` and each ClientHello of
/// `hostile`, in interleaved runs after one untimed answer of each, round
/// after round until every hostile list's fastest time at all its entries
/// is under [`GROWTH`] times its fastest at a quarter of them, or
/// [`MIN_ROUNDS`] rounds and [`PATIENCE`] have gone by. It prints what each
/// cost, beside a normal ClientHello, and checks the bounds.
fn check_growth(config: &Arc<ServerConfig>, normal: &[u8], hostile: &[Hostile]) {
    let _alone = TIMING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    answer_time(config, normal);
    for (_, quarter, full) in hostile {
        answer_time(config, quarter);
        answer_time(config, full);
    }
    let mut fastest_normal = Duration::MAX;
    let mut fastest = alloc::vec![(Duration::MAX, Duration::MAX); hostile.len()];
    let mut rounds = 0;
    let within = |fastest: &[(Duration, Duration)]| {
        fastest
            .iter()
            .all(|&(quarter, full)| full < quarter * GROWTH)
    };
    let started = Instant::now();
    while rounds == 0
        || (!within(&fastest) && (rounds < MIN_ROUNDS || started.elapsed() < PATIENCE))
    {
        for _ in 0..RUNS {
            fastest_normal = fastest_normal.min(answer_time(config, normal));
            for ((_, quarter, full), (best_quarter, best_full)) in hostile.iter().zip(&mut fastest)
            {
                *best_quarter = (*best_quarter).min(answer_time(config, quarter));
                *best_full = (*best_full).min(answer_time(config, full));
            }
        }
        rounds += 1;
    }
    for ((name, quarter, full), &(quarter_time, full_time)) in hostile.iter().zip(&fastest) {
        std::eprintln!(
            "{name}: {} bytes {full_time:?}, a quarter of it, {} bytes, {quarter_time:?}: {:.2} times; a normal ClientHello, {} bytes, {fastest_normal:?} ({rounds} rounds)",
            full.len(),
            quarter.len(),
            full_time.as_secs_f64() / quarter_time.as_secs_f64(),
            normal.len()
        );
        assert!(full.len() > 60_000, "{name}");
        assert!(
            full_time < quarter_time * GROWTH,
            "{name}: {full_time:?} against {quarter_time:?} at a quarter of its entries, the fastest of {} runs each",
            rounds * RUNS
        );
    }
}

#[test]
fn a_client_hello_at_the_size_limit_costs_time_linear_in_its_length() {
    let pair = pair_with(
        p256_key(30),
        |c| {
            c.groups(&[NamedGroup::X25519])
                .key_shares(&[NamedGroup::X25519])
        },
        |s| s.groups(&[NamedGroup::X25519]),
    );
    let (mut client, _, pair) = connect(pair, 1);
    let normal = client.take_output();
    let hostile = [
        (
            String::from("16,000 extensions"),
            reframe(&many_extensions(&normal, 4_000)),
            reframe(&many_extensions(&normal, 16_000)),
        ),
        (
            String::from("16,000 groups and 6,000 shares"),
            reframe(&many_shares(&normal, 4_000, 1_500)),
            reframe(&many_shares(&normal, 16_000, 6_000)),
        ),
    ];
    check_growth(&pair.server, &normal, &hostile);
}

#[test]
fn a_client_hello_full_of_psk_identities_costs_time_linear_in_its_length() {
    // The server tries the first 8 identities
    // (`a_server_tries_the_first_eight_identities_only` pins that). Many
    // small identities, of the shortest length a ticket has, cost time
    // linear in their count, within [`GROWTH`]. A few long ones cost the AES-GCM check of up to
    // 64 KB: linear in the ClientHello's length, but a large share of the
    // time, which load on the machine stretches more than a normal
    // ClientHello's (24 times a normal one at a load of 29, against 4 to 6
    // on a quiet machine). Their cost is counted instead: the server tries
    // at most 8 tickets, and the bytes its tag checks cover are at most the
    // ClientHello's own, each byte of it opened once at most.
    let name = [7u8; 16];
    let store = alloc::sync::Arc::new(MemorySessionStore::new(1));
    let pair = pair_with(
        p256_key(31),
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
    let hostile = |ticket_len: usize| {
        let (hello, count) = many_identities(&normal, name, ticket_len, 1);
        let label = alloc::format!("{count} identities of {ticket_len} bytes");
        (label, reframe(&hello), count)
    };
    let timed: Vec<Hostile> = [47usize, 200]
        .into_iter()
        .map(|ticket_len| {
            let (label, full, _) = hostile(ticket_len);
            let (quarter, _) = many_identities(&normal, name, ticket_len, 4);
            (label, reframe(&quarter), full)
        })
        .collect();
    check_growth(&pair.server, &normal, &timed);
    for ticket_len in [47usize, 200, 4000, 65_000] {
        let (label, hello, count) = hostile(ticket_len);
        assert!(hello.len() > 60_000, "{label}");
        crate::resumption::opened::take();
        answer_time(&pair.server, &hello);
        let (tickets, bytes) = crate::resumption::opened::take();
        std::eprintln!(
            "{label}, {} bytes: {tickets} tickets tried, {bytes} bytes opened",
            hello.len()
        );
        assert_eq!(tickets, count.min(8), "{label}: tickets tried");
        assert!(bytes <= hello.len(), "{label}: {bytes} bytes opened");
    }
}

/// A TLS 1.2 ClientHello whose lists a server walks in the client's order,
/// at their longest: 30,000 suites (every one unknown, or every one a
/// known suite the server has no certificate for), 30,000 signature
/// schemes, and 30,000 groups, each with the client's own last. The
/// server reads each list once, with constant work per entry.
#[test]
fn a_tls_1_2_client_hello_with_its_lists_at_their_longest_costs_time_linear_in_its_length() {
    use super::refusals::rewrite_client_hello_parts;
    use crate::extension::SIGNATURE_ALGORITHMS;
    use crate::{ProtocolVersion, Tls12CipherSuite};
    let pair = pair_with(
        p256_key(32),
        |c| c.protocol_versions(&[ProtocolVersion::Tls12]),
        |s| s.protocol_versions(&[ProtocolVersion::Tls12]),
    );
    let (mut client, _, pair) = connect(pair, 3);
    let normal = client.take_output();
    let suites = |filler: u16, count: usize| {
        reframe(&rewrite_client_hello_parts(&normal, |parts| {
            let own = core::mem::take(&mut parts.suites);
            parts.suites = alloc::vec![filler; count];
            parts.suites.extend(own);
        }))
    };
    let long_list = |code: u16, count: u16| {
        reframe(&rewrite_client_hello(&normal, |extensions| {
            let list = data(extensions, code);
            let mut items: Vec<u8> = (0..count)
                .flat_map(|i| (0x7000 + i).to_be_bytes())
                .collect();
            items.extend_from_slice(&list[2..]);
            set_list(list, &items);
        }))
    };
    let certified = Tls12CipherSuite::EcdheRsaAes128GcmSha256.code();
    let hostile = [
        (
            String::from("30,000 unknown suites"),
            suites(0x7777, 7_500),
            suites(0x7777, 30_000),
        ),
        (
            String::from("30,000 suites without a certificate"),
            suites(certified, 7_500),
            suites(certified, 30_000),
        ),
        (
            String::from("30,000 signature schemes"),
            long_list(SIGNATURE_ALGORITHMS, 7_500),
            long_list(SIGNATURE_ALGORITHMS, 30_000),
        ),
        (
            String::from("30,000 groups"),
            long_list(SUPPORTED_GROUPS, 7_500),
            long_list(SUPPORTED_GROUPS, 30_000),
        ),
    ];
    check_growth(&pair.server, &normal, &hostile);
}

/// How long a client takes to read `tickets` NewSessionTickets from a
/// server whose Certificate holds its certificate and `copies` more copies
/// of it, which the verifier passes over and the connection keeps.
fn tickets_time(copies: usize, tickets: usize) -> Duration {
    use super::{TrustExactly, p256_key, self_signed};
    use crate::{CertifiedKey, ClientConfig};
    let key = p256_key(3);
    let leaf = self_signed(&key, 1);
    let chain = alloc::vec![leaf.clone(); copies + 1];
    let server = ServerConfig::builder(alloc::vec![CertifiedKey::new(chain, key).expect("pair")])
        .ticket_key(super::resumption::ticket_key(7))
        .num_tickets(tickets)
        .build()
        .expect("server");
    let client = ClientConfig::builder(Arc::new(TrustExactly(leaf)))
        .server_name("a.test")
        .session_store(Arc::new(MemorySessionStore::new(16)))
        .build()
        .expect("client");
    let mut client =
        Connection::client(Arc::new(client), Box::new(TestRng::new(1)), NOW).expect("client");
    let mut server = Connection::server(Arc::new(server), Box::new(TestRng::new(2)));
    server.receive(&client.take_output(), NOW).expect("hello");
    client
        .receive(&server.take_output(), NOW)
        .expect("server flight");
    server
        .receive(&client.take_output(), NOW)
        .expect("finished");
    let flight = server.take_output();
    let start = Instant::now();
    client.receive(&flight, NOW).expect("tickets");
    start.elapsed()
}

/// A NewSessionTicket costs a client the same whatever the length of the
/// server's chain, as every ticket shares the connection's. Until the TLS
/// review's fix round each one copied the chain, so a server that padded
/// its Certificate with 400 copies of its certificate made each ticket
/// cost about 50 times as much (measured in release: 258 us a ticket with
/// 500 copies, 2.9 us with none). The fastest of interleaved runs is
/// taken, round after round, as in [`check_growth`].
#[test]
fn a_ticket_costs_a_client_the_same_whatever_the_server_s_chain() {
    const TICKETS: usize = 200;
    let _alone = TIMING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (mut short, mut long) = (Duration::MAX, Duration::MAX);
    let mut rounds = 0;
    let started = Instant::now();
    while rounds == 0
        || (long >= short * 3 && (rounds < MIN_ROUNDS || started.elapsed() < PATIENCE))
    {
        short = short.min(tickets_time(0, TICKETS));
        long = long.min(tickets_time(400, TICKETS));
        rounds += 1;
    }
    std::eprintln!(
        "{TICKETS} tickets: {long:?} under a chain of 401 certificates, {short:?} under one ({rounds} rounds)"
    );
    assert!(
        long < short * 3,
        "{long:?} against {short:?}, the fastest of {rounds} runs each"
    );
}

#[test]
fn an_ffdhe_client_hello_costs_a_server_one_key_and_one_agreement() {
    // A ClientHello sharing all five FFDHE groups costs a server of any
    // one of them a key drawn and an agreement in that group, as OpenSSL's
    // server does, and nothing for the other shares; one the server
    // answers with a HelloRetryRequest costs none, and the second
    // ClientHello the two. Counted, not timed.
    use crate::group::exponentiations;
    let ffdhe = [
        NamedGroup::Ffdhe2048,
        NamedGroup::Ffdhe3072,
        NamedGroup::Ffdhe4096,
        NamedGroup::Ffdhe6144,
        NamedGroup::Ffdhe8192,
    ];
    let p_len = |group: NamedGroup| group.client_share_len();
    for group in ffdhe {
        let pair = pair_with(
            p256_key(33),
            |c| c.groups(&ffdhe).key_shares(&ffdhe),
            |s| s.groups(&[group]),
        );
        let (mut client, mut server, _) = connect(pair, 3);
        let hello = client.take_output();
        exponentiations::take();
        server.receive(&hello, NOW).expect("a ServerHello");
        assert_eq!(server.group(), Some(group));
        assert_eq!(exponentiations::take(), (2, 2 * p_len(group)), "{group}");
    }
    let pair = pair_with(
        p256_key(33),
        |c| {
            c.groups(&[NamedGroup::X25519, NamedGroup::Ffdhe8192])
                .key_shares(&[NamedGroup::X25519])
        },
        |s| s.groups(&[NamedGroup::Ffdhe8192]),
    );
    let (mut client, mut server, _) = connect(pair, 4);
    let hello = client.take_output();
    exponentiations::take();
    server.receive(&hello, NOW).expect("a HelloRetryRequest");
    assert_eq!(exponentiations::take(), (0, 0), "the HelloRetryRequest");
    client
        .receive(&server.take_output(), NOW)
        .expect("a second ClientHello");
    let second = client.take_output();
    exponentiations::take();
    server.receive(&second, NOW).expect("a ServerHello");
    assert_eq!(
        exponentiations::take(),
        (2, 2 * 1024),
        "the second ClientHello"
    );
}
