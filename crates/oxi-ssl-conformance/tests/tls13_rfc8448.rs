//! Known-answer tests for the TLS 1.3 key schedule, transcript hash, and
//! record layer: the five example handshakes of RFC 8448.
//!
//! Each trace is replayed as a handshake would run it. Its records go
//! through a record reader per direction and a handshake reassembler; the
//! messages that come out feed the transcript; and the key schedule runs
//! from the trace's inputs alone, the (EC)DHE shared secret and, for the
//! resumed handshake, the PSK this test derived from the first trace's
//! ticket. Every protected record is sealed again from its plaintext and
//! compared byte for byte, every record is opened, and every Finished and
//! binder is verified. Then every secret, key, IV, Finished key, binder,
//! and resumption PSK the trace shows is compared with the value derived
//! here.

#![forbid(unsafe_code)]

use std::collections::HashMap;

use oxi_ssl::hash::Algorithm;
use oxi_ssl::tls::{
    CipherSuite, ContentType, EarlySecret, HandshakeReassembler, HandshakeSecret, MainSecret,
    Opener, PskKind, RecordReader, ResumptionSecret, Sealer, TrafficSecret, Transcript,
    hkdf_expand_label, write_plaintext,
};
use oxi_ssl_conformance::kat::{self, Record};
use oxi_ssl_conformance::to_hex;

/// The ServerHello.random that marks a HelloRetryRequest (RFC 9846 §4.2.3).
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// The suite of the session the resumed trace resumes (RFC 8448 §3).
const PSK_SUITE: CipherSuite = CipherSuite::Aes128GcmSha256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Client,
    Server,
}

impl Side {
    fn parse(text: &str) -> Self {
        match text {
            "client" => Self::Client,
            "server" => Self::Server,
            other => panic!("unknown side {other}"),
        }
    }

    fn peer(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Server => "server",
        }
    }
}

fn load(trace: &str) -> Vec<Record> {
    kat::load(&format!("rfc8448/{trace}.kat")).unwrap_or_else(|err| panic!("{err}"))
}

fn field(record: &Record, key: &str) -> Vec<u8> {
    record
        .bytes(key)
        .unwrap_or_else(|| panic!("line {}: no {key}", record.line))
}

fn step(record: &Record) -> &str {
    record.get("step").unwrap_or_default()
}

fn side(record: &Record) -> Side {
    Side::parse(record.get("side").unwrap_or_default())
}

/// The text between the first pair of double quotes, less "tls13 ".
fn label(step: &str) -> &str {
    let quoted = step.split('"').nth(1).unwrap_or_default();
    quoted.strip_prefix("tls13 ").unwrap_or(quoted)
}

/// One direction of the connection: what the peer reads and what the
/// sender seals with.
struct Direction {
    reader: RecordReader,
    reassembler: HandshakeReassembler,
    sealer: Option<Sealer>,
}

impl Direction {
    fn new() -> Self {
        let mut reader = RecordReader::new();
        reader.allow_change_cipher_spec(true);
        Self {
            reader,
            reassembler: HandshakeReassembler::new(1 << 16),
            sealer: None,
        }
    }
}

/// The trace's inputs.
struct Inputs {
    /// The resumption PSK, for the resumed trace.
    psk: Option<Vec<u8>>,
    /// Whether the client sends early data under the PSK.
    early_data: bool,
}

/// A handshake replayed from a trace's records.
struct Replay {
    inputs: Inputs,
    shared_secret: Vec<u8>,
    transcript: Transcript,
    early: Option<EarlySecret>,
    handshake: Option<HandshakeSecret>,
    main: Option<MainSecret>,
    client_handshake: Option<TrafficSecret>,
    server_handshake: Option<TrafficSecret>,
    client_application: Option<TrafficSecret>,
    resumption: Option<ResumptionSecret>,
    client: Direction,
    server: Direction,
    /// Every value derived here that the trace shows, by name.
    derived: HashMap<String, Vec<u8>>,
    /// Every handshake message reassembled from the records, in order.
    messages: Vec<Vec<u8>>,
    /// Ticket PSKs, in the order of the NewSessionTickets.
    ticket_psks: Vec<Vec<u8>>,
    records: usize,
    protected: usize,
}

impl Replay {
    fn new(inputs: Inputs, shared_secret: Vec<u8>) -> Self {
        Self {
            inputs,
            shared_secret,
            transcript: Transcript::new(),
            early: None,
            handshake: None,
            main: None,
            client_handshake: None,
            server_handshake: None,
            client_application: None,
            resumption: None,
            client: Direction::new(),
            server: Direction::new(),
            derived: HashMap::new(),
            messages: Vec::new(),
            ticket_psks: Vec::new(),
            records: 0,
            protected: 0,
        }
    }

    fn direction(&mut self, writer: Side) -> &mut Direction {
        match writer {
            Side::Client => &mut self.client,
            Side::Server => &mut self.server,
        }
    }

    fn note(&mut self, name: impl Into<String>, value: &[u8]) {
        self.derived.insert(name.into(), value.to_vec());
    }

    /// Protects the records `writer` sends for `data` ("handshake",
    /// "application", or "early application") with `secret`'s keys.
    fn install(&mut self, writer: Side, data: &str, secret: &TrafficSecret) {
        let keys = secret.traffic_keys().expect("traffic keys derive");
        self.note(format!("key {} {data}", writer.name()), keys.key());
        self.note(format!("iv {} {data}", writer.name()), keys.iv());
        let direction = self.direction(writer);
        let opener_keys = secret.traffic_keys().expect("traffic keys derive");
        direction.reader.set_opener(Opener::new(opener_keys));
        direction.sealer = Some(Sealer::new(keys));
    }

    /// One "send ... record" step.
    fn record(&mut self, writer: Side, content_type: ContentType, payload: &[u8], wire: &[u8]) {
        self.records += 1;
        let direction = self.direction(writer);
        if wire[0] == ContentType::ApplicationData.code() {
            let sealer = direction
                .sealer
                .as_mut()
                .expect("keys before a protected record");
            let mut sealed = Vec::new();
            let _ = sealer
                .seal(content_type, payload, 0, &mut sealed)
                .expect("the record seals");
            assert_eq!(
                to_hex(&sealed),
                to_hex(wire),
                "sealed {content_type:?} record"
            );
            self.protected += 1;
        } else {
            let version = u16::from_be_bytes([wire[1], wire[2]]);
            let mut framed = Vec::new();
            write_plaintext(content_type, version, payload, &mut framed).expect("valid record");
            assert_eq!(framed, wire, "plaintext {content_type:?} record");
        }
        let direction = self.direction(writer);
        direction.reader.push(wire);
        let mut contents = Vec::new();
        while let Some(plaintext) = direction.reader.next_plaintext().expect("the record opens") {
            contents.push((plaintext.content_type, plaintext.content.to_vec()));
        }
        direction.reader.finish().expect("whole records");
        if content_type == ContentType::ChangeCipherSpec {
            assert!(contents.is_empty(), "change_cipher_spec is passed over");
            return;
        }
        assert_eq!(
            contents,
            [(content_type, payload.to_vec())],
            "opened record"
        );
        if content_type != ContentType::Handshake {
            return;
        }
        direction.reassembler.push(payload);
        let mut messages = Vec::new();
        while let Some(message) = direction.reassembler.next_message().expect("valid message") {
            messages.push(message.encoded.to_vec());
        }
        direction
            .reassembler
            .check_boundary()
            .expect("messages end with the record");
        for message in messages {
            self.message(writer, &message);
            self.messages.push(message);
        }
    }

    fn message(&mut self, writer: Side, message: &[u8]) {
        match (writer, message[0]) {
            (Side::Client, 1) => self.client_hello(message),
            (Side::Server, 2) => self.server_hello(message),
            (_, 8 | 11 | 13 | 15) => self.transcript.add(message),
            (Side::Server, 20) => self.server_finished(message),
            (Side::Client, 5) => {
                self.transcript.add(message);
                let secret = self.client_handshake.take().expect("handshake secret");
                self.install(Side::Client, "handshake", &secret);
                self.client_handshake = Some(secret);
            }
            (Side::Client, 20) => self.client_finished(message),
            (Side::Server, 4) => self.new_session_ticket(message),
            (writer, msg_type) => panic!("{writer:?} sent handshake type {msg_type}"),
        }
    }

    fn client_hello(&mut self, message: &[u8]) {
        self.transcript.add(message);
        let Some(psk) = self.inputs.psk.clone() else {
            return;
        };
        let early = EarlySecret::new(PSK_SUITE, Some(&psk));
        self.note("secret early", early.as_bytes());
        let binder_key = early
            .binder_key(PskKind::Resumption)
            .expect("binder key derives");
        let finished_key = binder_key.finished_key().expect("finished key derives");
        self.note("binder key", binder_key.as_bytes());
        self.note("binder finished key", finished_key.as_bytes());
        // One binder of 32 bytes ends the ClientHello: the binders list's
        // two-byte length, the binder's one-byte length, and the binder.
        let (prefix, binders) = message.split_at(message.len() - 35);
        assert_eq!(binders[..3], [0x00, 0x21, 0x20], "one SHA-256 binder");
        let mut partial = Transcript::new();
        partial.select(PSK_SUITE).expect("selects");
        let binder_hash = partial.hash_with(prefix).expect("selected");
        self.note("binder hash", binder_hash.as_bytes());
        let binder = finished_key.verify_data(&binder_hash).expect("same hash");
        self.note("binder", binder.as_bytes());
        finished_key
            .verify(&binder_hash, &binders[3..])
            .expect("the binder verifies");
        if self.inputs.early_data {
            let mut client_hello = Transcript::new();
            client_hello.add(message);
            client_hello.select(PSK_SUITE).expect("selects");
            let hash = client_hello.hash().expect("selected");
            let traffic = early.client_early_traffic_secret(&hash).expect("same hash");
            let exporter = early.early_exporter_secret(&hash).expect("same hash");
            self.note("derive c e traffic", traffic.as_bytes());
            self.note("derive e exp master", exporter.as_bytes());
            self.install(Side::Client, "early application", &traffic);
        }
        self.early = Some(early);
    }

    fn server_hello(&mut self, message: &[u8]) {
        let body = &message[4..];
        let random = &body[2..34];
        let session_id_len = usize::from(body[34]);
        let at = 35 + session_id_len;
        let code = u16::from_be_bytes([body[at], body[at + 1]]);
        let suite = CipherSuite::from_code(code).expect("a TLS 1.3 suite");
        if random == HELLO_RETRY_REQUEST_RANDOM {
            self.transcript
                .hello_retry_request(suite)
                .expect("after the first ClientHello");
            self.transcript.add(message);
            return;
        }
        self.transcript.select(suite).expect("one hash");
        self.transcript.add(message);
        let early = self.early.take().unwrap_or_else(|| {
            let early = EarlySecret::new(suite, None);
            self.note("secret early", early.as_bytes());
            early
        });
        assert_eq!(early.suite(), suite, "the PSK's suite was negotiated");
        let handshake = early
            .into_handshake_secret(Some(&self.shared_secret))
            .expect("handshake secret derives");
        self.note("secret handshake", handshake.as_bytes());
        let hash = self.transcript.hash().expect("selected");
        let client = handshake
            .client_handshake_traffic_secret(&hash)
            .expect("same hash");
        let server = handshake
            .server_handshake_traffic_secret(&hash)
            .expect("same hash");
        self.note("derive c hs traffic", client.as_bytes());
        self.note("derive s hs traffic", server.as_bytes());
        self.install(Side::Server, "handshake", &server);
        if !self.inputs.early_data {
            self.install(Side::Client, "handshake", &client);
        }
        self.handshake = Some(handshake);
        self.client_handshake = Some(client);
        self.server_handshake = Some(server);
    }

    /// Checks `message`, a Finished from `writer`, against the transcript.
    fn verify_finished(&mut self, writer: Side, message: &[u8]) {
        let secret = match writer {
            Side::Client => self.client_handshake.as_ref(),
            Side::Server => self.server_handshake.as_ref(),
        }
        .expect("handshake traffic secret");
        let finished_key = secret.finished_key().expect("finished key derives");
        let hash = self.transcript.hash().expect("selected");
        let verify_data = finished_key.verify_data(&hash).expect("same hash");
        let prk = to_hex(secret.as_bytes());
        finished_key
            .verify(&hash, &message[4..])
            .expect("the Finished verifies");
        self.note(format!("finished key {prk}"), finished_key.as_bytes());
        self.note(format!("finished {prk}"), verify_data.as_bytes());
    }

    fn server_finished(&mut self, message: &[u8]) {
        self.verify_finished(Side::Server, message);
        self.transcript.add(message);
        self.server.reader.allow_change_cipher_spec(false);
        let main = self
            .handshake
            .take()
            .expect("handshake secret")
            .into_main_secret()
            .expect("main secret derives");
        self.note("secret master", main.as_bytes());
        let hash = self.transcript.hash().expect("selected");
        let client = main
            .client_application_traffic_secret(&hash)
            .expect("same hash");
        let server = main
            .server_application_traffic_secret(&hash)
            .expect("same hash");
        let exporter = main.exporter_secret(&hash).expect("same hash");
        self.note("derive c ap traffic", client.as_bytes());
        self.note("derive s ap traffic", server.as_bytes());
        self.note("derive exp master", exporter.as_bytes());
        self.install(Side::Server, "application", &server);
        self.client_application = Some(client);
        self.main = Some(main);
    }

    fn client_finished(&mut self, message: &[u8]) {
        self.verify_finished(Side::Client, message);
        self.transcript.add(message);
        self.client.reader.allow_change_cipher_spec(false);
        let hash = self.transcript.hash().expect("selected");
        let resumption = self
            .main
            .as_ref()
            .expect("main secret")
            .resumption_secret(&hash)
            .expect("same hash");
        self.note("derive res master", resumption.as_bytes());
        let client = self.client_application.take().expect("application secret");
        self.install(Side::Client, "application", &client);
        self.resumption = Some(resumption);
    }

    fn new_session_ticket(&mut self, message: &[u8]) {
        let body = &message[4..];
        let nonce_len = usize::from(body[8]);
        let nonce = &body[9..9 + nonce_len];
        let psk = self
            .resumption
            .as_ref()
            .expect("resumption secret")
            .ticket_psk(nonce)
            .expect("ticket PSK derives");
        self.note(format!("ticket psk {}", to_hex(nonce)), psk.as_bytes());
        self.ticket_psks.push(psk.as_bytes().to_vec());
    }
}

/// Counts of what one trace checked: its records, the protected ones among
/// them, and the values compared. Each test's expected counts come from the
/// `.kat` file: one value for each secret, message, and resumption PSK
/// step, two (key and IV, or Finished key and verify_data) for each
/// traffic key and Finished step, and four for the binder step.
#[derive(Debug, Default, PartialEq, Eq)]
struct Checked {
    records: usize,
    protected: usize,
    values: usize,
}

/// Replays `trace` and compares every value it shows; returns the counts
/// and the PSKs of the tickets it issued.
fn run(trace: &str, inputs: Inputs) -> (Checked, Vec<Vec<u8>>) {
    let steps = load(trace);
    let shared_secret = steps
        .iter()
        .find(|record| step(record) == "extract secret \"handshake\"")
        .map(|record| field(record, "ikm"))
        .expect("a handshake secret step");
    let early_ikm = steps
        .iter()
        .find(|record| step(record) == "extract secret \"early\"")
        .map(|record| field(record, "ikm"))
        .expect("an early secret step");
    match &inputs.psk {
        Some(psk) => assert_eq!(to_hex(psk), to_hex(&early_ikm), "the PSK"),
        None => assert!(early_ikm.iter().all(|&byte| byte == 0), "no PSK"),
    }

    let mut replay = Replay::new(inputs, shared_secret);
    for record in &steps {
        let text = step(record);
        let Some(kind) = text
            .strip_prefix("send ")
            .and_then(|rest| rest.strip_suffix(" record"))
        else {
            continue;
        };
        let content_type = match kind {
            "handshake" => ContentType::Handshake,
            "application_data" => ContentType::ApplicationData,
            "alert" => ContentType::Alert,
            "change_cipher_spec" => ContentType::ChangeCipherSpec,
            other => panic!("line {}: record type {other}", record.line),
        };
        replay.record(
            side(record),
            content_type,
            &field(record, "payload"),
            &field(record, "complete_record"),
        );
    }

    let mut values = 0;
    let mut messages = replay.messages.iter();
    for record in &steps {
        let text = step(record);
        let at = record.line;
        let mut expect = |name: String, key: &str| {
            let derived = replay
                .derived
                .get(&name)
                .unwrap_or_else(|| panic!("line {at}: nothing derived for {name}"));
            assert_eq!(
                to_hex(derived),
                to_hex(&field(record, key)),
                "line {at}: {text}: {key}"
            );
            values += 1;
        };
        if text.starts_with("extract secret ") {
            expect(format!("secret {}", label(text)), "secret");
        } else if text.starts_with("derive secret for ") {
            // The "derived" salt of the next stage is internal to the key
            // schedule; check it as HKDF-Expand-Label computes it, then the
            // next stage's secret above.
            let mut expanded = vec![0u8; 32];
            hkdf_expand_label(
                Algorithm::Sha256,
                &field(record, "prk"),
                label(text).as_bytes(),
                &field(record, "hash"),
                &mut expanded,
            )
            .expect("expands");
            assert_eq!(
                to_hex(&expanded),
                to_hex(&field(record, "expanded")),
                "line {at}"
            );
            values += 1;
        } else if text.starts_with("derive secret ") {
            expect(format!("derive {}", label(text)), "expanded");
        } else if let Some(rest) = text.strip_prefix("derive ") {
            let (writer, data) = if let Some(data) = rest.strip_prefix("write traffic keys for ") {
                (side(record), data)
            } else if let Some(data) = rest.strip_prefix("read traffic keys for ") {
                (side(record).peer(), data)
            } else {
                panic!("line {at}: {text}");
            };
            let data = data.strip_suffix(" data").unwrap_or(data);
            expect(format!("key {} {data}", writer.name()), "key_expanded");
            expect(format!("iv {} {data}", writer.name()), "iv_expanded");
        } else if text.starts_with("calculate finished ") {
            let prk = to_hex(&field(record, "prk"));
            expect(format!("finished key {prk}"), "expanded");
            expect(format!("finished {prk}"), "finished");
        } else if text == "calculate PSK binder" {
            expect("binder hash".into(), "binder_hash");
            expect("binder key".into(), "prk");
            expect("binder finished key".into(), "expanded");
            expect("binder".into(), "finished");
        } else if text.starts_with("generate resumption secret ") {
            expect(
                format!("ticket psk {}", to_hex(&field(record, "hash"))),
                "expanded",
            );
        } else if text.starts_with("construct ") {
            let (_, value) = record
                .fields()
                .last()
                .expect("the message is the step's only field");
            let constructed = oxi_ssl_conformance::hex(value).expect("hex");
            let message = messages
                .next()
                .expect("as many messages as the trace builds");
            // The resumed trace shows its ClientHello before the binders
            // are appended; the binder was verified on the full message.
            assert_eq!(
                to_hex(&message[..constructed.len()]),
                to_hex(&constructed),
                "line {at}: {text}"
            );
            if message.len() != constructed.len() {
                assert_eq!(message.len(), constructed.len() + 35, "line {at}: binders");
            }
            values += 1;
        } else {
            assert!(
                text.starts_with("send ") || text.starts_with("create an ephemeral "),
                "line {at}: unchecked step {text}"
            );
        }
    }
    assert!(
        messages.next().is_none(),
        "a message the trace does not build"
    );
    let checked = Checked {
        records: replay.records,
        protected: replay.protected,
        values,
    };
    (checked, replay.ticket_psks)
}

fn full(trace: &str) -> Checked {
    run(
        trace,
        Inputs {
            psk: None,
            early_data: false,
        },
    )
    .0
}

#[test]
fn simple_1rtt_handshake() {
    let checked = full("simple-1rtt");
    assert_eq!(
        checked,
        Checked {
            records: 9,
            protected: 7,
            values: 33
        }
    );
}

#[test]
fn resumed_0rtt_handshake_with_the_first_traces_ticket() {
    let (_, tickets) = run(
        "simple-1rtt",
        Inputs {
            psk: None,
            early_data: false,
        },
    );
    let [psk] = <[Vec<u8>; 1]>::try_from(tickets).expect("one ticket");
    let (checked, _) = run(
        "resumed-0rtt",
        Inputs {
            psk: Some(psk),
            early_data: true,
        },
    );
    assert_eq!(
        checked,
        Checked {
            records: 10,
            protected: 8,
            values: 38
        }
    );
}

#[test]
fn hello_retry_request_handshake() {
    let checked = full("hello-retry-request");
    assert_eq!(
        checked,
        Checked {
            records: 8,
            protected: 4,
            values: 33
        }
    );
}

#[test]
fn client_authentication_handshake() {
    let checked = full("client-authentication");
    assert_eq!(
        checked,
        Checked {
            records: 6,
            protected: 4,
            values: 34
        }
    );
}

#[test]
fn compatibility_mode_handshake() {
    let checked = full("compatibility-mode");
    assert_eq!(
        checked,
        Checked {
            records: 8,
            protected: 4,
            values: 31
        }
    );
}
