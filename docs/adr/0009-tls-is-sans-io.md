# 0009: The TLS protocol core is sans-I/O

Status: proposed (2026-12-04)

## Context

`oxi-ssl-tls` will hold a TLS 1.3 client and server (milestone M8), and later TLS 1.2 (tier 3) and the record layers that DTLS and QUIC need (tier 4). A TLS implementation can own its transport: read from a socket, block or await, keep timers, and retry. Or it can be a state machine that takes the bytes a peer sent and returns the bytes to send back, with no notion of where they came from.

The first shape ties the protocol to one I/O model. A blocking `std::net` design cannot serve an async caller, an async design needs a runtime dependency that ADR 0003 does not admit, and either one makes the protocol untestable without real sockets and clocks. QUIC carries TLS handshake messages in its own frames and protects its packets with its own header, so it needs the key schedule and the handshake without the TLS record layer or any socket at all.

## Decision

The protocol core consumes bytes and produces bytes. It never opens, reads, or writes a socket, never blocks, never sleeps, and never reads a clock: a caller that needs the time (ticket ages, for instance) passes it in. Timing, sockets, and blocking live in thin `std::io` wrappers on top of the core, behind the crate's `std` feature, and `s_client` and `s_server` are built on those wrappers.

The core is layered so each layer can be used alone: the key schedule and transcript hash, record protection (a sealer and an opener per direction), the record deframer and the handshake-message reassembler, and the handshake state machines above them. The core needs `alloc` and nothing from `std`, so it builds for `no_std` targets.

## Consequences

- Tests are deterministic. A recorded byte stream replays through the core with no network, no ports, and no timing, so a trace from an RFC or a capture of a session with the oracle becomes a test that gives the same result every run.
- Any transport works: TCP through the `std::io` wrappers, an async runtime through an adapter the caller writes, and QUIC (tier 4) through the key schedule and the handshake messages directly.
- No async runtime becomes a dependency, and the runtime dependency set of ADR 0003 stays as it is.
- The cost is in the API. A caller drives the core in a loop (push received bytes, collect output, repeat) instead of calling `read` and `write`, and the core has to say what it is waiting for. The wrappers hide this from most users, but they are extra code to write and test.
- Buffers are the caller's or the core's to manage. The core copies received bytes into its own buffer and decrypts records in place there, so an encrypted record is copied once on its way in.
