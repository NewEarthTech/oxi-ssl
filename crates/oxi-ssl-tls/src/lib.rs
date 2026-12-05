//! TLS 1.3 (RFC 9846, which obsoletes RFC 8446) and TLS 1.2 (RFC 5246)
//! with ECDHE (RFC 8422), with libssl parity as the goal.
//!
//! The protocol core is sans-I/O (ADR 0009): it takes the bytes a peer sent
//! and gives back the bytes to send, and never touches a socket or a clock.
//! It needs `alloc` and nothing from `std`.
//!
//! The core, from the top down:
//!
//! - [`Connection`]: one client or server connection, of TLS 1.3 or TLS
//!   1.2 as the two sides' [`ProtocolVersion`]s allow, with RFC 9846's
//!   downgrade protection. Each version's client and server is a state
//!   machine whose states are types, so a peer cannot skip or reorder a
//!   message; each error names the alert it ends the connection with. [`Stream`], behind the `std` feature, drives a
//!   connection over any `Read + Write` transport.
//! - [`ClientConfig`] and [`ServerConfig`]: suites, groups and the groups
//!   that get key shares, signature schemes, ALPN, the server name,
//!   certificates ([`CertifiedKey`]), client authentication
//!   ([`ClientAuth`]), and the [`CertificateVerifier`] no client can be
//!   built without. [`PathVerifier`] checks a chain with RFC 5280 path
//!   validation, the server's name, and security level 2.
//! - [`NamedGroup`]: one registry of groups, the classical ECDHE curves,
//!   the pure ML-KEM sets, and the hybrids of RFC 10024, with each group's
//!   share and secret lengths; key exchange goes through the registry row.
//! - [`SignatureScheme`]: one registry of signature schemes, with the key,
//!   digest, and use of each; ECDSA, EdDSA, RSASSA-PSS, ML-DSA, and SLH-DSA
//!   sign and verify CertificateVerify, and PKCS #1 v1.5 stays in
//!   certificates.
//! - [`CipherSuite`]: the three TLS 1.3 suites with their hashes, AEADs,
//!   code points, and names; [`Tls12CipherSuite`]: the 14 ECDHE suites of
//!   OpenSSL's DEFAULT list, with AES-GCM, ChaCha20-Poly1305, and AES-CBC
//!   with HMAC, whose MAC-then-encrypt records are checked in constant time
//!   (Lucky Thirteen), and encrypt-then-MAC (RFC 7366).
//! - The key schedule of §7 as type states. [`EarlySecret`] becomes
//!   [`HandshakeSecret`] and then [`MainSecret`], and each stage derives
//!   the traffic, exporter, resumption, and binder secrets §7.1 gives it.
//!   [`TrafficSecret`] gives the record keys ([`TrafficKeys`]), the
//!   [`FinishedKey`], and the next generation for KeyUpdate. Every secret
//!   lives in a zeroed heap allocation, is written there in place, and is
//!   wiped on drop.
//! - [`Transcript`]: the running transcript hash of §4.1, with the
//!   HelloRetryRequest rule.
//! - Record protection (§5): a [`Sealer`] and an [`Opener`] per direction,
//!   the [`Deframer`], the [`RecordReader`] that combines them and passes
//!   over the compatibility `change_cipher_spec`, and the
//!   [`HandshakeReassembler`].
//! - [`Alert`]s with their wire codes, and the alert each [`Error`] sends.
//!
//! - Resumption (§2.2): a server seals each session ticket under a
//!   [`TicketKey`] and keeps no state for it; a client keeps tickets in a
//!   [`SessionStore`] and offers one with its binder. 0-RTT data (§2.3)
//!   goes in with [`Connection::send_early_data`]; a server that takes it
//!   refuses a replayed ClientHello through an [`AntiReplay`] record.
//! - Post-handshake client authentication (§4.7.2), certificate choice by
//!   `server_name` (RFC 6066), and `record_size_limit` (RFC 8449).
//!
//! # Examples
//!
//! The key schedule of a full handshake, from the shared secret and the
//! handshake messages:
//!
//! ```
//! use oxi_ssl_tls::{CipherSuite, EarlySecret, Opener, Sealer, Transcript};
//!
//! let suite = CipherSuite::Aes128GcmSha256;
//! let mut transcript = Transcript::new();
//! transcript.add(b"\x01\x00\x00\x00"); // ClientHello, cut short
//! transcript.select(suite)?;
//! transcript.add(b"\x02\x00\x00\x00"); // ServerHello, cut short
//!
//! let handshake = EarlySecret::new(suite, None).into_handshake_secret(Some(&[7; 32]))?;
//! let server = handshake.server_handshake_traffic_secret(&transcript.hash()?)?;
//! let mut sealer = Sealer::new(server.traffic_keys()?);
//! let opener = Opener::new(server.traffic_keys()?);
//!
//! // EncryptedExtensions through server Finished go here.
//! let main = handshake.into_main_secret()?;
//! let client = main.client_application_traffic_secret(&transcript.hash()?)?;
//! assert_eq!(client.as_bytes().len(), 32);
//! # let _ = (&mut sealer, opener);
//! # Ok::<(), oxi_ssl_tls::Error>(())
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod alert;
mod client;
mod codec;
mod config;
mod connection;
mod deframer;
mod error;
mod extension;
mod group;
mod handshake;
mod key_schedule;
mod message;
mod record;
mod resumption;
mod server;
mod signature;
#[cfg(feature = "std")]
mod stream;
mod suite;
#[cfg(test)]
mod tests;
mod tls12;
mod transcript;

pub use alert::{Alert, AlertDescription, AlertLevel};
pub use config::{
    CertificateVerifier, CertifiedKey, ClientAuth, ClientConfig, ClientConfigBuilder, KeyLog,
    PathVerifier, ServerConfig, ServerConfigBuilder, UnixTime,
};
pub use connection::{Connection, EarlyData};
pub use deframer::{Deframer, MessageReader, Received, RecordReader};
pub use error::Error;
pub use group::{Ecdhe, GroupKind, NamedGroup};
pub use handshake::{HandshakeMessage, HandshakeReassembler};
pub use key_schedule::{
    BinderKey, EarlySecret, ExporterSecret, FinishedKey, HandshakeSecret, MainSecret, PskKind,
    ResumptionPsk, ResumptionSecret, TrafficKeys, TrafficSecret, VerifyData, hkdf_expand_label,
};
pub use record::{
    ContentType, HEADER_LEN, LEGACY_VERSION, MAX_CIPHERTEXT_LEN, MAX_INNER_PLAINTEXT_LEN,
    MAX_PLAINTEXT_LEN, Opener, Plaintext, Record, SealStatus, Sealer, write_plaintext,
};
pub use resumption::{AntiReplay, SessionStore, Ticket, TicketKey};
#[cfg(feature = "std")]
pub use resumption::{MemorySessionStore, StrikeRegister};
pub use signature::{SchemeKey, SchemeUse, SignatureScheme};
#[cfg(feature = "std")]
pub use stream::Stream;
pub use suite::{AeadAlgorithm, CipherSuite};
pub use tls12::suite::{ProtocolVersion, Tls12Authentication, Tls12CipherSuite};
pub use transcript::{Transcript, TranscriptHash};

#[cfg(test)]
pub(crate) mod test_support {
    /// A deterministic generator for tests: SHA-256 of a counter.
    pub(crate) struct TestRng(u64);

    impl TestRng {
        pub(crate) fn new(seed: u64) -> Self {
            Self(seed << 32)
        }
    }

    impl oxi_ssl_rand::Rng for TestRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
            use oxi_ssl_hash::{Digest, Sha256};
            for chunk in dest.chunks_mut(32) {
                self.0 += 1;
                let mut state = Sha256::default();
                state.update(&self.0.to_be_bytes());
                let mut out = [0u8; 32];
                state.finalize_into(&mut out);
                chunk.copy_from_slice(&out[..chunk.len()]);
            }
            Ok(())
        }
    }
}
