//! TLS 1.3 (RFC 9846, which obsoletes RFC 8446), with libssl parity as the
//! goal.
//!
//! The protocol core is sans-I/O (ADR 0009): it takes the bytes a peer sent
//! and gives back the bytes to send, and never touches a socket or a clock.
//! It needs `alloc` and nothing from `std`.
//!
//! This much of the core is here:
//!
//! - [`CipherSuite`]: the three TLS 1.3 suites with their hashes, AEADs,
//!   code points, and names.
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
//! let mut sealer = Sealer::new(&server.traffic_keys()?);
//! let opener = Opener::new(&server.traffic_keys()?);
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
mod server;
mod signature;
#[cfg(feature = "std")]
mod stream;
mod suite;
#[cfg(test)]
mod tests;
mod transcript;

pub use alert::{Alert, AlertDescription, AlertLevel};
pub use config::{
    CertificateVerifier, CertifiedKey, ClientAuth, ClientConfig, ClientConfigBuilder, KeyLog,
    ServerConfig, ServerConfigBuilder, SignatureChainVerifier, UnixTime,
};
pub use connection::Connection;
pub use deframer::{Deframer, RecordReader};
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
pub use signature::{SchemeKey, SchemeUse, SignatureScheme};
#[cfg(feature = "std")]
pub use stream::Stream;
pub use suite::{AeadAlgorithm, CipherSuite};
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
