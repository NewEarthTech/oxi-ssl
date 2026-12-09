//! TLS 1.2 (RFC 5246): the suites, with ECDHE (RFC 8422), finite-field
//! DHE (RFC 7919), RSA, and pre-shared-key (RFC 4279, RFC 5489) key
//! exchange; the PRF; record protection; the messages TLS 1.3 does not
//! share; session resumption by session ID and by ticket (RFC 5077); and
//! both state machines. A [`Connection`](crate::Connection) runs it when
//! the server picks TLS 1.2; the record layer, the configuration, the
//! certificate verifier, the ticket keys, and the key log are the ones TLS
//! 1.3 uses.
//!
//! Renegotiation and the SRP suites are not here: a client offers no SRP
//! suite, a server takes none, and either side answers a renegotiation with
//! a `no_renegotiation` warning.

pub(crate) mod cbc;
pub(crate) mod client;
pub(crate) mod dhe;
pub(crate) mod key_exchange;
pub(crate) mod message;
pub(crate) mod prf;
pub(crate) mod record;
pub(crate) mod server;
pub(crate) mod suite;

use crate::Error;
use prf::MasterSecret;

/// The last eight bytes of `ServerHello.random` from a server that could
/// have negotiated TLS 1.3 and negotiated TLS 1.2 (RFC 9846 §4.2.3).
pub(crate) const DOWNGRADE_TLS12: [u8; 8] = crate::message::DOWNGRADE_SENTINELS[0];

/// `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` (RFC 5746 §3.3).
pub(crate) const EMPTY_RENEGOTIATION_INFO_SCSV: u16 = 0x00ff;

/// `TLS_FALLBACK_SCSV` (RFC 7507 §2).
pub(crate) const FALLBACK_SCSV: u16 = 0x5600;

/// What a TLS 1.2 connection keeps after its handshake: the master secret
/// and the randoms, which keying material is exported from.
pub(crate) struct Traffic12 {
    pub(crate) master: MasterSecret,
    pub(crate) client_random: [u8; 32],
    pub(crate) server_random: [u8; 32],
}

impl Traffic12 {
    /// RFC 5705 keying material: with `context` in the seed, as
    /// `SSL_export_keying_material` with `use_context` set derives it, or
    /// with no context.
    pub(crate) fn export(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        self.master.export(
            label,
            context,
            &self.client_random,
            &self.server_random,
            out,
        )
    }
}
