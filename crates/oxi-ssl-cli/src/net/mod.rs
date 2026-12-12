//! What `s_client` and `s_server` share: addresses and sockets, the
//! event loop over stdin and the socket, the TLS options, the stores and
//! the chains they send, the certificate check, the key log, the peer's
//! data on stdout, the session files `s_client` and `sess_id` read and
//! write, OCSP stapling, and the names and descriptions they print; and
//! what `s_client` reads before TLS, a proxy's answer and a STARTTLS
//! dialogue, under the bounds of `plain`.

pub mod address;
pub mod chains;
pub mod files;
pub mod hello;
pub mod input;
pub mod keylog;
pub mod link;
pub mod msg;
pub mod names;
pub mod options;
pub mod output;
pub mod plain;
pub mod proxy;
pub mod session;
pub mod socket;
pub mod starttls;
pub mod status;
pub mod summary;
pub mod verifier;
