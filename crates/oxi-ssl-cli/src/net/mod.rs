//! What `s_client` and `s_server` share: addresses and sockets, the
//! event loop over stdin and the socket, the TLS options, the certificate
//! check, the key log, the session files `s_client` and `sess_id` read and
//! write, OCSP stapling, and the names and descriptions they print.

pub mod address;
pub mod hello;
pub mod input;
pub mod keylog;
pub mod link;
pub mod msg;
pub mod names;
pub mod options;
pub mod session;
pub mod status;
pub mod summary;
pub mod verifier;
