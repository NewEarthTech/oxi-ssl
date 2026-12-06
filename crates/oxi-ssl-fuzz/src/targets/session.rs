//! The session files `s_client -sess_out` writes and `sess_id` reads:
//! OpenSSL's session form from DER and PEM, printed, and written back as
//! 4.1.1's `sess_id` writes it.
//!
//! The seeds are the files both oracles' `s_client -sess_out` wrote, kept in
//! `rust/app-cases/files/sessions/`: TLS 1.3 and TLS 1.2, by ticket and by
//! session ID, with a certificate and with a pre-shared key alone.

use oxi_ssl_cli::net::session::Session;

use super::{Outcome, combine, round_trip};

pub(crate) fn run(input: &[u8]) -> Outcome {
    combine([
        written_back(Session::from_der(input, 0)),
        written_back(Session::from_pem(input, 0)),
    ])
}

/// A session prints, and writes DER and PEM that read back as a session
/// that writes the same DER. The first write is not the input's bytes:
/// it adds the fields 4.1.1 always writes and drops the zeros it never
/// does.
fn written_back(read: Option<Session>) -> Outcome {
    let Some(session) = read else {
        return Outcome::Rejected;
    };
    let _ = (session.text(), session.nss(), session.peer());
    let written = session.to_der();
    let der = match Session::from_der(&written, 1) {
        Some(again) => round_trip("Session", &written, &again.to_der()),
        None => Outcome::Mismatch("Session wrote DER it refuses".into()),
    };
    let pem = match Session::from_pem(session.to_pem().as_bytes(), 1) {
        Some(again) => round_trip("Session PEM", &written, &again.to_der()),
        None => Outcome::Mismatch("Session wrote PEM it refuses".into()),
    };
    combine([der, pem])
}
