//! The session files `s_client -sess_out` writes and `sess_id` reads:
//! OpenSSL's session form from DER and PEM, printed, and written back as
//! 4.1.1's `sess_id` writes it.
//!
//! The seeds are the files both oracles' `s_client -sess_out` wrote, kept in
//! `rust/app-cases/files/sessions/`: TLS 1.3 and TLS 1.2, by ticket and by
//! session ID, with a certificate and with a pre-shared key alone.

use oxi_ssl_cli::net::session::Session;

use super::{Outcome, combine, round_trip};

/// The clock, in seconds since 1970, the input is read at, and the later
/// one what it wrote is read at, so a start time the first write drops
/// shows as the second clock's. Neither is 0: a session read at 1970 with
/// no start time of its own has one of 0, which both oracles keep as none
/// and write not at all.
const FIRST_READ: u64 = 1;
const SECOND_READ: u64 = 2;

pub(crate) fn run(input: &[u8]) -> Outcome {
    combine([
        written_back(Session::from_der(input, FIRST_READ)),
        written_back(Session::from_pem(input, FIRST_READ)),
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
    let der = match Session::from_der(&written, SECOND_READ) {
        Some(again) => round_trip("Session", &written, &again.to_der()),
        None => Outcome::Mismatch("Session wrote DER it refuses".into()),
    };
    let pem = match Session::from_pem(session.to_pem().as_bytes(), SECOND_READ) {
        Some(again) => round_trip("Session PEM", &written, &again.to_der()),
        None => Outcome::Mismatch("Session wrote PEM it refuses".into()),
    };
    combine([der, pem])
}

#[cfg(test)]
mod tests {
    use super::{Outcome, run};

    #[test]
    fn a_session_with_no_start_time_writes_back_the_one_it_was_read_at() {
        // What CI's run 48685406495 found: a TLS 1.3 session with nothing
        // after its master secret, which both oracles' `sess_id` give the
        // clock's time, a timeout of 3, an empty context and group 0.
        let seed = include_bytes!("../../corpus/session-file/tls13-no-optional-fields.der");
        assert_eq!(run(seed), Outcome::Accepted);
    }
}
