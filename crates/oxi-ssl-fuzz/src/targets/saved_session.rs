//! The library's session files: `SavedSession`, `Ticket`, and
//! `Tls12Session` from OpenSSL's session form in DER and PEM, the reader a
//! client resumes from, apart from the CLI's own reader that
//! `session-file` fuzzes.

use core::ops::Deref;

use oxi_ssl_tls::{Error, SESSION_PEM_LABEL, SavedSession, Ticket, Tls12Session};

use super::{Outcome, combine, round_trip};

pub(crate) fn run(input: &[u8]) -> Outcome {
    combine([
        written_back(input, SavedSession::from_der(input).ok(), false),
        written_back(input, SavedSession::from_pem(input).ok(), true),
    ])
}

/// A session reads the same through the reader of its version, writes DER
/// and PEM that read back as a session that writes the same DER, and a
/// second write is the first.
fn written_back(input: &[u8], read: Option<SavedSession>, pem: bool) -> Outcome {
    let Some(session) = read else {
        return Outcome::Rejected;
    };
    let Ok(written) = session.to_der() else {
        return Outcome::Mismatch("a session that reads does not write".into());
    };
    let own = match (&session, pem) {
        (SavedSession::Tls13(_), false) => Ticket::from_der(input).and_then(|t| t.to_der()),
        (SavedSession::Tls13(_), true) => Ticket::from_pem(input).and_then(|t| t.to_der()),
        (SavedSession::Tls12(_), false) => Tls12Session::from_der(input).and_then(|s| s.to_der()),
        (SavedSession::Tls12(_), true) => Tls12Session::from_pem(input).and_then(|s| s.to_der()),
    };
    let der = SavedSession::from_der(&written).and_then(|read| read.to_der());
    let pem = session
        .to_pem()
        .and_then(|text| SavedSession::from_pem(text.as_bytes()))
        .and_then(|read| read.to_der());
    combine([
        same("the version's own reader", &written, own),
        same("SavedSession DER", &written, der),
        same("SavedSession PEM", &written, pem),
    ])
}

/// Whether a second read and write gave the DER first written.
fn same(what: &str, written: &[u8], again: Result<impl Deref<Target = Vec<u8>>, Error>) -> Outcome {
    match again {
        Ok(der) => round_trip(what, written, &der),
        Err(error) => Outcome::Mismatch(format!("{what} refuses what was written: {error}")),
    }
}

/// The DER inside each PEM session file the CLI's cases keep, so DER
/// mutation starts from DER.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let root = crate::repository_root();
    crate::seeds::glob(&root, "rust/app-cases/files/sessions/*.pem")
        .into_iter()
        .filter_map(|path| std::fs::read(path).ok())
        .filter_map(|text| {
            oxi_ssl_pem::decode_labeled(&text, SESSION_PEM_LABEL)
                .ok()
                .map(|block| block.contents().to_vec())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Outcome, run, seeds};

    #[test]
    fn the_sessions_both_oracles_wrote_read_and_write_back() {
        let seeds = seeds();
        assert!(seeds.len() >= 10, "{} seeds", seeds.len());
        let accepted = seeds
            .iter()
            .filter(|seed| {
                let outcome = run(seed);
                assert!(!matches!(outcome, Outcome::Mismatch(_)), "{outcome:?}");
                outcome == Outcome::Accepted
            })
            .count();
        assert!(accepted >= 6, "{accepted} of {} read", seeds.len());
    }
}
