//! The session files `s_client -sess_out` writes and `sess_id` reads:
//! OpenSSL's session form from DER and PEM, printed, and written back as
//! 4.1.1's `sess_id` writes it.
//!
//! The seeds are the files both oracles' `s_client -sess_out` wrote, kept in
//! `rust/app-cases/files/sessions/`: TLS 1.3 and TLS 1.2, by ticket and by
//! session ID, with a certificate and with a pre-shared key alone.

use oxi_ssl_asn1::{Class, Reader, Writer};
use oxi_ssl_cli::net::session::{LABEL, Session};

use super::{Outcome, combine, round_trip};

/// The clocks, in seconds since 1970, the input is read at, then what it
/// wrote, then what that wrote, so a start time a write drops shows as the
/// next clock's. None is 0: a session read at 1970 with no start time of
/// its own has one of 0, which both oracles keep as none and write not at
/// all.
const FIRST_READ: u64 = 1;
const SECOND_READ: u64 = 2;
const THIRD_READ: u64 = 3;

const TIME: u32 = 1;
const TIMEOUT: u32 = 2;
/// The timeout both oracles give a session that names none.
const DEFAULT_TIMEOUT: u64 = 3;
const NANOS_PER_SECOND: u64 = 1_000_000_000;

pub(crate) fn run(input: &[u8]) -> Outcome {
    let pem = oxi_ssl_pem::decode_labeled(input, LABEL).ok();
    combine([
        written_back(input, Session::from_der(input, FIRST_READ)),
        written_back(
            pem.as_ref().map_or(&[][..], |block| block.contents()),
            Session::from_pem(input, FIRST_READ),
        ),
    ])
}

/// A session prints, and writes DER and PEM that read back as a session
/// that writes the same DER. The first write is not the input's bytes:
/// it adds the fields 4.1.1 always writes and drops the zeros it never
/// does. `der` is the session as the input gives it.
fn written_back(der: &[u8], read: Option<Session>) -> Outcome {
    let Some(session) = read else {
        return Outcome::Rejected;
    };
    let _ = (session.text(), session.nss(), session.peer());
    let written = session.to_der();
    combine([
        written_again(
            "Session",
            "DER",
            der,
            &written,
            &session,
            |session, clock| Session::from_der(&session.to_der(), clock),
        ),
        written_again(
            "Session PEM",
            "PEM",
            der,
            &written,
            &session,
            |session, clock| Session::from_pem(session.to_pem().as_bytes(), clock),
        ),
    ])
}

/// `session`, first written as `written`, read back through `reread` in
/// its `form` at the second clock and written again, then, when
/// [`settles`] asks, at the third.
fn written_again(
    what: &str,
    form: &str,
    der: &[u8],
    written: &[u8],
    session: &Session,
    reread: impl Fn(&Session, u64) -> Option<Session>,
) -> Outcome {
    let refused = || Outcome::Mismatch(format!("Session wrote {form} it refuses"));
    let Some(second) = reread(session, SECOND_READ) else {
        return refused();
    };
    let again = second.to_der();
    settles(what, der, written, &again, || {
        match reread(&second, THIRD_READ) {
            Some(third) => round_trip(what, &again, &third.to_der()),
            None => refused(),
        }
    })
}

/// Whether `again`, the second write of the session `der` first written as
/// `written`, is that first write, or is what both oracles write there
/// after dropping a start time or timeout that wrapped.
///
/// 4.1.1 and 3.5.10 keep both as nanoseconds in 64 bits, so 2^55 seconds
/// wraps to 0 and 18446744074 to 0.29 seconds. Their `sess_id` writes such
/// a field not at all, and reading that back gives the start time the
/// clock's time and the timeout 3 seconds, which the next write keeps. The
/// check allows that difference for a field whose given value wraps, and
/// then `third` must show the second write kept. Nowhere else does 4.1.1
/// drop a field, so every other difference fails as it always has.
fn settles(
    what: &str,
    der: &[u8],
    written: &[u8],
    again: &[u8],
    third: impl FnOnce() -> Outcome,
) -> Outcome {
    if again == written {
        return Outcome::Accepted;
    }
    if restored(der, written).as_deref() == Some(again) {
        return third();
    }
    round_trip(what, written, again)
}

/// `written` with each start time or timeout it lacks that `der` gives as
/// one that wraps to under a second, put back as both oracles' next read
/// puts it: the start time as the second clock, the timeout as 3 seconds;
/// `None` when it lacks no such field.
fn restored(der: &[u8], written: &[u8]) -> Option<Vec<u8>> {
    let dropped: Vec<(u32, u64)> = [(TIME, SECOND_READ), (TIMEOUT, DEFAULT_TIMEOUT)]
        .into_iter()
        .filter(|&(tag, _)| field(der, tag).is_some_and(wraps) && field(written, tag).is_none())
        .collect();
    if dropped.is_empty() {
        return None;
    }
    let mut fields = Reader::new(written).read_sequence().ok()?;
    let mut elements = Vec::new();
    while !fields.is_empty() {
        elements.push(fields.read_element().ok()?);
    }
    let mut w = Writer::new();
    w.sequence(|w| {
        let mut dropped = dropped.into_iter().peekable();
        for element in &elements {
            let tag = element.tag();
            while let Some(&(number, value)) = dropped.peek()
                && tag.class() == Class::ContextSpecific
                && number < tag.number()
            {
                w.explicit(number, |w| w.write(&value));
                dropped.next();
            }
            w.element(tag, element.contents());
        }
        for (number, value) in dropped {
            w.explicit(number, |w| w.write(&value));
        }
    });
    Some(w.into_vec())
}

/// The number under context tag `tag` in the session `der`, if it has one.
fn field(der: &[u8], tag: u32) -> Option<u64> {
    let mut fields = Reader::new(der).read_sequence().ok()?;
    while !fields.is_empty() {
        let element = fields.read_element().ok()?;
        if element.tag().class() == Class::ContextSpecific && element.tag().number() == tag {
            return Reader::new(element.contents()).read().ok();
        }
    }
    None
}

/// Whether `seconds`, not 0, wraps to under one second as nanoseconds in
/// 64 bits.
fn wraps(seconds: u64) -> bool {
    seconds != 0 && seconds.wrapping_mul(NANOS_PER_SECOND) < NANOS_PER_SECOND
}

#[cfg(test)]
mod tests {
    use oxi_ssl_asn1::{Reader, Writer};
    use oxi_ssl_cli::net::session::Session;

    use super::{FIRST_READ, Outcome, SECOND_READ, TIME, TIMEOUT, run, settles};

    const NO_OPTIONAL_FIELDS: &[u8] =
        include_bytes!("../../corpus/session-file/tls13-no-optional-fields.der");

    /// The seed with nothing after its master secret, with `seconds` under
    /// context tag `tag` after it.
    fn with_field(tag: u32, seconds: u64) -> Vec<u8> {
        let mut fields = Reader::new(NO_OPTIONAL_FIELDS)
            .read_sequence()
            .expect("a session");
        let mut w = Writer::new();
        w.sequence(|w| {
            while !fields.is_empty() {
                let element = fields.read_element().expect("a field");
                w.element(element.tag(), element.contents());
            }
            w.explicit(tag, |w| w.write(&seconds));
        });
        w.into_vec()
    }

    #[test]
    fn a_session_with_no_start_time_writes_back_the_one_it_was_read_at() {
        // What CI's run 48685406495 found: a TLS 1.3 session with nothing
        // after its master secret, which both oracles' `sess_id` give the
        // clock's time, a timeout of 3, an empty context and group 0.
        assert_eq!(run(NO_OPTIONAL_FIELDS), Outcome::Accepted);
    }

    #[test]
    fn a_start_time_that_wraps_is_put_back_as_both_oracles_put_it() {
        let seeds: [(&[u8], u64); 2] = [
            (
                include_bytes!("../../corpus/session-file/start-time-wraps-to-zero.der"),
                1 << 55,
            ),
            (
                include_bytes!("../../corpus/session-file/start-time-wraps-under-a-second.der"),
                18_446_744_074,
            ),
        ];
        for (seed, seconds) in seeds {
            assert_eq!(seed, with_field(TIME, seconds), "{seconds}");
            assert_eq!(run(seed), Outcome::Accepted, "{seconds}");
        }
    }

    #[test]
    fn a_timeout_that_wraps_is_put_back_as_both_oracles_put_it() {
        let seeds: [(&[u8], u64); 2] = [
            (
                include_bytes!("../../corpus/session-file/timeout-wraps-to-zero.der"),
                1 << 55,
            ),
            (
                include_bytes!("../../corpus/session-file/timeout-wraps-under-a-second.der"),
                18_446_744_074,
            ),
        ];
        for (seed, seconds) in seeds {
            assert_eq!(seed, with_field(TIMEOUT, seconds), "{seconds}");
            assert_eq!(run(seed), Outcome::Accepted, "{seconds}");
        }
        let both = include_bytes!("../../corpus/session-file/start-time-and-timeout-wrap.der");
        assert_eq!(run(both), Outcome::Accepted);
    }

    #[test]
    fn a_dropped_start_time_that_does_not_wrap_still_fails() {
        // The first and second writes of the seed whose start time wraps:
        // the first drops it, the second puts it back as the second clock.
        let wrapping = with_field(TIME, 1 << 55);
        let written = Session::from_der(&wrapping, FIRST_READ)
            .expect("reads")
            .to_der();
        let again = Session::from_der(&written, SECOND_READ)
            .expect("reads again")
            .to_der();
        let kept = || Outcome::Accepted;
        assert_eq!(
            settles("Session", &wrapping, &written, &again, kept),
            Outcome::Accepted
        );
        // The same two writes, judged against a start time of 5 seconds,
        // which no oracle drops, fail as they did before the rule.
        let today = Outcome::Mismatch(
            "Session: read 111 bytes, wrote 116, first difference at offset 1".into(),
        );
        assert_eq!(
            settles("Session", &with_field(TIME, 5), &written, &again, kept),
            today
        );
        // So does a start time put back as anything but the second clock.
        let other = Session::from_der(&written, 7)
            .expect("reads again")
            .to_der();
        assert!(matches!(
            settles("Session", &wrapping, &written, &other, kept),
            Outcome::Mismatch(_)
        ));
    }
}
