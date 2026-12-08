//! The certificate status index `ocsp -index` reads: the text database
//! `openssl ca` keeps (openssl-ca(1)), one certificate to a line, as both
//! oracles read it (docs/research/cli-ocsp.md, "The index file").
//!
//! A line ends in `\n`, and a last line without one is not read. A line
//! starting with `#` is a comment. Every other line holds six fields split
//! by tabs: the status (its first letter: `V` valid, `R` revoked, anything
//! else left out of a response), the expiry (not read), the revocation
//! field, the serial number in hex, the file name, and the subject. A line
//! with another number of fields, a serial number two lines share, or a
//! subject two valid lines share keeps the file from loading. A serial
//! number of upper-case hex digits is read as its value, so `0010` and
//! `10` are one number; any other text names no certificate a request can
//! ask for, except the very text the oracle writes for a negative number.

use std::cell::RefCell;
use std::collections::BTreeMap;

use oxi_ssl::asn1::{DateTime, GeneralizedTime, ObjectIdentifier, Writer};
use oxi_ssl::ocsp::{CertStatus, RevocationReason, StatusSource, oid};
use oxi_ssl::x509::{
    Certificate, CrlReason, Extension, SerialNumber, date_time_from_unix, unix_from_date_time,
};

/// What one line says.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Status {
    Valid,
    /// Revoked, with the revocation field as written.
    Revoked(Vec<u8>),
    /// Expired, or any other letter: left out of a response.
    Other,
}

/// An index file, read.
#[derive(Clone, Debug, Default)]
pub struct Index {
    /// Each certificate by its serial number's key ([`serial_key`]).
    entries: BTreeMap<Vec<u8>, Status>,
}

/// Why an index file did not load.
#[derive(Debug, PartialEq, Eq)]
pub enum IndexError {
    /// A line without six fields.
    Unreadable,
    /// Two lines with one serial number, or two valid lines with one
    /// subject: which index, and the two lines' numbers from 0, comments
    /// not counted.
    Clash(&'static str, usize, usize),
}

impl IndexError {
    /// The line the oracle prints before `Problem with index file`, if any:
    /// `Error creating serial number index:(2,FIRST,SECOND)` or `Error
    /// creating name index:(...)`.
    pub fn line(&self) -> Option<String> {
        match self {
            Self::Unreadable => None,
            Self::Clash(index, first, second) => {
                Some(format!("Error creating {index} index:(2,{first},{second})"))
            }
        }
    }
}

impl Index {
    /// The index in `bytes`: every line read first, then the serial
    /// numbers checked for a clash, then the valid lines' subjects.
    ///
    /// # Errors
    ///
    /// [`IndexError`] when it does not load.
    pub fn parse(bytes: &[u8]) -> Result<Self, IndexError> {
        let mut rows = Vec::new();
        for line in bytes.split_inclusive(|&byte| byte == b'\n') {
            let Some(line) = line.strip_suffix(b"\n") else {
                break;
            };
            if line.first() == Some(&b'#') {
                continue;
            }
            let fields: Vec<&[u8]> = line.split(|&byte| byte == b'\t').collect();
            let [status, _expiry, revocation, serial, _file, subject] = fields[..] else {
                return Err(IndexError::Unreadable);
            };
            let status = match status.first() {
                Some(b'V') => Status::Valid,
                Some(b'R') => Status::Revoked(revocation.to_vec()),
                _ => Status::Other,
            };
            rows.push((serial_key(serial), subject, status));
        }
        let mut seen = BTreeMap::new();
        for (row, (key, _, _)) in rows.iter().enumerate() {
            if let Some(first) = seen.insert(key, row) {
                return Err(IndexError::Clash("serial number", first, row));
            }
        }
        let mut subjects = BTreeMap::new();
        for (row, (_, subject, status)) in rows.iter().enumerate() {
            if *status == Status::Valid
                && let Some(first) = subjects.insert(*subject, row)
            {
                return Err(IndexError::Clash("name", first, row));
            }
        }
        let entries = rows
            .into_iter()
            .map(|(key, _, status)| (key, status))
            .collect();
        Ok(Self { entries })
    }
}

/// The key a serial number field is filed under: the oracle's hex text of
/// its value (upper case, an even number of digits, `00` for zero) when
/// it is written in upper-case hex digits, the text as it is otherwise.
fn serial_key(field: &[u8]) -> Vec<u8> {
    let hex = |byte: &u8| byte.is_ascii_digit() || (b'A'..=b'F').contains(byte);
    if !field.iter().all(hex) {
        return field.to_vec();
    }
    let digits: &[u8] = match field.iter().position(|&byte| byte != b'0') {
        Some(first) => &field[first..],
        None => b"",
    };
    let mut key = Vec::with_capacity(digits.len() + 2);
    if digits.is_empty() {
        key.extend_from_slice(b"00");
    } else if digits.len() % 2 == 1 {
        key.push(b'0');
    }
    key.extend_from_slice(digits);
    key
}

/// The key of a serial number a request asks about: its magnitude in the
/// oracle's hex, after `-` when it is negative.
fn request_key(serial: &SerialNumber) -> Vec<u8> {
    let bytes = serial.as_bytes();
    let negative = bytes.first().is_some_and(|&top| top & 0x80 != 0);
    let magnitude = if negative {
        let mut value = bytes.to_vec();
        for byte in &mut value {
            *byte = !*byte;
        }
        for byte in value.iter_mut().rev() {
            let (sum, carry) = byte.overflowing_add(1);
            *byte = sum;
            if !carry {
                break;
            }
        }
        value
    } else {
        bytes.to_vec()
    };
    let start = magnitude
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(magnitude.len());
    let mut key = Vec::new();
    if negative {
        key.push(b'-');
    }
    if start == magnitude.len() {
        key.extend_from_slice(b"00");
    }
    for byte in &magnitude[start..] {
        key.extend_from_slice(&crate::commands::hex_pair(*byte).map(|d| d.to_ascii_uppercase()));
    }
    key
}

/// What answering a request printed, and whether a revocation date that
/// does not read turned the answer into an internal error.
#[derive(Debug, Default)]
pub struct Notes {
    /// Lines for stderr, in the order met.
    pub lines: Vec<Vec<u8>>,
    /// The revocation date that did not read, if one did not.
    pub bad_date: Option<Vec<u8>>,
}

/// An [`Index`] answering a [`Responder`](oxi_ssl::ocsp::Responder),
/// noting what the oracle prints on the way.
pub struct Lookup<'a> {
    index: &'a Index,
    notes: RefCell<Notes>,
}

impl<'a> Lookup<'a> {
    /// Answers from `index`.
    pub fn new(index: &'a Index) -> Self {
        Self {
            index,
            notes: RefCell::new(Notes::default()),
        }
    }

    /// What answering printed, and whether it failed.
    pub fn into_notes(self) -> Notes {
        self.notes.into_inner()
    }
}

impl StatusSource for Lookup<'_> {
    fn status(
        &self,
        _ca: &Certificate,
        serial: &SerialNumber,
    ) -> Option<(CertStatus, Vec<Extension>)> {
        let mut notes = self.notes.borrow_mut();
        if notes.bad_date.is_some() {
            return None;
        }
        match self.index.entries.get(&request_key(serial)) {
            None => Some((CertStatus::Unknown, Vec::new())),
            Some(Status::Valid) => Some((CertStatus::Good, Vec::new())),
            Some(Status::Other) => None,
            Some(Status::Revoked(field)) => match revocation(field, &mut notes.lines) {
                Ok(answer) => Some(answer),
                Err(date) => {
                    let mut line = b"invalid revocation date ".to_vec();
                    line.extend_from_slice(&date);
                    notes.lines.push(line);
                    notes.bad_date = Some(date);
                    None
                }
            },
        }
    }
}

/// A revocation field, `TIME[,REASON[,MORE]]`, as the oracle answers it:
/// TIME a UTCTime ([`utc_time`]); REASON one of `openssl ca`'s names, any
/// case, with `holdInstruction,OID` giving certificateHold and its hold
/// instruction, and `keyTime,TIME` and `CAkeyTime,TIME` keyCompromise and
/// cACompromise with an invalidity date (a GeneralizedTime). A reason that
/// does not read, or lacks its OID or time, is noted and left out. `Err`
/// holds a date that does not read.
fn revocation(
    field: &[u8],
    notes: &mut Vec<Vec<u8>>,
) -> Result<(CertStatus, Vec<Extension>), Vec<u8>> {
    let mut parts = field.split(|&byte| byte == b',');
    let date = parts.next().unwrap_or_default();
    let time = utc_time(date).ok_or_else(|| date.to_vec())?;
    let mut extensions = Vec::new();
    let reason = match parts.next() {
        None => None,
        Some(name) => {
            let lower = name.to_ascii_lowercase();
            let more = parts.next();
            let mut note = |what: &[u8], text: &[u8]| {
                notes.push([what, text].concat());
                None
            };
            match lower.as_slice() {
                b"unspecified" => Some(CrlReason::Unspecified),
                b"keycompromise" => Some(CrlReason::KeyCompromise),
                b"cacompromise" => Some(CrlReason::CaCompromise),
                b"affiliationchanged" => Some(CrlReason::AffiliationChanged),
                b"superseded" => Some(CrlReason::Superseded),
                b"cessationofoperation" => Some(CrlReason::CessationOfOperation),
                b"certificatehold" => Some(CrlReason::CertificateHold),
                b"removefromcrl" => Some(CrlReason::RemoveFromCrl),
                b"holdinstruction" => match more {
                    None => note(b"missing hold instruction", b""),
                    Some(text) => match hold_instruction(text) {
                        Some(instruction) => {
                            extensions.push(instruction);
                            Some(CrlReason::CertificateHold)
                        }
                        None => note(b"invalid object identifier ", text),
                    },
                },
                b"keytime" | b"cakeytime" => match more {
                    None => note(b"missing compromised time", b""),
                    Some(text) => match generalized_time(text) {
                        Some(when) => {
                            let mut writer = Writer::new();
                            writer.write(&GeneralizedTime::new(when));
                            extensions.extend(
                                Extension::new(oid::INVALIDITY_DATE, false, writer.into_vec()).ok(),
                            );
                            Some(if lower == b"keytime" {
                                CrlReason::KeyCompromise
                            } else {
                                CrlReason::CaCompromise
                            })
                        }
                        None => note(b"invalid compromised time ", text),
                    },
                },
                _ => note(b"invalid reason code ", name),
            }
        }
    };
    Ok((
        CertStatus::Revoked {
            time,
            reason: reason.map(RevocationReason::Named),
        },
        extensions,
    ))
}

/// The hold instruction extension (RFC 5280 section 5.3.2's holdInstructionCode)
/// naming `text`: a short or long object name, or dotted digits.
fn hold_instruction(text: &[u8]) -> Option<Extension> {
    let name = std::str::from_utf8(text).ok()?;
    let oid = oxi_ssl::x509::name::object_by_name(name)
        .or_else(|| name.parse::<ObjectIdentifier>().ok())?;
    let mut writer = Writer::new();
    writer.write(&oid);
    Extension::new(oid::HOLD_INSTRUCTION, false, writer.into_vec()).ok()
}

/// `digits` as decimal, if they are all digits.
fn number(digits: &[u8]) -> Option<u16> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// A UTCTime as both oracles read a revocation date: `YYMMDDHHMMSSZ`,
/// years 50 to 99 in the 1900s, or the time in a zone `+hhmm` or `-hhmm`
/// from UTC in place of the `Z`, at most 12 hours 59 minutes, with or
/// without its seconds, moved to UTC.
fn utc_time(text: &[u8]) -> Option<DateTime> {
    let (local, offset) = match text {
        [local @ .., b'Z'] if local.len() == 12 => (local, 0),
        _ => {
            let (local, zone) = text.split_at(text.len().checked_sub(5)?);
            if local.len() != 10 && local.len() != 12 {
                return None;
            }
            let sign = match zone[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let (hours, minutes) = (number(&zone[1..3])?, number(&zone[3..5])?);
            if hours > 12 || minutes > 59 {
                return None;
            }
            (
                local,
                sign * (i64::from(hours) * 3600 + i64::from(minutes) * 60),
            )
        }
    };
    let year = number(&local[..2])?;
    let year = if year < 50 { 2000 + year } else { 1900 + year };
    let seconds: &[u8] = if local.len() == 12 {
        &local[10..]
    } else {
        b"00"
    };
    let time = date(year, &[&local[2..10], seconds].concat())?;
    date_time_from_unix(unix_from_date_time(time) - offset).ok()
}

/// `YYYYMMDDHHMMSSZ`.
fn generalized_time(text: &[u8]) -> Option<DateTime> {
    let [rest @ .., b'Z'] = text else {
        return None;
    };
    if rest.len() != 14 {
        return None;
    }
    date(number(&rest[..4])?, &rest[4..])
}

/// `MMDDHHMMSS` after a year.
fn date(year: u16, rest: &[u8]) -> Option<DateTime> {
    let two = |at: usize| number(&rest[at..at + 2]).and_then(|n| u8::try_from(n).ok());
    DateTime::new(year, two(0)?, two(2)?, two(4)?, two(6)?, two(8)?).ok()
}

#[cfg(test)]
mod tests {
    use oxi_ssl::asn1::Integer;
    use oxi_ssl::x509::SerialNumber;

    use super::{Index, request_key, serial_key};

    fn serial(contents: &[u8]) -> SerialNumber {
        SerialNumber::from_integer(Integer::new(contents).expect("minimal"))
    }

    #[test]
    fn serial_numbers_file_under_the_oracles_hex() {
        assert_eq!(serial_key(b"0010"), b"10");
        assert_eq!(serial_key(b"010"), b"10");
        assert_eq!(serial_key(b"A"), b"0A");
        assert_eq!(serial_key(b""), b"00");
        assert_eq!(serial_key(b"a0"), b"a0");
        assert_eq!(serial_key(b"-10"), b"-10");
        assert_eq!(request_key(&serial(&[0x10])), b"10");
        assert_eq!(request_key(&serial(&[0x00, 0xa0])), b"A0");
        assert_eq!(request_key(&serial(&[0x00])), b"00");
        assert_eq!(request_key(&serial(&[0xf0])), b"-10");
        assert_eq!(request_key(&serial(&[0xff, 0x00])), b"-0100");
    }

    #[test]
    fn utc_times_turn_at_1950_and_must_name_a_day() {
        let year = |text: &[u8]| super::utc_time(text).map(|time| time.year());
        assert_eq!(year(b"491231235959Z"), Some(2049));
        assert_eq!(year(b"500101000000Z"), Some(1950));
        assert_eq!(year(b"260231000000Z"), None);
        assert_eq!(year(b"20260301000000Z"), None);
        assert_eq!(year(b"260301000000z"), None);
        let generalized = |text: &[u8]| super::generalized_time(text).map(|time| time.year());
        assert_eq!(generalized(b"20260201000000Z"), Some(2026));
        assert_eq!(generalized(b"260201000000Z"), None);
    }

    /// Both oracles' revocation times for dates in a zone, and the forms
    /// they refuse (docs/research/cli-ocsp.md, "The index file").
    #[test]
    fn utc_times_in_a_zone_move_to_utc() {
        let at = |text: &[u8]| {
            super::utc_time(text).map(|time| {
                (
                    time.year(),
                    time.month(),
                    time.day(),
                    time.hour(),
                    time.minute(),
                    time.second(),
                )
            })
        };
        for (text, utc) in [
            (&b"250101000000+0100"[..], (2024, 12, 31, 23, 0, 0)),
            (b"250101000000-0000", (2025, 1, 1, 0, 0, 0)),
            (b"2501010000-0130", (2025, 1, 1, 1, 30, 0)),
            (b"250101000000+1259", (2024, 12, 31, 11, 1, 0)),
            (b"250101000000-1259", (2025, 1, 1, 12, 59, 0)),
            (b"491231230000-0200", (2050, 1, 1, 1, 0, 0)),
            (b"500101000000+0100", (1949, 12, 31, 23, 0, 0)),
            (b"240229230000-0100", (2024, 3, 1, 0, 0, 0)),
        ] {
            assert_eq!(at(text), Some(utc), "{}", String::from_utf8_lossy(text));
        }
        for refused in [
            &b"250101000000+1300"[..],
            b"250101000000-1300",
            b"250101000000+0060",
            b"2501010000Z",
            b"250101000000",
            b"250101000000+01",
            b"250101000000+0100Z",
            b"250101000000Z+0100",
            b"250101000060+0100",
            b"250229000000+0100",
        ] {
            assert_eq!(at(refused), None, "{}", String::from_utf8_lossy(refused));
        }
    }

    #[test]
    fn a_file_loads_only_when_each_line_is_whole_and_unique() {
        let line =
            |serial: &str, subject: &str| format!("V\t36Z\t\t{serial}\tunknown\t{subject}\n");
        let parse = |text: String| Index::parse(text.as_bytes()).is_ok();
        assert!(parse(line("10", "/CN=a") + &line("11", "/CN=b")));
        assert!(parse(String::new()));
        assert!(parse("# note\n".to_string() + &line("10", "a")));
        assert!(!parse(line("10", "a") + &line("0010", "b")));
        assert!(!parse(line("10", "a") + &line("11", "a")));
        let clash = |text: String| Index::parse(text.as_bytes()).err().and_then(|e| e.line());
        assert_eq!(
            clash(
                line("11", "a")
                    + &line("12", "b")
                    + "# note\n"
                    + &line("13", "c")
                    + &line("12", "d")
            ),
            Some("Error creating serial number index:(2,1,3)".to_string())
        );
        assert_eq!(
            clash(line("10", "a") + &line("11", "b") + &line("12", "c") + &line("13", "b")),
            Some("Error creating name index:(2,1,3)".to_string())
        );
        assert!(parse(line("10", "a") + "E\t36Z\t\t11\tunknown\ta\n"));
        assert!(!parse("\n".to_string() + &line("10", "a")));
        assert!(!parse("V\t36Z\t\t10\tunknown\n".to_string()));
        let unterminated = Index::parse(b"V\t36Z\t\t10\tunknown\ta").expect("loads");
        assert!(unterminated.entries.is_empty());
    }
}
