use alloc::vec::Vec;

use crate::{Error, Primitive, Tag};

/// A calendar date and a time of day to the second, in UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DateTime {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
}

impl DateTime {
    /// A date and time in the Gregorian calendar, years 0 to 9999.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidTime`] when the date does not exist, such as
    /// 2023-02-29, or the time is outside 00:00:00 to 23:59:59.
    pub const fn new(
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Result<Self, Error> {
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let days_in_month = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return Err(Error::InvalidTime),
        };
        if year > 9999 || day == 0 || day > days_in_month || hour > 23 || minute > 59 || second > 59
        {
            return Err(Error::InvalidTime);
        }
        Ok(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        })
    }

    /// The year.
    pub const fn year(&self) -> u16 {
        self.year
    }

    /// The month, 1 to 12.
    pub const fn month(&self) -> u8 {
        self.month
    }

    /// The day of the month, from 1.
    pub const fn day(&self) -> u8 {
        self.day
    }

    /// The hour, 0 to 23.
    pub const fn hour(&self) -> u8 {
        self.hour
    }

    /// The minute, 0 to 59.
    pub const fn minute(&self) -> u8 {
        self.minute
    }

    /// The second, 0 to 59.
    pub const fn second(&self) -> u8 {
        self.second
    }
}

/// A UTCTime: `YYMMDDHHMMSSZ`, for the years 1950 to 2049 (X.690 11.8 and
/// RFC 5280 section 4.1.2.5.1). A two-digit year below 50 is in the 2000s.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcTime(DateTime);

impl UtcTime {
    /// A UTCTime for `date_time`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidTime`] for a year outside 1950 to 2049.
    pub const fn new(date_time: DateTime) -> Result<Self, Error> {
        if date_time.year < 1950 || date_time.year > 2049 {
            return Err(Error::InvalidTime);
        }
        Ok(Self(date_time))
    }

    /// The date and time.
    pub const fn date_time(&self) -> DateTime {
        self.0
    }
}

impl Primitive<'_> for UtcTime {
    const TAG: Tag = Tag::UTC_TIME;

    fn decode(contents: &[u8]) -> Result<Self, Error> {
        let [yy, month, day, hour, minute, second] = parse_fields(contents)?;
        let year = u16::from(yy) + if yy < 50 { 2000 } else { 1900 };
        Self::new(DateTime::new(year, month, day, hour, minute, second)?)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        let t = self.0;
        push_fields(
            out,
            &[
                (t.year % 100) as u8,
                t.month,
                t.day,
                t.hour,
                t.minute,
                t.second,
            ],
        );
    }
}

/// A GeneralizedTime: `YYYYMMDDHHMMSSZ` (X.690 11.7 and RFC 5280 section
/// 4.1.2.5.2). Fractional seconds are refused, as RFC 5280 requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GeneralizedTime(DateTime);

impl GeneralizedTime {
    /// A GeneralizedTime for `date_time`.
    pub const fn new(date_time: DateTime) -> Self {
        Self(date_time)
    }

    /// The date and time.
    pub const fn date_time(&self) -> DateTime {
        self.0
    }
}

impl Primitive<'_> for GeneralizedTime {
    const TAG: Tag = Tag::GENERALIZED_TIME;

    fn decode(contents: &[u8]) -> Result<Self, Error> {
        let [century, yy, month, day, hour, minute, second] = parse_fields(contents)?;
        let year = u16::from(century) * 100 + u16::from(yy);
        Ok(Self(DateTime::new(year, month, day, hour, minute, second)?))
    }

    fn encode(&self, out: &mut Vec<u8>) {
        let t = self.0;
        let (century, yy) = ((t.year / 100) as u8, (t.year % 100) as u8);
        push_fields(
            out,
            &[century, yy, t.month, t.day, t.hour, t.minute, t.second],
        );
    }
}

/// Parses `N` two-digit decimal fields followed by `Z`.
fn parse_fields<const N: usize>(contents: &[u8]) -> Result<[u8; N], Error> {
    let digits = contents.strip_suffix(b"Z").ok_or(Error::InvalidTime)?;
    let (pairs, []) = digits.as_chunks::<2>() else {
        return Err(Error::InvalidTime);
    };
    if pairs.len() != N {
        return Err(Error::InvalidTime);
    }
    let mut fields = [0; N];
    for (field, &[tens, ones]) in fields.iter_mut().zip(pairs) {
        if !tens.is_ascii_digit() || !ones.is_ascii_digit() {
            return Err(Error::InvalidTime);
        }
        *field = (tens - b'0') * 10 + (ones - b'0');
    }
    Ok(fields)
}

fn push_fields(out: &mut Vec<u8>, fields: &[u8]) {
    for field in fields {
        out.extend_from_slice(&[b'0' + field / 10, b'0' + field % 10]);
    }
    out.push(b'Z');
}
