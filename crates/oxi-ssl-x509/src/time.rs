//! Validity periods (RFC 5280 section 4.1.2.5).

use oxi_ssl_asn1::{DateTime, GeneralizedTime, Reader, Tag, UtcTime, Writer};

use crate::Error;

/// `Time ::= CHOICE { utcTime UTCTime, generalTime GeneralizedTime }`.
///
/// It keeps the type it was read with, so a certificate writes back byte for
/// byte. [`Time::new`] picks the type RFC 5280 section 4.1.2.5 requires of a
/// CA: UTCTime for 1950 through 2049, GeneralizedTime otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Time {
    /// A UTCTime, years 1950 to 2049.
    Utc(UtcTime),
    /// A GeneralizedTime.
    Generalized(GeneralizedTime),
}

impl Time {
    /// The time in the type RFC 5280 requires for its year.
    ///
    /// ```
    /// use oxi_ssl_asn1::DateTime;
    /// use oxi_ssl_x509::Time;
    ///
    /// let end_2049 = DateTime::new(2049, 12, 31, 23, 59, 59)?;
    /// let start_2050 = DateTime::new(2050, 1, 1, 0, 0, 0)?;
    /// assert!(matches!(Time::new(end_2049), Time::Utc(_)));
    /// assert!(matches!(Time::new(start_2050), Time::Generalized(_)));
    /// # Ok::<(), oxi_ssl_asn1::Error>(())
    /// ```
    pub fn new(date_time: DateTime) -> Self {
        match UtcTime::new(date_time) {
            Ok(utc) => Self::Utc(utc),
            Err(_) => Self::Generalized(GeneralizedTime::new(date_time)),
        }
    }

    /// The date and time.
    pub fn date_time(&self) -> DateTime {
        match self {
            Self::Utc(time) => time.date_time(),
            Self::Generalized(time) => time.date_time(),
        }
    }

    /// Reads either type.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when the next element is neither type or not valid.
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        if reader.peek_tag()? == Some(Tag::UTC_TIME) {
            Ok(Self::Utc(reader.read()?))
        } else {
            Ok(Self::Generalized(reader.read()?))
        }
    }

    /// Writes the time in the type it holds.
    pub fn encode(&self, writer: &mut Writer) {
        match self {
            Self::Utc(time) => writer.write(time),
            Self::Generalized(time) => writer.write(time),
        }
    }
}

impl From<DateTime> for Time {
    fn from(date_time: DateTime) -> Self {
        Self::new(date_time)
    }
}

/// `Validity ::= SEQUENCE { notBefore Time, notAfter Time }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Validity {
    /// The first moment the certificate is valid.
    pub not_before: Time,
    /// The last moment the certificate is valid. RFC 5280 writes
    /// 99991231235959Z for a certificate with no expiry.
    pub not_after: Time,
}

impl Validity {
    /// A validity period, each end in the type RFC 5280 requires.
    pub fn new(not_before: DateTime, not_after: DateTime) -> Self {
        Self {
            not_before: Time::new(not_before),
            not_after: Time::new(not_after),
        }
    }

    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut fields = reader.read_sequence()?;
        let not_before = Time::decode(&mut fields)?;
        let not_after = Time::decode(&mut fields)?;
        fields.finish()?;
        Ok(Self {
            not_before,
            not_after,
        })
    }

    pub(crate) fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            self.not_before.encode(w);
            self.not_after.encode(w);
        });
    }
}
