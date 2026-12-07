//! Seconds since the Unix epoch, for the validity window and nextUpdate.

use oxi_ssl_asn1::DateTime;
use oxi_ssl_x509::date_time_from_unix;

use crate::Error;

/// Seconds since 1970-01-01T00:00:00Z (the proleptic Gregorian calendar,
/// no leap seconds).
pub(crate) fn unix(time: DateTime) -> i64 {
    let month = i64::from(time.month());
    let year = i64::from(time.year()) - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month_index = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_index + 2) / 5 + i64::from(time.day()) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    days * 86_400
        + i64::from(time.hour()) * 3600
        + i64::from(time.minute()) * 60
        + i64::from(time.second())
}

/// `time` plus `seconds`.
pub(crate) fn add_seconds(time: DateTime, seconds: u64) -> Result<DateTime, Error> {
    let seconds = i64::try_from(seconds).map_err(|_| Error::InvalidValue)?;
    let later = unix(time).checked_add(seconds).ok_or(Error::InvalidValue)?;
    Ok(date_time_from_unix(later)?)
}

#[cfg(test)]
mod tests {
    use oxi_ssl_asn1::DateTime;
    use oxi_ssl_x509::date_time_from_unix;

    use super::unix;

    #[test]
    fn unix_inverts_the_x509_conversion() {
        for seconds in [
            0,
            951_782_400,
            1_780_272_000,
            4_102_444_799,
            253_402_300_799,
        ] {
            let time = date_time_from_unix(seconds).expect("in range");
            assert_eq!(unix(time), seconds);
        }
        let leap = DateTime::new(2028, 2, 29, 12, 0, 1).expect("date");
        assert_eq!(unix(leap), 1_835_438_401);
    }
}
