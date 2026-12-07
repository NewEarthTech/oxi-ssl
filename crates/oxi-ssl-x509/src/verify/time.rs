//! Unix time, the form `openssl verify -attime` takes.

use oxi_ssl_asn1::DateTime;

use crate::Error;

/// The UTC date and time `seconds` after 1970-01-01T00:00:00Z, as `-attime`
/// reads its argument.
///
/// # Errors
///
/// [`Error::InvalidValue`] outside the years 0 to 9999.
///
/// ```
/// use oxi_ssl_asn1::DateTime;
/// use oxi_ssl_x509::date_time_from_unix;
///
/// assert_eq!(date_time_from_unix(1780272000)?, DateTime::new(2026, 6, 1, 0, 0, 0)?);
/// assert_eq!(date_time_from_unix(-1)?, DateTime::new(1969, 12, 31, 23, 59, 59)?);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn date_time_from_unix(seconds: i64) -> Result<DateTime, Error> {
    let days = seconds.div_euclid(86_400);
    let second_of_day = seconds.rem_euclid(86_400);
    // Days since 0000-03-01 in the proleptic Gregorian calendar, counted in
    // 400-year eras of 146097 days, with March first so the leap day ends
    // each year.
    let shifted = days.checked_add(719_468).ok_or(Error::InvalidValue)?;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let narrow = |value: i64| u8::try_from(value).map_err(|_| Error::InvalidValue);
    DateTime::new(
        u16::try_from(year).map_err(|_| Error::InvalidValue)?,
        narrow(month)?,
        narrow(day)?,
        narrow(second_of_day / 3600)?,
        narrow(second_of_day / 60 % 60)?,
        narrow(second_of_day % 60)?,
    )
    .map_err(|_| Error::InvalidValue)
}

/// The seconds since 1970-01-01T00:00:00Z of a UTC date and time in the
/// proleptic Gregorian calendar, without leap seconds: the inverse of
/// [`date_time_from_unix`], negative before 1970.
///
/// ```
/// use oxi_ssl_asn1::DateTime;
/// use oxi_ssl_x509::unix_from_date_time;
///
/// assert_eq!(unix_from_date_time(DateTime::new(2026, 6, 1, 0, 0, 0)?), 1_780_272_000);
/// assert_eq!(unix_from_date_time(DateTime::new(1969, 12, 31, 23, 59, 59)?), -1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn unix_from_date_time(time: DateTime) -> i64 {
    let month = i64::from(time.month());
    // Years counted from March, so the leap day ends each one.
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

#[cfg(test)]
mod tests {
    use oxi_ssl_asn1::DateTime;

    use super::{date_time_from_unix, unix_from_date_time};

    #[test]
    fn unix_seconds_invert_the_conversion() {
        for seconds in [
            -62_167_219_200,
            -1,
            0,
            951_782_400,
            1_780_272_000,
            4_102_444_799,
            253_402_300_799,
        ] {
            let time = date_time_from_unix(seconds).expect("in range");
            assert_eq!(unix_from_date_time(time), seconds);
        }
        let leap = DateTime::new(2028, 2, 29, 12, 0, 1).expect("date");
        assert_eq!(unix_from_date_time(leap), 1_835_438_401);
    }

    #[test]
    fn epoch_leap_days_and_the_far_ends() {
        let at = |s| date_time_from_unix(s);
        assert_eq!(
            at(0),
            DateTime::new(1970, 1, 1, 0, 0, 0).map_err(Into::into)
        );
        assert_eq!(
            at(951_782_400),
            DateTime::new(2000, 2, 29, 0, 0, 0).map_err(Into::into)
        );
        assert_eq!(
            at(253_402_300_799),
            DateTime::new(9999, 12, 31, 23, 59, 59).map_err(Into::into)
        );
        assert!(at(253_402_300_800).is_err());
        assert_eq!(
            at(-62_167_219_200),
            DateTime::new(0, 1, 1, 0, 0, 0).map_err(Into::into)
        );
        assert!(at(-62_167_219_201).is_err());
        assert!(at(i64::MAX).is_err());
        assert!(at(i64::MIN).is_err());
    }
}
