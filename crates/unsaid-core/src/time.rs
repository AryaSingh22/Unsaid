//! RFC 3339 UTC timestamps with second precision (SPEC §8.5): `"2026-12-07T12:01:00Z"`.

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::Error;

/// A point in time, whole seconds since the Unix epoch, from 1970-01-01T00:00:00Z to
/// 9999-12-31T23:59:59Z.
///
/// The only accepted text form is exactly `YYYY-MM-DDTHH:MM:SSZ`: uppercase `T` and `Z`, no
/// fractional seconds, no offsets, no leap second (`:60`). That is the form the server emits, so
/// strict parsing rejects nothing valid. `expires_at` is informational; the server's clock decides
/// (SPEC §8.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(u64);

const SECS_PER_DAY: u64 = 86_400;
/// Days from 0000-03-01 to 1970-01-01 in the proleptic Gregorian calendar.
const EPOCH_SHIFT_DAYS: u64 = 719_468;
const DAYS_PER_ERA: u64 = 146_097;

impl Timestamp {
    /// The Unix epoch.
    pub const UNIX_EPOCH: Self = Self(0);
    /// 9999-12-31T23:59:59Z, the last instant with a four-digit year.
    pub const MAX: Self = Self(253_402_300_799);

    /// From seconds since the Unix epoch; fails above [`Timestamp::MAX`].
    pub const fn from_unix_seconds(secs: u64) -> Result<Self, Error> {
        if secs > Self::MAX.0 {
            return Err(Error::InvalidTimestamp);
        }
        Ok(Self(secs))
    }

    /// Seconds since the Unix epoch.
    pub const fn unix_seconds(self) -> u64 {
        self.0
    }

    /// Parses the strict form `YYYY-MM-DDTHH:MM:SSZ`.
    pub fn parse(s: &str) -> Result<Self, Error> {
        let bytes: &[u8; 20] = s
            .as_bytes()
            .try_into()
            .map_err(|_| Error::InvalidTimestamp)?;
        let [
            y0,
            y1,
            y2,
            y3,
            b'-',
            mo0,
            mo1,
            b'-',
            d0,
            d1,
            b'T',
            h0,
            h1,
            b':',
            mi0,
            mi1,
            b':',
            s0,
            s1,
            b'Z',
        ] = *bytes
        else {
            return Err(Error::InvalidTimestamp);
        };
        let year = digits(&[y0, y1, y2, y3])?;
        let month = digits(&[mo0, mo1])?;
        let day = digits(&[d0, d1])?;
        let hour = digits(&[h0, h1])?;
        let minute = digits(&[mi0, mi1])?;
        let second = digits(&[s0, s1])?;

        if year < 1970
            || !(1..=12).contains(&month)
            || day < 1
            || day > days_in_month(year, month)
            || hour > 23
            || minute > 59
            || second > 59
        {
            return Err(Error::InvalidTimestamp);
        }
        let days = days_from_civil(year, month, day);
        Self::from_unix_seconds(days * SECS_PER_DAY + hour * 3600 + minute * 60 + second)
    }
}

/// Parses ASCII decimal digits; anything else (including `+`, `-`, spaces) fails.
fn digits(ds: &[u8]) -> Result<u64, Error> {
    ds.iter().try_fold(0u64, |acc, &d| {
        if d.is_ascii_digit() {
            Ok(acc * 10 + u64::from(d - b'0'))
        } else {
            Err(Error::InvalidTimestamp)
        }
    })
}

const fn is_leap(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

const fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 for a valid date with `year ≥ 1970` (H. Hinnant, `days_from_civil`,
/// restricted to non-negative eras).
const fn days_from_civil(year: u64, month: u64, day: u64) -> u64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12; // March = 0
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * DAYS_PER_ERA + doe - EPOCH_SHIFT_DAYS
}

/// `(year, month, day)` for days since 1970-01-01 (H. Hinnant, `civil_from_days`).
const fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + EPOCH_SHIFT_DAYS;
    let era = z / DAYS_PER_ERA;
    let doe = z - era * DAYS_PER_ERA;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (year, month, day) = civil_from_days(self.0 / SECS_PER_DAY);
        let secs = self.0 % SECS_PER_DAY;
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            secs / 3600,
            secs / 60 % 60,
            secs % 60
        )
    }
}

impl FromStr for Timestamp {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        Self::parse(s)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TimestampVisitor;

        impl serde::de::Visitor<'_> for TimestampVisitor {
            type Value = Timestamp;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an RFC 3339 UTC timestamp YYYY-MM-DDTHH:MM:SSZ")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Timestamp, E> {
                Timestamp::parse(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(TimestampVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference values from GNU `date -u -d <ts> +%s`.
    const VECTORS: &[(&str, u64)] = &[
        ("1970-01-01T00:00:00Z", 0),
        ("2000-02-29T00:00:00Z", 951_782_400),
        ("2026-12-07T12:01:00Z", 1_796_644_860),
        ("2100-03-01T00:00:00Z", 4_107_542_400),
        ("9999-12-31T23:59:59Z", 253_402_300_799),
    ];

    #[test]
    fn vectors() {
        for &(text, secs) in VECTORS {
            let ts = Timestamp::from_unix_seconds(secs).unwrap();
            assert_eq!(ts.to_string(), text);
            assert_eq!(Timestamp::parse(text), Ok(ts));
        }
    }

    #[test]
    fn round_trip_many_days() {
        // Every day boundary ± 1 s across the whole range, sampled with a prime stride.
        let mut days = 0u64;
        while days * SECS_PER_DAY <= Timestamp::MAX.0 {
            for secs in [days * SECS_PER_DAY, (days * SECS_PER_DAY).saturating_sub(1)] {
                let ts = Timestamp::from_unix_seconds(secs).unwrap();
                assert_eq!(Timestamp::parse(&ts.to_string()), Ok(ts), "{secs}");
            }
            days += 97;
        }
        // Consecutive days over a few leap cycles.
        for days in 10_950..13_000 {
            let ts = Timestamp::from_unix_seconds(days * SECS_PER_DAY + 43_199).unwrap();
            assert_eq!(Timestamp::parse(&ts.to_string()), Ok(ts));
        }
    }

    #[test]
    fn rejects_non_strict_forms() {
        for bad in [
            "",
            "2026-12-07T12:01:00",
            "2026-12-07t12:01:00Z",
            "2026-12-07T12:01:00z",
            "2026-12-07 12:01:00Z",
            "2026-12-07T12:01:00.000Z",
            "2026-12-07T12:01:00+00:00",
            "2026-12-07T12:01Z",
            " 2026-12-07T12:01:00Z",
            "2026-12-07T12:01:00Z ",
            "+026-12-07T12:01:00Z",
            "2026-1-07T12:01:00Z ",
            "2026-12-07T12:01:+0Z",
            "２026-12-07T12:01:00Z",
        ] {
            assert_eq!(
                Timestamp::parse(bad),
                Err(Error::InvalidTimestamp),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn rejects_out_of_range_fields() {
        for bad in [
            "1969-12-31T23:59:59Z",
            "2026-00-07T12:01:00Z",
            "2026-13-07T12:01:00Z",
            "2026-12-00T12:01:00Z",
            "2026-12-32T12:01:00Z",
            "2026-04-31T12:01:00Z",
            "2026-02-29T12:01:00Z",
            "1900-02-29T00:00:00Z",
            "2026-12-07T24:00:00Z",
            "2026-12-07T12:60:00Z",
            "2026-12-07T12:01:60Z",
        ] {
            assert_eq!(
                Timestamp::parse(bad),
                Err(Error::InvalidTimestamp),
                "{bad:?}"
            );
        }
        assert!(Timestamp::parse("2000-02-29T00:00:00Z").is_ok());
        assert!(Timestamp::parse("2024-02-29T00:00:00Z").is_ok());
        assert_eq!(
            Timestamp::from_unix_seconds(Timestamp::MAX.0 + 1),
            Err(Error::InvalidTimestamp)
        );
    }

    #[test]
    fn serde_json() {
        let ts = Timestamp::parse("2026-12-07T12:01:00Z").unwrap();
        let json = serde_json::to_string(&ts).unwrap();
        assert_eq!(json, "\"2026-12-07T12:01:00Z\"");
        assert_eq!(serde_json::from_str::<Timestamp>(&json).unwrap(), ts);
        assert!(serde_json::from_str::<Timestamp>("1796644860").is_err());
        assert!(serde_json::from_str::<Timestamp>("\"2026-12-07T12:01:00.5Z\"").is_err());
    }
}
