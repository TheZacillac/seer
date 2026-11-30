//! Date arithmetic and UTC calendar access shared across the crate.
//!
//! Every instant seer handles is a [`jiff::Timestamp`]: registries, RDAP
//! and certificates all describe absolute times, and seer reports them in
//! UTC only. A `Timestamp` has no calendar fields of its own, so
//! [`UtcFields`] reads them at offset zero — no time zone database is
//! involved (jiff is built without one).

use jiff::civil::DateTime;
use jiff::tz::Offset;
use jiff::{SignedDuration, Timestamp};

/// Calendar fields of an instant, read in UTC.
pub(crate) trait UtcFields {
    /// The civil date and time in UTC.
    fn utc(self) -> DateTime;

    /// The UTC calendar year.
    fn year(self) -> i16;
    /// The UTC month, `1..=12`.
    #[cfg(test)]
    fn month(self) -> i8;
    /// The UTC day of the month, `1..=31`.
    #[cfg(test)]
    fn day(self) -> i8;
}

impl UtcFields for Timestamp {
    fn utc(self) -> DateTime {
        Offset::UTC.to_datetime(self)
    }

    fn year(self) -> i16 {
        self.utc().year()
    }

    #[cfg(test)]
    fn month(self) -> i8 {
        self.utc().month()
    }

    #[cfg(test)]
    fn day(self) -> i8 {
        self.utc().day()
    }
}

/// The instant a civil date and time names when read as UTC, or `None` at
/// the edge of jiff's range (a civil `-9999-01-01` has no `Timestamp`).
pub(crate) fn from_utc(civil: DateTime) -> Option<Timestamp> {
    Offset::UTC.to_timestamp(civil).ok()
}

/// Parses `value` with a strftime-style `format` into a civil date and
/// time. A format with no time-of-day directives reads as midnight.
pub(crate) fn parse_civil(format: &str, value: &str) -> Option<DateTime> {
    jiff::fmt::strtime::parse(format, value)
        .ok()?
        .to_datetime()
        .ok()
}

/// [`parse_civil`], with the result read as UTC.
pub(crate) fn parse_utc(format: &str, value: &str) -> Option<Timestamp> {
    parse_civil(format, value).and_then(from_utc)
}

/// Parses `value` with a `format` that carries a UTC offset (`%z`, `%:z`).
pub(crate) fn parse_with_offset(format: &str, value: &str) -> Option<Timestamp> {
    jiff::fmt::strtime::parse(format, value)
        .ok()?
        .to_timestamp()
        .ok()
}

/// A span of `n` 24-hour days. A `Timestamp` cannot take a calendar-day
/// `Span` (a day's length depends on a time zone); in UTC it is always 24
/// hours. Only the `cli`-gated stores age entries by days.
#[cfg(any(feature = "cli", test))]
pub(crate) const fn days(n: i64) -> SignedDuration {
    SignedDuration::from_hours(24 * n)
}

/// Whole 24-hour days in `duration`, truncated toward zero.
pub(crate) const fn whole_days(duration: SignedDuration) -> i64 {
    duration.as_hours() / 24
}

/// Whole days from `now` until `when`, where any instant already in the past
/// is at least `-1`.
///
/// [`whole_days`] truncates toward zero, so a certificate or registration
/// that expired five hours ago read as `0` ("expires in 0 days!") and
/// slipped past every `< 0` expired check. Plain flooring fixes the sign but
/// overstates the age ("expired 2 days ago" at 25 hours), so whole elapsed
/// days are kept and only the sub-day past case becomes `-1`.
pub(crate) fn days_until(when: Timestamp, now: Timestamp) -> i64 {
    let days = whole_days(when.duration_since(now));
    if days == 0 && when < now {
        -1
    } else {
        days
    }
}

/// A UTC instant from calendar fields, for fixtures.
#[cfg(test)]
pub(crate) fn utc(year: i16, month: i8, day: i8, hour: i8, minute: i8, second: i8) -> Timestamp {
    from_utc(jiff::civil::date(year, month, day).at(hour, minute, second, 0))
        .expect("fixture date is in range")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn past_instants_are_negative_without_overstating_age() {
        let now: Timestamp = "2026-01-10T12:00:00Z".parse().unwrap();
        let h = SignedDuration::from_hours;
        assert_eq!(days_until(now - SignedDuration::from_secs(1), now), -1);
        assert_eq!(days_until(now - h(5), now), -1);
        assert_eq!(days_until(now - h(24), now), -1);
        assert_eq!(days_until(now - h(25), now), -1);
        assert_eq!(days_until(now - h(49), now), -2);
        assert_eq!(days_until(now, now), 0);
        assert_eq!(days_until(now + h(5), now), 0);
        assert_eq!(days_until(now + h(24), now), 1);
        assert_eq!(days_until(now + h(71), now), 2);
    }

    /// `~/.seer` stores (history, watchlist, baselines) written before the
    /// move from chrono hold its spellings; they must still load, and as the
    /// same instant.
    #[test]
    fn timestamps_written_by_chrono_still_deserialize() {
        let want = utc(2026, 1, 10, 12, 0, 0);
        for stored in [
            "\"2026-01-10T12:00:00Z\"",
            "\"2026-01-10T12:00:00+00:00\"",
            "\"2026-01-10T12:00:00.000000000Z\"",
        ] {
            let got: Timestamp = serde_json::from_str(stored).unwrap();
            assert_eq!(got, want, "{stored}");
        }
        let nanos: Timestamp = serde_json::from_str("\"2026-01-10T12:00:00.123456789Z\"").unwrap();
        assert_eq!(nanos.subsec_nanosecond(), 123_456_789);
        assert_eq!(
            serde_json::to_string(&want).unwrap(),
            "\"2026-01-10T12:00:00Z\""
        );
    }

    #[test]
    fn calendar_fields_are_read_in_utc() {
        let t = utc(2024, 2, 29, 23, 59, 59);
        assert_eq!((t.year(), t.month(), t.day()), (2024, 2, 29));
        assert_eq!(from_utc(t.utc()), Some(t));
    }
}
