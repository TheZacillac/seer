//! Date arithmetic and UTC calendar access shared across the crate.
//!
//! Every instant seer handles is a [`jiff::Timestamp`]: registries, RDAP
//! and certificates all describe absolute times, and seer reports them in
//! UTC only. A `Timestamp` has no calendar fields of its own, so
//! [`UtcFields`] reads them at offset zero — no time zone database is
//! involved (jiff is built without one).
//!
//! It also holds the tolerant parser for the dates registries print
//! ([`parse_date`], [`parse_date_with_order`], [`parse_fixed_offset_date`]),
//! shared by the WHOIS parsers and RDAP's `eventDate`.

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

/// `YYYY-MM-DD`, the one date form Seer prints.
pub fn ymd(date: Timestamp) -> String {
    date.strftime("%Y-%m-%d").to_string()
}

/// A UTC instant from calendar fields, for fixtures.
#[cfg(test)]
pub(crate) fn utc(year: i16, month: i8, day: i8, hour: i8, minute: i8, second: i8) -> Timestamp {
    from_utc(jiff::civil::date(year, month, day).at(hour, minute, second, 0))
        .expect("fixture date is in range")
}

// --- Tolerant registry date parsing (WHOIS and RDAP) ---------------------

/// Interpretation order for ambiguous all-numeric dates (`A/B/YYYY`,
/// `A.B.YYYY` or `A-B-YYYY` where both `A` and `B` are <= 12). `DayFirst` reads them as
/// `DD/MM` (the international norm, Seer's documented default); `MonthFirst`
/// reads them as `MM/DD` (the US convention). Unambiguous dates (a field > 12,
/// ISO, or named-month) parse identically under either order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DateOrder {
    DayFirst,
    MonthFirst,
}

/// Infer the date order for a response from any *unambiguous* candidate date: a
/// numeric `A/B/YYYY` or `A.B.YYYY` where exactly one of the first two fields
/// exceeds 12 reveals whether the registry writes day-first or month-first.
/// Registries are internally consistent, so one unambiguous date fixes the order
/// for every ambiguous date in the same response. Returns `None` when nothing
/// disambiguates (ISO, named-month, or both fields no greater than 12) — callers
/// then fall back to the documented [`DateOrder::DayFirst`] default. This
/// replaces the old hardcoded global DMY tie-break with per-response (hence
/// per-registry) evidence, fixing US `MM/DD/YYYY` registries without a fragile
/// server table (issue #47).
pub(crate) fn infer_date_order<'a>(
    candidates: impl IntoIterator<Item = &'a str>,
) -> Option<DateOrder> {
    static_regex! {
        NUMERIC_DATE = r"^\s*(\d{1,2})[/.-](\d{1,2})[/.-]\d{4}\b";
    }
    for s in candidates {
        if let Some(c) = NUMERIC_DATE.captures(s) {
            if let (Ok(a), Ok(b)) = (c[1].parse::<u32>(), c[2].parse::<u32>()) {
                if a > 12 && b <= 12 {
                    return Some(DateOrder::DayFirst); // first field can only be a day
                }
                if b > 12 && a <= 12 {
                    return Some(DateOrder::MonthFirst); // second field can only be a day
                }
            }
        }
    }
    None
}

/// Parses a zone-less timestamp a registry writes in a fixed local time
/// (JPRS: JST, UTC+9; CNNIC: CST, UTC+8) into UTC. `date_fmt` is the
/// registry's date layout; `<date> HH:MM:SS` is shifted by the offset, while
/// a bare date stays midnight UTC, since shifting it would move it onto the
/// previous calendar day.
pub(crate) fn parse_fixed_offset_date(
    value: &str,
    date_fmt: &str,
    utc_offset_hours: i64,
) -> Option<Timestamp> {
    let value = value.trim();
    if let Some(local) = parse_utc(&format!("{date_fmt} %H:%M:%S"), value) {
        // Checked: the body is untrusted (port 43 is plaintext), and a year
        // at jiff's lower bound would make the plain `-` operator panic.
        return local
            .checked_sub(SignedDuration::from_hours(utc_offset_hours))
            .ok();
    }
    parse_utc(date_fmt, value)
}

/// Splits a trailing UTC offset (`+03`, `+0530`, `GMT+1`, `(UTC+8)`) off a
/// date-time, returning the local part and the offset to subtract. Only a
/// value with a time of day qualifies: shifting a bare date would move it
/// onto another calendar day (the rule [`parse_fixed_offset_date`] follows).
fn split_utc_offset(value: &str) -> Option<(&str, SignedDuration)> {
    static_regex! {
        UTC_OFFSET = r"^(.*\d:\d{2}(?::\d{2})?(?:\.\d+)?)[ \t]*\(?(?:UTC|GMT)?[ \t]*([+-])(\d{1,2})(?::?(\d{2}))?\)?$";
    }
    let caps = UTC_OFFSET.captures(value)?;
    let hours: i64 = caps.get(3)?.as_str().parse().ok()?;
    let minutes: i64 = caps.get(4).map_or(Some(0), |m| m.as_str().parse().ok())?;
    if hours > 14 || minutes > 59 {
        return None;
    }
    let offset = SignedDuration::from_mins(hours * 60 + minutes);
    let offset = if &caps[2] == "-" { -offset } else { offset };
    Some((caps.get(1)?.as_str(), offset))
}

/// Parse a date string from registry output into a UTC datetime, using the
/// documented international day-first interpretation for ambiguous all-numeric
/// dates. Thin wrapper over [`parse_date_with_order`].
pub(crate) fn parse_date(date_str: &str) -> Option<Timestamp> {
    parse_date_with_order(date_str, DateOrder::DayFirst)
}

/// Parse a date string from registry output into a UTC datetime, tolerating the
/// ~20 formats registries emit in practice. `order` decides how an ambiguous
/// all-numeric date is read (see [`DateOrder`]); unambiguous dates parse the
/// same either way. Shared with the RDAP parser (RDAP's `eventDate` is nominally
/// strict RFC 3339, but real servers are as sloppy as WHOIS, so both reuse this
/// tolerant parser).
///
/// A year before 1000 is refused: `%Y` takes one to four digits, so
/// a two-digit-year date (`31-12-25`) would otherwise "parse" as the year 31.
pub(crate) fn parse_date_with_order(date_str: &str, order: DateOrder) -> Option<Timestamp> {
    parse_date_any_year(date_str, order).filter(|d| d.year() >= 1000)
}

/// Zone abbreviations registries print after a local time, with the UTC
/// offset each stands for. Only unambiguous ones belong here (`CST`, `IST`
/// and the like name several zones).
const ZONE_ABBREVIATIONS: &[(&str, &str)] = &[
    // NIC Chile (.cl): `2002-10-22 17:48:23 CLST`
    (" CLST", "-03:00"),
    (" CLT", "-04:00"),
];

/// [`parse_date_with_order`] without the year check.
fn parse_date_any_year(date_str: &str, order: DateOrder) -> Option<Timestamp> {
    static_regex! {
        // Registro.br appends the registration ticket: `created: 19970711 #46903`.
        TICKET_SUFFIX = r"\s+#\d+$";
    }
    // The longest known form is ~35 bytes (RFC 3339 with nanoseconds and an
    // offset); the cap leaves room for unseen registry spellings while
    // keeping a hostile value from costing a regex pass per format below.
    const MAX_DATE_LEN: usize = 128;
    // A trailing ` UTC` is `Z`; mid-value (`10:30:00 UTC-5`) it introduces
    // an offset, which `split_utc_offset` handles.
    let trimmed = date_str.trim();
    if trimmed.len() > MAX_DATE_LEN {
        return None;
    }
    let zulu = trimmed
        .strip_suffix(" UTC")
        .map(|d| format!("{d}Z"))
        .or_else(|| {
            ZONE_ABBREVIATIONS
                .iter()
                .find_map(|(abbreviation, offset)| {
                    Some(format!("{}{offset}", trimmed.strip_suffix(abbreviation)?))
                })
        });
    let cleaned = zulu
        .as_deref()
        .unwrap_or(trimmed)
        .replace(" (UTC)", "")
        // KazNIC (.kz): `1999-08-17 21:34:57 (GMT+0:00)`
        .replace(" (GMT+0:00)", "")
        .replace(" +0000", "Z");
    let cleaned = TICKET_SUFFIX.replace(&cleaned, "");
    // METU (.tr) ends its dates with a period: `2001-Aug-23.`
    let cleaned = cleaned.trim_end_matches('.');

    // First: RFC 3339 / ISO 8601 with any offset (`+05:30`, `+01:00`, `Z`).
    if let Ok(instant) = cleaned.parse::<Timestamp>() {
        return Some(instant);
    }

    // Second: a date-time with an offset in a form the reader above does not
    // take, `T`- or space-separated, with or without a colon in the offset.
    const OFFSET_FORMATS: &[&str] = &[
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S%:z",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S%:z",
    ];
    if let Some(instant) = OFFSET_FORMATS
        .iter()
        .find_map(|fmt| parse_with_offset(fmt, cleaned))
    {
        return Some(instant);
    }

    // Then a local time with a trailing UTC offset in a form `%z` does not
    // take — `+03` (Hostmaster .ua), `GMT+1` (ATI .tn), `(UTC+8)`
    // (TWNIC .tw): parse the local part with the formats below, then shift.
    // Exactly one offset is split off: the local part goes straight to the
    // naive formats, so a chain of offsets (`1:00-1:00-1:00…`) fails there
    // instead of recursing once per link.
    if let Some((local, offset)) = split_utc_offset(cleaned) {
        return parse_naive_date(local, order)?.checked_sub(offset).ok();
    }
    // A trailing `Z` the RFC 3339 reader refused: it follows a space
    // (`10:30:00 Z`), an unpadded field (`1997-7-11 00:00:00 UTC`) or a
    // named month (`15-Jan-2024 10:30:00 UTC`). It still means UTC, which
    // is how the naive formats read the rest.
    let local = cleaned
        .strip_suffix(['Z', 'z'])
        .map_or(cleaned, str::trim_end);
    parse_naive_date(local, order)
}

/// The timezone-less tail of [`parse_date_with_order`]: `cleaned` is already
/// normalized, and its time of day is read as UTC.
fn parse_naive_date(cleaned: &str, order: DateOrder) -> Option<Timestamp> {
    // Timezone-less dates; a format without a time of day reads as midnight.
    // Unambiguous formats (year-first, named-month) first — these never depend
    // on the day/month order.
    const UNAMBIGUOUS_FORMATS: &[&str] = &[
        // Naive ISO datetime, read as UTC (DENIC `Changed:`).
        "%Y-%m-%dT%H:%M:%S",
        // With fractional seconds: what `split_utc_offset` leaves of Java's
        // `yyyy-MM-dd'T'HH:mm:ss.SSSZ` (`…T10:30:00.000+0000`).
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        // NIC.ar `changed: 2023-07-17 17:23:05.989470`
        "%Y-%m-%d %H:%M:%S%.f",
        "%d-%b-%Y %H:%M:%S",
        "%d-%b-%Y %H:%M:%S%.f",
        "%Y-%m-%d",
        "%d-%b-%Y",
        "%d-%B-%Y",
        // NASK (.pl): `created: 2002.09.19 13:00:00`
        "%Y.%m.%d %H:%M:%S",
        "%Y.%m.%d",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d",
        "%b %d %Y",
        // ISNIC (.is): `created: September  5 2000`
        "%B %d %Y",
        // DNS Belgium (.be): `Registered: Tue Dec 12 2000`
        "%a %b %d %Y",
        // ctime, KG domain registry (.kg): `Record created: Tue Jan 16 10:31:46 2001`
        "%a %b %d %H:%M:%S %Y",
        // Registro.br (.br): `created: 19970711` (ticket suffix stripped above)
        "%Y%m%d",
        // nic.at (.at): `registered: 20000825 20:16:35`
        "%Y%m%d %H:%M:%S",
        // THNIC (.th): `Created date: 17 Jul 2014`
        "%d %b %Y",
        // NITC (.jo): `Updated Date: Jul 26 2005 12:00AM`
        "%b %d %Y %I:%M%p",
        // METU (.tr): `Created on: 2001-Aug-23.` (trailing dot stripped above)
        "%Y-%b-%d",
    ];
    // Ambiguous all-numeric formats, tried in the hinted order first. The
    // other order is still tried second so an unambiguous date (a field > 12)
    // is recovered rather than dropped — the second pass can only succeed for
    // an input the first rejected, so it never reinterprets an accepted date.
    // Each has a time-of-day variant (CZ.NIC: `registered: 18.09.2000
    // 13:05:00`); the date part obeys the same order rules.
    // HKIRC (.hk) separates with dashes: `Expiry Date: 31-03-2027`.
    const DAY_FIRST: &[&str] = &[
        "%d.%m.%Y %H:%M:%S",
        "%d.%m.%Y",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y",
        // ATI (.tn): `14-07-2009 00:00:00 GMT+1` (offset split off first)
        "%d-%m-%Y %H:%M:%S",
        "%d-%m-%Y",
    ];
    const MONTH_FIRST: &[&str] = &[
        "%m.%d.%Y %H:%M:%S",
        "%m.%d.%Y",
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y",
        "%m-%d-%Y %H:%M:%S",
        "%m-%d-%Y",
    ];
    let (first_pair, second_pair) = match order {
        DateOrder::DayFirst => (DAY_FIRST, MONTH_FIRST),
        DateOrder::MonthFirst => (MONTH_FIRST, DAY_FIRST),
    };

    for fmt in UNAMBIGUOUS_FORMATS
        .iter()
        .chain(first_pair.iter())
        .chain(second_pair.iter())
    {
        if let Some(instant) = parse_utc(fmt, cleaned) {
            return Some(instant);
        }
    }
    None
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

    #[test]
    fn fixed_offset_date_shifts_datetimes_but_not_bare_dates() {
        let fmt = |d: Option<Timestamp>| d.map(|d| d.to_string());
        assert_eq!(
            fmt(parse_fixed_offset_date(
                " 2026-11-04 00:17:02 ",
                "%Y-%m-%d",
                8
            ))
            .as_deref(),
            Some("2026-11-03T16:17:02Z")
        );
        assert_eq!(
            fmt(parse_fixed_offset_date("2026-11-04", "%Y-%m-%d", 8)).as_deref(),
            Some("2026-11-04T00:00:00Z")
        );
        assert_eq!(parse_fixed_offset_date("garbage", "%Y-%m-%d", 8), None);
    }

    /// Port 43 is plaintext, so a hostile server can send the earliest
    /// instant jiff represents; subtracting the offset must drop it, not
    /// panic.
    #[test]
    fn fixed_offset_date_at_the_minimum_instant_does_not_panic() {
        let min = Timestamp::MIN.strftime("%Y-%m-%d %H:%M:%S").to_string();
        assert!(
            parse_utc("%Y-%m-%d %H:%M:%S", &min).is_some(),
            "fixture must reach the offset subtraction: {min}"
        );
        assert_eq!(parse_fixed_offset_date(&min, "%Y-%m-%d", 8), None);
    }

    #[test]
    fn parse_date_handles_d_b_y_with_time() {
        let parsed = parse_date("15-Jan-2024 10:30:00").expect("should parse");
        use crate::dates::UtcFields as _;
        assert_eq!(parsed.year(), 2024);
        assert_eq!(parsed.month(), 1);
        assert_eq!(parsed.day(), 15);
    }

    #[test]
    fn parse_date_handles_d_b_y_with_time_utc_suffix() {
        let parsed = parse_date("15-Jan-2024 10:30:00 UTC").expect("should parse");
        use crate::dates::UtcFields as _;
        assert_eq!(parsed.year(), 2024);
    }

    #[test]
    fn parse_date_still_handles_d_b_y_date_only() {
        let parsed = parse_date("15-Jan-2024").expect("should parse");
        use crate::dates::UtcFields as _;
        assert_eq!(parsed.year(), 2024);
    }

    // --- parse_date: ambiguous numeric dates default to day-first, but
    //     unambiguous US month-first dates are recovered (not dropped) ----

    #[test]
    fn parse_date_recovers_unambiguous_us_mdy() {
        // Some registrars emit US month-first numeric dates. When the day
        // field is > 12 the date is unambiguously MDY and was previously
        // dropped (there was no %m/%d/%Y format). Recover it rather than
        // returning None.
        use crate::dates::UtcFields as _;
        let parsed = parse_date("02/13/2024").expect("unambiguous MDY should parse");
        assert_eq!(parsed.year(), 2024);
        assert_eq!(parsed.month(), 2);
        assert_eq!(parsed.day(), 13);
    }

    #[test]
    fn parse_date_ambiguous_numeric_is_day_first() {
        // Documented precedence: ambiguous all-numeric dates (both fields
        // <= 12) are interpreted day-first (the international norm), matching
        // the %d/%m/%Y format ordering. "06/07/2024" => 6 July 2024. The
        // month-first fallback must NOT change this.
        use crate::dates::UtcFields as _;
        let parsed = parse_date("06/07/2024").expect("should parse");
        assert_eq!(parsed.year(), 2024);
        assert_eq!(parsed.month(), 7);
        assert_eq!(parsed.day(), 6);
    }

    /// The RFC 3339 reader refuses a `Z` after a space, an unpadded field or
    /// a named month; the value is still UTC and must not be dropped. These
    /// spellings were read by chrono's lenient ISO 8601 reader before the
    /// move to jiff.
    #[test]
    fn a_trailing_utc_designator_is_read_in_every_spelling() {
        let fmt = |s: &str| parse_date(s).map(|d| d.to_string());
        for spelling in [
            "2024-01-15T10:30:00Z",
            "2024-01-15 10:30:00Z",
            "2024-01-15 10:30:00 Z",
            "2024-01-15 10:30:00 UTC",
            "2024-01-15 10:30:00 +0000",
            "2024-1-15 10:30:00 UTC",
            "15-Jan-2024 10:30:00 UTC",
            "15-Jan-2024 10:30:00Z",
        ] {
            assert_eq!(
                fmt(spelling).as_deref(),
                Some("2024-01-15T10:30:00Z"),
                "{spelling}"
            );
        }
        assert_eq!(
            fmt("2024-01-15 10:30:00.250 Z").as_deref(),
            Some("2024-01-15T10:30:00.25Z")
        );
        // A `Z` is one designator, not a licence to stack them.
        assert_eq!(fmt("2024-01-15 10:30:00ZZ"), None);
        assert_eq!(fmt("2024-01-15 10:30:00Z+01:00"), None);
    }

    #[test]
    fn parse_date_splits_at_most_one_utc_offset() {
        // One offset still shifts; a second one makes it not a date, rather
        // than recursing into the remainder (which `%z` would then accept).
        let one = parse_date("2024-01-15 10:30:00 +01").expect("single offset");
        assert_eq!(one.to_string(), "2024-01-15T09:30:00Z");
        assert_eq!(parse_date("2024-01-15 10:30:00+01:00+01:00"), None);
    }

    #[test]
    fn parse_date_rejects_long_offset_chains_without_deep_recursion() {
        // `1:00-1:00-…` (100 KB, well under the WHOIS cap) once recursed per
        // link: it overflowed a 2 MiB Tokio worker stack and took seconds of
        // CPU. Run on a stack that size to prove it now returns at once.
        let hostile = format!("1:00{}", "-1:00".repeat(20_000));
        let started = std::time::Instant::now();
        let parsed = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || parse_date(&hostile))
            .expect("spawn")
            .join()
            .expect("no stack overflow");
        assert_eq!(parsed, None);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    // --- #47: per-registry date order disambiguation --------------------

    #[test]
    fn parse_date_with_order_disambiguates_month_first() {
        // The same ambiguous string reads differently per order hint:
        // day-first => 3 April; month-first (US) => 4 March.
        use crate::dates::UtcFields as _;
        let dmy = parse_date_with_order("03/04/2024", DateOrder::DayFirst).expect("parse");
        assert_eq!(
            (dmy.month(), dmy.day()),
            (4, 3),
            "day-first reads 03/04 as 3 April"
        );
        let mdy = parse_date_with_order("03/04/2024", DateOrder::MonthFirst).expect("parse");
        assert_eq!(
            (mdy.month(), mdy.day()),
            (3, 4),
            "month-first reads 03/04 as 4 March"
        );
    }

    #[test]
    fn parse_date_with_order_unambiguous_is_order_independent() {
        // A field > 12 disambiguates the date regardless of the hint.
        use crate::dates::UtcFields as _;
        for s in ["13/04/2024", "04/13/2024"] {
            for order in [DateOrder::DayFirst, DateOrder::MonthFirst] {
                let d = parse_date_with_order(s, order).expect("parse");
                assert_eq!(
                    (d.year(), d.month(), d.day()),
                    (2024, 4, 13),
                    "{s:?} under {order:?} must be 2024-04-13"
                );
            }
        }
    }

    #[test]
    fn parse_date_handles_numeric_dates_with_time_of_day() {
        let fmt = |s: &str, order| {
            parse_date_with_order(s, order).map(|d| d.strftime("%Y-%m-%d %H:%M:%S").to_string())
        };
        let day_first = DateOrder::DayFirst;
        // Year-first (unambiguous).
        assert_eq!(
            fmt("2002.09.19 13:00:00", day_first).as_deref(),
            Some("2002-09-19 13:00:00")
        );
        assert_eq!(
            fmt("2002/09/19 13:00:00", day_first).as_deref(),
            Some("2002-09-19 13:00:00")
        );
        // CZ.NIC day-first with time.
        assert_eq!(
            fmt("18.09.2000 13:05:00", day_first).as_deref(),
            Some("2000-09-18 13:05:00")
        );
        // Ambiguous numeric dates with a time keep obeying the order hint...
        assert_eq!(
            fmt("03/04/2024 10:00:00", DateOrder::DayFirst).as_deref(),
            Some("2024-04-03 10:00:00")
        );
        assert_eq!(
            fmt("03/04/2024 10:00:00", DateOrder::MonthFirst).as_deref(),
            Some("2024-03-04 10:00:00")
        );
        // ...and unambiguous ones parse the same under either hint (#47).
        for order in [DateOrder::DayFirst, DateOrder::MonthFirst] {
            assert_eq!(
                fmt("04/13/2024 08:30:00", order).as_deref(),
                Some("2024-04-13 08:30:00")
            );
            assert_eq!(
                fmt("13.04.2024 08:30:00", order).as_deref(),
                Some("2024-04-13 08:30:00")
            );
        }
        // DNS Belgium weekday-prefixed dates.
        assert_eq!(
            fmt("Tue Dec 12 2000", day_first).as_deref(),
            Some("2000-12-12 00:00:00")
        );
    }

    #[test]
    fn space_separated_fractional_seconds_parse() {
        // NIC.ar `changed: 2023-07-17 17:23:05.989470`
        let d = parse_date("2023-07-17 17:23:05.989470").map(|d| d.to_string());
        assert_eq!(d.as_deref(), Some("2023-07-17T17:23:05.98947Z"));
    }

    #[test]
    fn trailing_utc_offsets_convert_to_utc() {
        let some = |s: &str| Some(s.to_string());
        let fmt = |s: &str| parse_date(s).map(|d| d.strftime("%Y-%m-%d %H:%M").to_string());
        // Hostmaster (.ua) `+03`, ATI (.tn) `GMT+1`, a negative and a minutes offset.
        assert_eq!(fmt("2007-10-04 13:40:19+03"), some("2007-10-04 10:40"));
        assert_eq!(fmt("14-07-2009 00:00:00 GMT+1"), some("2009-07-13 23:00"));
        assert_eq!(fmt("2024-01-15 10:30:00 UTC-5"), some("2024-01-15 15:30"));
        assert_eq!(
            fmt("2024-01-15 10:30:00 (UTC+5:30)"),
            some("2024-01-15 05:00")
        );
        // RFC 3339 is unaffected; an out-of-range offset is not a date.
        assert_eq!(
            fmt("2026-05-18T03:10:41.000+03:00"),
            some("2026-05-18 00:10")
        );
        assert_eq!(fmt("2024-01-15 10:30:00+99"), None);
    }

    /// Regression: `split_utc_offset` deliberately accepts fractional
    /// seconds before a `+HHMM`/`+HH` offset (`(?:\.\d+)?` in UTC_OFFSET),
    /// but the local part it hands to `parse_naive_date` is
    /// `YYYY-MM-DDTHH:MM:SS.fff`, a shape no
    /// naive format accepts (only the space-separated `%.f` form and the
    /// `…%.fZ` form existed). Java's `yyyy-MM-dd'T'HH:mm:ss.SSSZ` output — and
    /// the same value with no zone at all — therefore parsed to `None`.
    #[test]
    fn t_separated_fractional_seconds_parse() {
        let want = Some("2024-01-15T10:30:00".to_string());
        let fmt = |d: Option<Timestamp>| d.map(|d| d.strftime("%Y-%m-%dT%H:%M:%S").to_string());
        assert_eq!(
            fmt(parse_date("2024-01-15T10:30:00.000+0000")),
            want,
            "+0000"
        );
        assert_eq!(fmt(parse_date("2024-01-15T13:30:00.000+03")), want, "+03");
        assert_eq!(fmt(parse_date("2024-01-15T10:30:00.000")), want, "naive");
    }

    /// Regression: `%Y` accepts short years, so `31-12-25` read as the year
    /// 31; and a trailing zone abbreviation dropped the whole date.
    #[test]
    fn short_years_are_refused_and_chilean_zones_are_read() {
        assert_eq!(parse_date("31-12-25"), None);
        assert_eq!(parse_date("12-31-25"), None);
        let fmt = |s: &str| parse_date(s).map(|d| d.to_string());
        assert_eq!(
            fmt("2002-10-22 17:48:23 CLST").as_deref(),
            Some("2002-10-22T20:48:23Z")
        );
        assert_eq!(
            fmt("2002-06-22 17:48:23 CLT").as_deref(),
            Some("2002-06-22T21:48:23Z")
        );
    }
}
