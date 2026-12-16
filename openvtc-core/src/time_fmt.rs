//! Time in openvtc: instants are [`SystemTime`], spans are [`Duration`],
//! calendar days are [`time::Date`], and timestamps or dates that are signed
//! or received keep their exact text as [`Rfc3339Timestamp`] /
//! [`Rfc3339Date`] (the types the affinidi-tdk / trust-tasks / vta-sdk APIs
//! take).
//!
//! Stored forms are the ones earlier releases wrote with their previous date
//! library, so every record they wrote still reads:
//!
//! - a `SystemTime` field is RFC 3339 in UTC with `Z` and as many fractional
//!   digits as it needs (none, 3, 6 or 9):
//!   `#[serde(with = "affinidi_time::serde_rfc3339")]`, or
//!   [`affinidi_time::serde_rfc3339_option`] for an `Option`;
//! - a `time::Date` field is `YYYY-MM-DD`: `#[serde(with = "crate::time_fmt::serde_date")]`,
//!   or `crate::time_fmt::serde_date::option` for an `Option`.
//!
//! The display helpers here produce exactly the text the TUI showed with
//! earlier strftime-style patterns; each names the pattern it reproduces.

use std::borrow::Borrow;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use time::{
    Date, OffsetDateTime, UtcOffset, format_description::BorrowedFormatItem,
    macros::format_description,
};

pub use affinidi_time::{Rfc3339Date, Rfc3339Timestamp, TimeError};

// ---------------------------------------------------------------------------
// Spans
// ---------------------------------------------------------------------------

const SECS_PER_DAY: u64 = 86_400;

/// `n` whole days.
pub const fn days(n: u64) -> Duration {
    Duration::from_secs(n * SECS_PER_DAY)
}

/// The span from `earlier` to `later`, or zero when `later` is not after
/// `earlier` (a clock step backwards, or a peer's clock ahead of ours).
pub fn since(later: SystemTime, earlier: SystemTime) -> Duration {
    later.duration_since(earlier).unwrap_or_default()
}

/// The span from `earlier` to `later` as a signed [`time::Duration`], for
/// the few places that need to know how far *past* an instant is.
pub fn signed_since(later: SystemTime, earlier: SystemTime) -> time::Duration {
    match later.duration_since(earlier) {
        Ok(d) => time::Duration::try_from(d).unwrap_or(time::Duration::MAX),
        Err(e) => -time::Duration::try_from(e.duration()).unwrap_or(time::Duration::MAX),
    }
}

/// Whole days in `span`, rounded down.
pub const fn whole_days(span: Duration) -> u64 {
    span.as_secs() / SECS_PER_DAY
}

/// Whole hours in `span`, rounded down.
pub const fn whole_hours(span: Duration) -> u64 {
    span.as_secs() / 3_600
}

/// Whole minutes in `span`, rounded down.
pub const fn whole_minutes(span: Duration) -> u64 {
    span.as_secs() / 60
}

/// `time + span`, or the latest instant the platform holds when that would
/// overflow (never panics).
pub fn add(time: SystemTime, span: Duration) -> SystemTime {
    time.checked_add(span)
        .unwrap_or_else(|| UNIX_EPOCH + Duration::from_secs(i64::MAX as u64 / 2))
}

/// `time - span`, or the Unix epoch when that would underflow (never
/// panics).
pub fn sub(time: SystemTime, span: Duration) -> SystemTime {
    time.checked_sub(span).unwrap_or(UNIX_EPOCH)
}

// ---------------------------------------------------------------------------
// Instants, dates and RFC 3339
// ---------------------------------------------------------------------------

/// `time` as a UTC calendar date-time, clamped to the range the `time` crate
/// holds (it never panics, unlike `OffsetDateTime::from(SystemTime)`).
pub fn utc(time: SystemTime) -> OffsetDateTime {
    let nanos: i128 = match time.duration_since(UNIX_EPOCH) {
        Ok(d) => i128::try_from(d.as_nanos()).unwrap_or(i128::MAX),
        Err(e) => -i128::try_from(e.duration().as_nanos()).unwrap_or(i128::MAX),
    };
    OffsetDateTime::from_unix_timestamp_nanos(nanos).unwrap_or_else(|_| {
        if nanos < 0 {
            Date::MIN.midnight().assume_utc()
        } else {
            Date::MAX
                .with_hms(23, 59, 59)
                .map_or(OffsetDateTime::UNIX_EPOCH, |t| t.assume_utc())
        }
    })
}

/// The instant a UTC calendar date-time names (saturating at the platform's
/// `SystemTime` range).
pub fn from_utc(time: OffsetDateTime) -> SystemTime {
    let nanos = time.unix_timestamp_nanos();
    let magnitude = Duration::from_nanos_u128(nanos.unsigned_abs());
    if nanos >= 0 {
        UNIX_EPOCH.checked_add(magnitude).unwrap_or(UNIX_EPOCH)
    } else {
        UNIX_EPOCH.checked_sub(magnitude).unwrap_or(UNIX_EPOCH)
    }
}

/// The UTC calendar day `time` falls on.
pub fn utc_date(time: SystemTime) -> Date {
    utc(time).date()
}

/// Midnight UTC at the start of `day`.
pub fn midnight_utc(day: Date) -> SystemTime {
    from_utc(day.midnight().assume_utc())
}

/// A UTC instant from its calendar parts; `None` for an impossible date or
/// time.
pub fn utc_ymd_hms(
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Option<SystemTime> {
    let month = time::Month::try_from(month).ok()?;
    let date = Date::from_calendar_date(year, month, day).ok()?;
    let at = date.with_hms(hour, minute, second).ok()?;
    Some(from_utc(at.assume_utc()))
}

/// A calendar date from its parts; `None` for an impossible one.
pub fn ymd(year: i32, month: u8, day: u8) -> Option<Date> {
    Date::from_calendar_date(year, time::Month::try_from(month).ok()?, day).ok()
}

/// The first day of the month after `day`'s month.
pub fn first_of_next_month(day: Date) -> Option<Date> {
    let (year, month) = match day.month() {
        time::Month::December => (day.year().checked_add(1)?, time::Month::January),
        m => (day.year(), m.next()),
    };
    Date::from_calendar_date(year, month, 1).ok()
}

/// Parse a `YYYY-MM-DD` calendar date.
pub fn parse_date(text: &str) -> Option<Date> {
    Date::parse(text, DATE).ok()
}

/// Parse an RFC 3339 `date-time` into the instant it names.
pub fn parse_rfc3339(text: &str) -> Option<SystemTime> {
    affinidi_time::parse_rfc3339(text).ok()
}

/// RFC 3339 in UTC with `Z` and as many fractional digits as needed: the
/// form earlier releases stored for an instant. Empty for an instant
/// outside years 0000–9999.
pub fn rfc3339(time: impl Borrow<SystemTime>) -> String {
    let time = *time.borrow();
    affinidi_time::format_rfc3339(time).unwrap_or_default()
}

/// RFC 3339 to whole seconds with `Z`.
pub fn rfc3339_secs(time: impl Borrow<SystemTime>) -> String {
    let time = *time.borrow();
    affinidi_time::format_rfc3339_secs(time).unwrap_or_default()
}

/// RFC 3339 with a `+00:00` offset and as many fractional digits as needed:
/// the text earlier releases produced with `to_rfc3339()`, kept where openvtc
/// wrote that form into a record or a view.
pub fn rfc3339_offset(time: impl Borrow<SystemTime>) -> String {
    let time = *time.borrow();
    let text = rfc3339(time);
    match text.strip_suffix('Z') {
        Some(head) => format!("{head}+00:00"),
        None => text,
    }
}

/// A timestamp for `time`, sub-seconds only when present, `Z` for UTC.
pub fn timestamp(time: SystemTime) -> Result<Rfc3339Timestamp, TimeError> {
    Rfc3339Timestamp::from_system_time(time)
}

/// The current time in whole seconds, the form for stamping a new document,
/// where a full-precision time would be a fingerprint.
pub fn now_timestamp() -> Rfc3339Timestamp {
    Rfc3339Timestamp::now_secs().expect("the system clock is within RFC 3339's range")
}

/// The RFC 3339 text of a timestamp in `+00:00` form, as openvtc's own
/// records and views showed it ([`rfc3339_offset`]).
pub fn timestamp_text(time: &Rfc3339Timestamp) -> String {
    rfc3339_offset(time.system_time())
}

/// A received or signed date as a calendar day.
pub fn from_rfc3339_date(date: &Rfc3339Date) -> Date {
    let (y, m, d) = date.ymd();
    ymd(y, m, d).expect("an Rfc3339Date is a valid calendar date")
}

/// A calendar day as the stack takes it.
pub fn to_rfc3339_date(date: Date) -> Result<Rfc3339Date, TimeError> {
    Rfc3339Date::parse(date_string(date))
}

// ---------------------------------------------------------------------------
// Display
// ---------------------------------------------------------------------------

const DATE: &[BorrowedFormatItem<'static>] = format_description!("[year]-[month]-[day]");
const DATE_HM: &[BorrowedFormatItem<'static>] =
    format_description!("[year]-[month]-[day] [hour]:[minute]");
const HM: &[BorrowedFormatItem<'static>] = format_description!("[hour]:[minute]");
const HMS: &[BorrowedFormatItem<'static>] = format_description!("[hour]:[minute]:[second]");
const YEAR_MONTH: &[BorrowedFormatItem<'static>] = format_description!("[year]-[month]");
const COMPACT: &[BorrowedFormatItem<'static>] =
    format_description!("[year][month][day]T[hour][minute][second]Z");
const D_MON_Y: &[BorrowedFormatItem<'static>] =
    format_description!("[day padding:none] [month repr:short] [year]");
const WD_DD_MON_Y: &[BorrowedFormatItem<'static>] =
    format_description!("[weekday repr:short] [day] [month repr:short] [year]");
const WD_DD_MON_HM: &[BorrowedFormatItem<'static>] =
    format_description!("[weekday repr:short] [day] [month repr:short] [hour]:[minute]");

fn fmt(t: OffsetDateTime, f: &[BorrowedFormatItem<'_>]) -> String {
    t.format(f).unwrap_or_default()
}

/// `%Y-%m-%d` (UTC).
pub fn date(time: impl Borrow<SystemTime>) -> String {
    let time = *time.borrow();
    fmt(utc(time), DATE)
}

/// `%Y-%m-%d` of a calendar day.
pub fn date_string(day: impl Borrow<Date>) -> String {
    let day = *day.borrow();
    day.format(DATE).unwrap_or_default()
}

/// `%Y-%m-%d %H:%M UTC`.
pub fn date_time_utc(time: impl Borrow<SystemTime>) -> String {
    let time = *time.borrow();
    format!("{} UTC", fmt(utc(time), DATE_HM))
}

/// `%Y-%m-%d %H:%M` (UTC, no suffix).
pub fn date_time(time: impl Borrow<SystemTime>) -> String {
    let time = *time.borrow();
    fmt(utc(time), DATE_HM)
}

/// `%H:%M UTC`.
pub fn time_utc(time: impl Borrow<SystemTime>) -> String {
    let time = *time.borrow();
    format!("{} UTC", fmt(utc(time), HM))
}

/// `%H:%M` (UTC).
pub fn hour_minute(time: impl Borrow<SystemTime>) -> String {
    let time = *time.borrow();
    fmt(utc(time), HM)
}

/// `%H:%M:%S` (UTC).
pub fn clock_utc(time: impl Borrow<SystemTime>) -> String {
    let time = *time.borrow();
    fmt(utc(time), HMS)
}

/// `%Y-%m` (UTC).
pub fn year_month(time: impl Borrow<SystemTime>) -> String {
    let time = *time.borrow();
    fmt(utc(time), YEAR_MONTH)
}

/// `%Y%m%dT%H%M%SZ` (UTC), for file names.
pub fn compact(time: impl Borrow<SystemTime>) -> String {
    let time = *time.borrow();
    fmt(utc(time), COMPACT)
}

/// `%-d %b %Y` (UTC), such as `5 Dec 2026`.
pub fn day_month_year(time: impl Borrow<SystemTime>) -> String {
    let time = *time.borrow();
    fmt(utc(time), D_MON_Y)
}

/// `%-d %b %Y` of a calendar day.
pub fn day_month_year_of(day: impl Borrow<Date>) -> String {
    let day = *day.borrow();
    day.format(D_MON_Y).unwrap_or_default()
}

/// `%-d %b %Y %H:%M UTC`.
pub fn day_month_year_time_utc(time: impl Borrow<SystemTime>) -> String {
    let time = *time.borrow();
    format!("{} {} UTC", fmt(utc(time), D_MON_Y), fmt(utc(time), HM))
}

/// `%a %d %b %Y` (UTC), such as `Sat 05 Dec 2026`.
pub fn weekday_date(time: impl Borrow<SystemTime>) -> String {
    let time = *time.borrow();
    fmt(utc(time), WD_DD_MON_Y)
}

/// `%a %d %b %Y` of a calendar day.
pub fn weekday_date_of(day: impl Borrow<Date>) -> String {
    let day = *day.borrow();
    day.format(WD_DD_MON_Y).unwrap_or_default()
}

/// `%a %d %b %H:%M UTC`.
pub fn weekday_time_utc(time: impl Borrow<SystemTime>) -> String {
    let time = *time.borrow();
    format!("{} UTC", fmt(utc(time), WD_DD_MON_HM))
}

static LOCAL_OFFSET: OnceLock<UtcOffset> = OnceLock::new();

/// Read the local UTC offset while the process has one thread. The `time`
/// crate refuses to read it once other threads exist (the C library call is
/// not thread-safe), so the binary calls this first thing in `main`; without
/// it, [`local_clock`] shows UTC.
pub fn init_local_offset() {
    if let Ok(offset) = UtcOffset::current_local_offset() {
        let _ = LOCAL_OFFSET.set(offset);
    }
}

/// `%H:%M:%S` in local time (the offset read by [`init_local_offset`]), for
/// the activity log and loading-screen clocks.
pub fn local_clock() -> String {
    let offset = LOCAL_OFFSET.get().copied().unwrap_or(UtcOffset::UTC);
    fmt(utc(affinidi_time::now()).to_offset(offset), HMS)
}

// ---------------------------------------------------------------------------
// Serde
// ---------------------------------------------------------------------------

/// Serialize a [`time::Date`] as `YYYY-MM-DD`, the form earlier releases
/// wrote: `#[serde(with = "crate::time_fmt::serde_date")]`, and
/// `serde_date::option` for an `Option<Date>`.
pub mod serde_date {
    #![allow(missing_docs)]
    time::serde::format_description!(inner, Date, "[year]-[month]-[day]");
    pub use inner::{deserialize, option, serialize};
}

/// Serialize a `BTreeMap<String, SystemTime>` with each value as RFC 3339
/// ([`affinidi_time::serde_rfc3339`]'s form, and earlier releases'):
/// `#[serde(with = "crate::time_fmt::serde_rfc3339_map")]`.
pub mod serde_rfc3339_map {
    use std::collections::BTreeMap;
    use std::time::SystemTime;

    use serde::{Deserialize, Deserializer, Serializer, de, ser};

    /// Serialize each value as RFC 3339.
    pub fn serialize<S: Serializer>(
        map: &BTreeMap<String, SystemTime>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let texts = to_texts(map).map_err(ser::Error::custom)?;
        serializer.collect_map(texts)
    }

    /// Deserialize RFC 3339 values.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<String, SystemTime>, D::Error> {
        from_texts(BTreeMap::<String, String>::deserialize(deserializer)?)
            .map_err(de::Error::custom)
    }

    pub(super) fn to_texts(
        map: &BTreeMap<String, SystemTime>,
    ) -> Result<BTreeMap<&str, String>, affinidi_time::TimeError> {
        map.iter()
            .map(|(k, v)| Ok((k.as_str(), affinidi_time::format_rfc3339(*v)?)))
            .collect()
    }

    pub(super) fn from_texts(
        map: BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, SystemTime>, affinidi_time::TimeError> {
        map.into_iter()
            .map(|(k, v)| Ok((k, affinidi_time::parse_rfc3339(&v)?)))
            .collect()
    }
}

/// Serialize a `BTreeMap<String, BTreeMap<String, SystemTime>>` with each
/// inner value as RFC 3339: `#[serde(with = "crate::time_fmt::serde_rfc3339_nested_map")]`.
pub mod serde_rfc3339_nested_map {
    use std::collections::BTreeMap;
    use std::time::SystemTime;

    use serde::{Deserialize, Deserializer, Serializer, de, ser};

    use super::serde_rfc3339_map::{from_texts, to_texts};

    type Nested = BTreeMap<String, BTreeMap<String, SystemTime>>;

    /// Serialize each inner value as RFC 3339.
    pub fn serialize<S: Serializer>(map: &Nested, serializer: S) -> Result<S::Ok, S::Error> {
        let texts = map
            .iter()
            .map(|(k, inner)| Ok((k.as_str(), to_texts(inner)?)))
            .collect::<Result<BTreeMap<_, _>, affinidi_time::TimeError>>()
            .map_err(ser::Error::custom)?;
        serializer.collect_map(texts)
    }

    /// Deserialize RFC 3339 inner values.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Nested, D::Error> {
        BTreeMap::<String, BTreeMap<String, String>>::deserialize(deserializer)?
            .into_iter()
            .map(|(k, inner)| Ok((k, from_texts(inner)?)))
            .collect::<Result<Nested, affinidi_time::TimeError>>()
            .map_err(de::Error::custom)
    }
}

/// An arbitrary instant within RFC 3339's range, for the fuzz harnesses.
#[cfg(feature = "arbitrary")]
pub fn arbitrary_system_time(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<SystemTime> {
    // Years 0000-9999 around the epoch: -62_167_219_200 ..= 253_402_300_799.
    let secs: i64 = u.int_in_range(-62_167_219_200..=253_402_300_799)?;
    let nanos: u32 = u.int_in_range(0..=999_999_999)?;
    let base = affinidi_time::from_unix_seconds(secs).unwrap_or(UNIX_EPOCH);
    Ok(base
        .checked_add(Duration::from_nanos(u64::from(nanos)))
        .unwrap_or(base))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> SystemTime {
        parse_rfc3339(text).unwrap()
    }

    #[test]
    fn display_matches_the_earlier_patterns() {
        let t = at("2026-12-05T07:04:09.5Z");
        assert_eq!(date(t), "2026-12-05");
        assert_eq!(date_time_utc(t), "2026-12-05 07:04 UTC");
        assert_eq!(date_time(t), "2026-12-05 07:04");
        assert_eq!(time_utc(t), "07:04 UTC");
        assert_eq!(hour_minute(t), "07:04");
        assert_eq!(clock_utc(t), "07:04:09");
        assert_eq!(year_month(t), "2026-12");
        assert_eq!(compact(t), "20261205T070409Z");
        assert_eq!(day_month_year(t), "5 Dec 2026");
        assert_eq!(day_month_year_time_utc(t), "5 Dec 2026 07:04 UTC");
        assert_eq!(weekday_date(t), "Sat 05 Dec 2026");
        assert_eq!(weekday_time_utc(t), "Sat 05 Dec 07:04 UTC");
        let d = ymd(2026, 12, 5).unwrap();
        assert_eq!(date_string(d), "2026-12-05");
        assert_eq!(d.to_string(), "2026-12-05");
        assert_eq!(day_month_year_of(d), "5 Dec 2026");
        assert_eq!(weekday_date_of(d), "Sat 05 Dec 2026");
    }

    #[test]
    fn rfc3339_forms_match_the_stored_forms() {
        // The stored form (`Z`): fraction only when present, 3/6/9 digits.
        assert_eq!(
            rfc3339(at("2026-12-16T07:12:27.050624300Z")),
            "2026-12-16T07:12:27.050624300Z"
        );
        assert_eq!(
            rfc3339(at("2026-12-16T07:12:27.050624Z")),
            "2026-12-16T07:12:27.050624Z"
        );
        assert_eq!(
            rfc3339(at("2026-12-16T07:12:27.5Z")),
            "2026-12-16T07:12:27.500Z"
        );
        assert_eq!(rfc3339(at("2026-12-16T07:12:27Z")), "2026-12-16T07:12:27Z");
        // The `+00:00` view/record form.
        assert_eq!(
            rfc3339_offset(at("2026-12-16T07:12:27.5Z")),
            "2026-12-16T07:12:27.500+00:00"
        );
        assert_eq!(
            rfc3339_offset(at("2026-12-16T07:12:27Z")),
            "2026-12-16T07:12:27+00:00"
        );
        // Whole seconds.
        assert_eq!(
            rfc3339_secs(at("2026-12-16T07:12:27.9Z")),
            "2026-12-16T07:12:27Z"
        );
        let ts = Rfc3339Timestamp::parse("2026-12-15T10:20:30.5Z").unwrap();
        assert_eq!(timestamp_text(&ts), "2026-12-15T10:20:30.500+00:00");
        assert_eq!(
            timestamp(ts.system_time()).unwrap().as_str(),
            "2026-12-15T10:20:30.500Z"
        );
    }

    #[test]
    fn calendar_helpers() {
        let t = utc_ymd_hms(2026, 2, 28, 23, 59, 59).unwrap();
        assert_eq!(rfc3339(t), "2026-02-28T23:59:59Z");
        assert_eq!(utc_date(t), ymd(2026, 2, 28).unwrap());
        assert_eq!(
            rfc3339(midnight_utc(ymd(2026, 3, 1).unwrap())),
            "2026-03-01T00:00:00Z"
        );
        assert_eq!(
            first_of_next_month(ymd(2026, 12, 31).unwrap()),
            ymd(2027, 1, 1)
        );
        assert_eq!(
            first_of_next_month(ymd(2026, 1, 31).unwrap()),
            ymd(2026, 2, 1)
        );
        assert_eq!(parse_date("2026-02-29"), None);
        assert_eq!(utc_ymd_hms(2026, 2, 30, 0, 0, 0), None);
        let d = Rfc3339Date::parse("2026-02-28").unwrap();
        assert_eq!(from_rfc3339_date(&d), ymd(2026, 2, 28).unwrap());
        assert_eq!(to_rfc3339_date(ymd(2026, 2, 28).unwrap()).unwrap(), d);
    }

    #[test]
    fn spans_saturate_instead_of_going_negative() {
        let a = at("2026-12-16T00:00:00Z");
        let b = a + Duration::from_secs(90);
        assert_eq!(since(b, a), Duration::from_secs(90));
        assert_eq!(since(a, b), Duration::ZERO);
        assert_eq!(signed_since(a, b), time::Duration::seconds(-90));
        assert_eq!(whole_days(days(3) + Duration::from_secs(5)), 3);
        assert!(sub(UNIX_EPOCH, days(1)) <= UNIX_EPOCH);
    }

    #[test]
    fn dates_serialize_as_plain_days() {
        #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
        struct D {
            #[serde(with = "serde_date")]
            d: Date,
            #[serde(with = "serde_date::option", default)]
            o: Option<Date>,
        }
        let old = r#"{"d":"2026-09-18","o":"2026-10-04"}"#;
        let v: D = serde_json::from_str(old).unwrap();
        assert_eq!(v.d, ymd(2026, 9, 18).unwrap());
        assert_eq!(v.o, ymd(2026, 10, 4));
        assert_eq!(serde_json::to_string(&v).unwrap(), old);
        let none: D = serde_json::from_str(r#"{"d":"2026-09-18"}"#).unwrap();
        assert_eq!(none.o, None);
    }

    #[test]
    fn instants_serialize_as_before() {
        #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
        struct T {
            #[serde(with = "affinidi_time::serde_rfc3339")]
            t: SystemTime,
        }
        let old = r#"{"t":"2026-12-16T07:12:27.050624300Z"}"#;
        let v: T = serde_json::from_str(old).unwrap();
        assert_eq!(serde_json::to_string(&v).unwrap(), old);
    }
}
