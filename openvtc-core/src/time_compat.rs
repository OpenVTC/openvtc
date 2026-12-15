//! Conversions between chrono, which openvtc uses inside, and the time types
//! the affinidi-tdk 0.55 / trust-tasks 0.46 / vta-sdk 0.111 APIs take:
//! `std::time::SystemTime` for instants, `std::time::Duration` for spans, and
//! [`Rfc3339Timestamp`] / [`Rfc3339Date`] for timestamps and dates that are
//! signed or received, which keep the exact text they were given.
//!
//! Records openvtc stores keep their chrono types, so nothing it has written
//! changes shape; the conversion happens where a value crosses into or out of
//! the stack.

use std::time::{Duration, SystemTime};

use chrono::{DateTime, NaiveDate, SecondsFormat, TimeDelta, Utc};

pub use affinidi_time::{Rfc3339Date, Rfc3339Timestamp, TimeError};

/// An instant as chrono holds it.
pub fn from_system(time: SystemTime) -> DateTime<Utc> {
    time.into()
}

/// An instant as the stack takes it.
pub fn to_system(time: DateTime<Utc>) -> SystemTime {
    time.into()
}

/// The instant a received or signed timestamp names.
pub fn from_timestamp(time: &Rfc3339Timestamp) -> DateTime<Utc> {
    from_system(time.system_time())
}

/// A timestamp for `time`, at the precision chrono holds (sub-seconds only
/// when present, `Z` for UTC).
///
/// Fails only for an instant RFC 3339 cannot write (a year outside
/// 0000–9999).
pub fn to_timestamp(time: DateTime<Utc>) -> Result<Rfc3339Timestamp, TimeError> {
    Rfc3339Timestamp::parse(time.to_rfc3339_opts(SecondsFormat::AutoSi, true))
}

/// The current time in whole seconds, the form for stamping a new document,
/// where a full-precision time would be a fingerprint.
pub fn now_timestamp() -> Rfc3339Timestamp {
    Rfc3339Timestamp::now_secs().expect("the system clock is within RFC 3339's range")
}

/// The RFC 3339 text of a timestamp, as chrono's `to_rfc3339` gave it for
/// openvtc's own records and views.
pub fn timestamp_text(time: &Rfc3339Timestamp) -> String {
    from_timestamp(time).to_rfc3339()
}

/// A date as chrono holds it.
pub fn from_date(date: &Rfc3339Date) -> NaiveDate {
    let (y, m, d) = date.ymd();
    NaiveDate::from_ymd_opt(y, u32::from(m), u32::from(d))
        .expect("an Rfc3339Date is a valid calendar date")
}

/// A date as the stack takes it.
pub fn to_date(date: NaiveDate) -> Result<Rfc3339Date, TimeError> {
    Rfc3339Date::parse(date.format("%Y-%m-%d").to_string())
}

/// A span as chrono holds it; a span beyond chrono's range saturates.
pub fn from_std(span: Duration) -> TimeDelta {
    TimeDelta::from_std(span).unwrap_or(TimeDelta::MAX)
}

/// A span as the stack takes it; `None` for a negative span, which `std`
/// cannot hold.
pub fn to_std(span: TimeDelta) -> Option<Duration> {
    span.to_std().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_timestamp_round_trips_through_chrono() {
        let t = Rfc3339Timestamp::parse("2026-12-15T10:20:30.5Z").unwrap();
        let c = from_timestamp(&t);
        assert_eq!(c.to_rfc3339(), "2026-12-15T10:20:30.500+00:00");
        // `Rfc3339Timestamp` compares its text; chrono writes milliseconds.
        let back = to_timestamp(c).unwrap();
        assert_eq!(back.as_str(), "2026-12-15T10:20:30.500Z");
        assert_eq!(back.system_time(), t.system_time());
        assert_eq!(timestamp_text(&t), "2026-12-15T10:20:30.500+00:00");
    }

    #[test]
    fn a_date_round_trips_through_chrono() {
        let d = Rfc3339Date::parse("2026-02-28").unwrap();
        let n = from_date(&d);
        assert_eq!(n, NaiveDate::from_ymd_opt(2026, 2, 28).unwrap());
        assert_eq!(to_date(n).unwrap(), d);
    }

    #[test]
    fn spans_convert_and_a_negative_one_is_refused() {
        assert_eq!(from_std(Duration::from_secs(90)), TimeDelta::seconds(90));
        assert_eq!(
            to_std(TimeDelta::seconds(90)),
            Some(Duration::from_secs(90))
        );
        assert_eq!(to_std(TimeDelta::seconds(-1)), None);
    }

    #[test]
    fn instants_round_trip() {
        let now = Utc::now();
        assert_eq!(from_system(to_system(now)), now);
    }
}
