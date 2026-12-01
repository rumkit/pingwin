//! Showing stored UTC times in the configured display time zone.
//!
//! The database only holds Unix milliseconds (UTC). Every page formats them through
//! one [`TimeFmt`], built once per request from the `display_tz` setting (the same
//! setting the notifier uses). `jiff` carries its own copy of the IANA tz database,
//! so this works in a `FROM scratch` image without `/usr/share/zoneinfo`.

use jiff::tz::TimeZone;
use jiff::{Timestamp, ZonedDateTime};

use crate::notify::config::load_display_tz;
use crate::store::Store;

/// Current wall-clock time as Unix milliseconds.
pub fn now_ms() -> i64 {
    Timestamp::now().as_millisecond()
}

#[derive(Debug, Clone)]
pub struct TimeFmt {
    tz: TimeZone,
}

impl TimeFmt {
    pub fn new(tz: TimeZone) -> Self {
        Self { tz }
    }

    /// The zone from the `display_tz` setting (UTC if unset or unknown).
    pub async fn load(store: &Store) -> Self {
        Self::new(load_display_tz(store).await)
    }

    /// Name for the "times are shown in ..." note, e.g. `Europe/Dublin`.
    pub fn zone_name(&self) -> String {
        self.tz.iana_name().unwrap_or("UTC").to_owned()
    }

    fn zoned(&self, ms: i64) -> Option<ZonedDateTime> {
        Timestamp::from_millisecond(ms)
            .ok()
            .map(|ts| ts.to_zoned_datetime(self.tz.clone()))
    }

    fn format(&self, ms: i64, pattern: &str) -> String {
        self.zoned(ms)
            .map_or_else(|| "?".to_owned(), |z| z.strftime(pattern).to_string())
    }

    /// Like [`Self::format`] for a full date-time, but with the UTC offset appended
    /// (`... -04:00`) when the wall-clock time is ambiguous. When clocks go back
    /// (DST ends), one local hour happens twice: `01:30` could be either instant,
    /// and a log of events would look out of order without the offset. Outside such
    /// hours the offset is left out to keep times compact; the page names the zone.
    fn format_full(&self, ms: i64, pattern: &str) -> String {
        let Some(z) = self.zoned(ms) else {
            return "?".to_owned();
        };
        let ambiguous = self
            .tz
            .to_ambiguous_zoned_datetime(z.datetime())
            .is_ambiguous();
        if ambiguous {
            z.strftime(&format!("{pattern} %:z")).to_string()
        } else {
            z.strftime(pattern).to_string()
        }
    }

    /// `2026-11-30 14:00:00`, plus ` -04:00` during an ambiguous (repeated) hour.
    pub fn datetime(&self, ms: i64) -> String {
        self.format_full(ms, "%Y-%m-%d %H:%M:%S")
    }

    /// `2026-11-30 14:00`, plus ` -04:00` during an ambiguous (repeated) hour.
    pub fn minute(&self, ms: i64) -> String {
        self.format_full(ms, "%Y-%m-%d %H:%M")
    }

    /// A short label for a chart axis tick. The longer the shown span, the less
    /// detail: a day shows `14:00`, a week `11-30 14:00`, longer spans the date.
    pub fn axis(&self, ms: i64, span_ms: i64) -> String {
        const DAY: i64 = 24 * 60 * 60 * 1000;
        if span_ms <= 2 * DAY {
            self.format(ms, "%H:%M")
        } else if span_ms <= 8 * DAY {
            self.format(ms, "%m-%d %H:%M")
        } else {
            self.format(ms, "%Y-%m-%d")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-11-30 14:00:00 UTC
    const T0: i64 = 1_796_047_200_000;

    #[test]
    fn formats_in_utc() {
        let f = TimeFmt::new(TimeZone::UTC);
        assert_eq!(f.datetime(T0), "2026-11-30 14:00:00");
        assert_eq!(f.minute(T0 + 61_000), "2026-11-30 14:01");
        assert_eq!(f.zone_name(), "UTC");
    }

    #[test]
    fn formats_in_another_zone_with_dst() {
        let tokyo = TimeFmt::new(TimeZone::get("Asia/Tokyo").unwrap());
        assert_eq!(tokyo.datetime(T0), "2026-11-30 23:00:00");
        let dublin = TimeFmt::new(TimeZone::get("Europe/Dublin").unwrap());
        // Winter: UTC+0. Summer (2026-07-01 12:00 UTC): UTC+1.
        assert_eq!(dublin.minute(T0), "2026-11-30 14:00");
        assert_eq!(dublin.minute(1_782_907_200_000), "2026-07-01 13:00");
        assert_eq!(dublin.zone_name(), "Europe/Dublin");
    }

    #[test]
    fn repeated_hour_at_dst_end_carries_the_offset() {
        // New York clocks go back on 2026-11-01 at 02:00 EDT: 01:00-01:59 happens
        // twice, first at -04:00 and then at -05:00.
        let ny = TimeFmt::new(TimeZone::get("America/New_York").unwrap());
        let at = |s: &str| s.parse::<Timestamp>().unwrap().as_millisecond();
        assert_eq!(
            ny.minute(at("2026-11-01T05:30:00Z")),
            "2026-11-01 01:30 -04:00"
        );
        assert_eq!(
            ny.datetime(at("2026-11-01T06:30:15Z")),
            "2026-11-01 01:30:15 -05:00"
        );
        // Before and after the repeated hour: compact, no offset.
        assert_eq!(ny.minute(at("2026-11-01T04:30:00Z")), "2026-11-01 00:30");
        assert_eq!(ny.minute(at("2026-11-01T07:30:00Z")), "2026-11-01 02:30");
    }

    #[test]
    fn axis_labels_get_coarser_with_the_span() {
        let f = TimeFmt::new(TimeZone::UTC);
        let day = 24 * 60 * 60 * 1000;
        assert_eq!(f.axis(T0, day), "14:00");
        assert_eq!(f.axis(T0, 7 * day), "11-30 14:00");
        assert_eq!(f.axis(T0, 30 * day), "2026-11-30");
    }

    #[test]
    fn out_of_range_time_does_not_panic() {
        let f = TimeFmt::new(TimeZone::UTC);
        assert_eq!(f.datetime(i64::MAX), "?");
    }
}
