//! Wall-clock helpers shared by the scheduler, the notifier, retention, exports and
//! the web pages.
//!
//! Stored times are Unix milliseconds (UTC) in an `i64`. Durations are
//! [`std::time::Duration`]; the helpers convert between the two without
//! overflowing (they saturate instead).

use std::time::Duration;

use jiff::tz::TimeZone;
use jiff::{Timestamp, ZonedDateTime};

/// A source of wall-clock time as Unix milliseconds. Production uses
/// [`SystemClock`]; tests inject a clock they can set or step.
pub trait Clock: Send + Sync + 'static {
    fn now_ms(&self) -> i64;
}

/// The real clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        now_ms()
    }
}

/// Current wall-clock time as Unix milliseconds.
pub fn now_ms() -> i64 {
    Timestamp::now().as_millisecond()
}

/// `d` in whole milliseconds, saturating at `i64::MAX` (a `Duration` can be far
/// longer than an `i64` of milliseconds).
pub fn duration_ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// Time from `start_ms` to `end_ms`. If the clock went backwards (for example the
/// host clock was corrected), this is zero rather than negative.
pub fn elapsed(start_ms: i64, end_ms: i64) -> Duration {
    Duration::from_millis(u64::try_from(end_ms.saturating_sub(start_ms)).unwrap_or(0))
}

/// `ms` as a date and time in zone `tz`; `None` if it is outside the range jiff
/// can represent.
pub fn zoned(ms: i64, tz: &TimeZone) -> Option<ZonedDateTime> {
    Timestamp::from_millisecond(ms)
        .ok()
        .map(|ts| ts.to_zoned_datetime(tz.clone()))
}
