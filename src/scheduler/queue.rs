//! The in-memory run queue and the pure scheduling rules.
//!
//! Nothing here is async and nothing reads the clock: times are passed in, so the
//! rules are plain unit tests.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use tokio::time::Instant;

use crate::time::duration_ms;

/// Jitter is at most this fraction of the interval (1/10), but never more than
/// [`MAX_JITTER`] (SOW §4.4).
const JITTER_DIVISOR: u32 = 10;
pub const MAX_JITTER: Duration = Duration::from_secs(5 * 60);

/// When a target runs next, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    pub at: Instant,
    /// True when the run is a re-check of a Degraded subject (stored as trigger
    /// `retry`), false for a regular interval run.
    pub retry: bool,
}

/// ONE next-run time per target.
///
/// Two structures are kept in step: `by_time` is ordered, so "which run is due
/// first?" is a cheap lookup of its first element; `by_target` answers "when does
/// this target run?" and lets [`NextRuns::set`] find (and replace) the old entry.
///
/// Having only one time per target is deliberate. A target's regular run and its
/// re-check never both wait in the queue, so a re-check *replaces* the regular
/// run (SOW §4.4: re-checks take priority) and a stale timer can never fire a
/// second probe that would use up retries faster than `retry_delay` allows.
#[derive(Debug, Default)]
pub struct NextRuns {
    by_time: BTreeSet<(Instant, u32)>,
    by_target: HashMap<u32, Slot>,
}

impl NextRuns {
    /// Set the next run of a target, replacing any earlier one.
    pub fn set(&mut self, target_id: u32, at: Instant, retry: bool) {
        self.remove(target_id);
        self.by_time.insert((at, target_id));
        self.by_target.insert(target_id, Slot { at, retry });
    }

    pub fn remove(&mut self, target_id: u32) -> Option<Slot> {
        let slot = self.by_target.remove(&target_id)?;
        self.by_time.remove(&(slot.at, target_id));
        Some(slot)
    }

    pub fn get(&self, target_id: u32) -> Option<Slot> {
        self.by_target.get(&target_id).copied()
    }

    /// The earliest pending time, if any: what the scheduler sleeps until.
    pub fn next_at(&self) -> Option<Instant> {
        self.by_time.first().map(|(at, _)| *at)
    }

    /// Remove and return the earliest entry if it is due at `now`.
    pub fn pop_due(&mut self, now: Instant) -> Option<(u32, Slot)> {
        let (at, target_id) = *self.by_time.first()?;
        if at > now {
            return None;
        }
        self.remove(target_id).map(|slot| (target_id, slot))
    }
}

/// A source of random numbers for jitter: returns a value in `0..=max`. A boxed
/// closure so that tests can pass a fixed or scripted one.
pub type Rng = Box<dyn FnMut(u64) -> u64 + Send>;

/// The real random source (the OS RNG).
pub fn os_rng() -> Rng {
    Box::new(|max| {
        let mut bytes = [0u8; 8];
        // If the OS RNG fails, no jitter is the harmless fallback.
        if getrandom::fill(&mut bytes).is_err() {
            return 0;
        }
        match max.checked_add(1) {
            Some(range) => u64::from_le_bytes(bytes) % range,
            None => u64::from_le_bytes(bytes),
        }
    })
}

/// A random delay of up to 10% of `interval`, at most 5 minutes.
pub fn jitter(interval: Duration, rng: &mut Rng) -> Duration {
    let max = (interval / JITTER_DIVISOR).min(MAX_JITTER);
    let max_ms = u64::try_from(max.as_millis()).unwrap_or(u64::MAX);
    Duration::from_millis(rng(max_ms).min(max_ms))
}

/// The result of [`plan_next`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    /// Wall-clock time of the next run (Unix ms). Not later than `now_ms` means
    /// "overdue".
    pub at_ms: i64,
    pub retry: bool,
}

/// Work out when a target runs next from what is stored (the restart rule, also
/// used when a target's interval is edited):
///
/// - never checked: now (the caller treats it as overdue);
/// - any subject Degraded: last check start + `retry_delay`, as a re-check;
/// - otherwise: last check start + `interval` + `jitter`.
///
/// History is not replayed: only the last check matters.
///
/// Known quirk: a Degraded *service* whose host is now Offline also gives
/// "last check + `retry_delay`", so after a restart that target gets one early
/// re-check it would not have had without the restart. The state machine did not
/// ask for it (a skipped service schedules nothing), but the stored states
/// cannot tell the two cases apart without more data, and one extra check is
/// harmless.
pub fn plan_next(
    last_check_started_ms: Option<i64>,
    any_degraded: bool,
    interval: Duration,
    retry_delay: Duration,
    jitter: Duration,
    now_ms: i64,
) -> Plan {
    match last_check_started_ms {
        None => Plan {
            at_ms: now_ms,
            retry: false,
        },
        Some(last) if any_degraded => Plan {
            at_ms: last.saturating_add(duration_ms(retry_delay)),
            retry: true,
        },
        Some(last) => Plan {
            at_ms: last
                .saturating_add(duration_ms(interval))
                .saturating_add(duration_ms(jitter)),
            retry: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(60);

    #[test]
    fn queue_keeps_one_entry_per_target_and_pops_in_order() {
        let t0 = Instant::now();
        let mut q = NextRuns::default();
        q.set(1, t0 + 3 * MIN, false);
        q.set(2, t0 + MIN, false);
        q.set(1, t0 + 2 * MIN, true); // replaces the first entry of target 1
        assert_eq!(q.next_at(), Some(t0 + MIN));
        assert_eq!(q.pop_due(t0), None);
        assert_eq!(q.pop_due(t0 + MIN).map(|(id, _)| id), Some(2));
        let (id, slot) = q.pop_due(t0 + 10 * MIN).unwrap();
        assert_eq!((id, slot.retry), (1, true));
        assert_eq!(q.next_at(), None);
        assert_eq!(q.pop_due(t0 + 10 * MIN), None);
    }

    #[test]
    fn remove_forgets_the_target() {
        let t0 = Instant::now();
        let mut q = NextRuns::default();
        q.set(1, t0, false);
        assert!(q.remove(1).is_some());
        assert!(q.remove(1).is_none());
        assert_eq!(q.next_at(), None);
    }

    #[test]
    fn jitter_is_bounded_by_a_tenth_and_by_five_minutes() {
        let mut max_rng: Rng = Box::new(|max| max);
        let mut zero_rng: Rng = Box::new(|_| 0);
        // 10% of 30 minutes.
        assert_eq!(jitter(Duration::from_secs(1800), &mut max_rng), 3 * MIN);
        // 10% of an hour would be 6 minutes: capped at 5.
        assert_eq!(jitter(Duration::from_secs(3600), &mut max_rng), MAX_JITTER);
        // 10% of 7 days is far over the cap.
        assert_eq!(
            jitter(Duration::from_secs(7 * 86400), &mut max_rng),
            MAX_JITTER
        );
        assert_eq!(
            jitter(Duration::from_secs(3600), &mut zero_rng),
            Duration::ZERO
        );
        // A misbehaving RNG cannot exceed the bound either.
        let mut huge: Rng = Box::new(|_| u64::MAX);
        assert_eq!(jitter(Duration::from_secs(600), &mut huge), MIN);
    }

    #[test]
    fn os_rng_stays_in_range() {
        let mut rng = os_rng();
        for _ in 0..100 {
            assert!(rng(10) <= 10);
        }
        assert_eq!(rng(0), 0);
    }

    const HOUR: Duration = Duration::from_secs(3600);
    const RETRY: Duration = Duration::from_secs(180);

    #[test]
    fn plan_never_checked_is_now() {
        let p = plan_next(None, false, HOUR, RETRY, Duration::ZERO, 1_000);
        assert_eq!(
            p,
            Plan {
                at_ms: 1_000,
                retry: false
            }
        );
    }

    #[test]
    fn plan_degraded_is_last_plus_retry_delay() {
        let p = plan_next(Some(10_000), true, HOUR, RETRY, MIN, 99_000);
        assert_eq!(
            p,
            Plan {
                at_ms: 190_000,
                retry: true
            }
        );
    }

    #[test]
    fn plan_healthy_is_last_plus_interval_plus_jitter() {
        let p = plan_next(Some(10_000), false, HOUR, RETRY, MIN, 99_000);
        assert_eq!(
            p,
            Plan {
                at_ms: 10_000 + 3_600_000 + 60_000,
                retry: false
            }
        );
    }
}
