//! In-memory limiter for failed login attempts.
//!
//! Allows [`MAX_FAILURES`] failures per client IP in a sliding window; further
//! attempts are refused until the oldest failure leaves the window. The
//! current time is passed in (like the state machine) so tests need no sleeping.
//!
//! Memory is bounded: only IPs with a recent failure are stored, expired ones are
//! dropped on every call, and at most `max_entries` IPs are kept (the one whose
//! latest failure is oldest is evicted first), so a flood of spoofed or rotating
//! addresses cannot grow the map without limit.
//!
//! IPv6 clients are keyed by their /64 prefix, since a single host usually owns a
//! whole /64 and could otherwise rotate addresses freely.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

pub const MAX_FAILURES: usize = 5;
pub const WINDOW: Duration = Duration::from_secs(60);
pub const MAX_ENTRIES: usize = 4096;

type Failures = HashMap<IpAddr, Vec<Instant>>;

#[derive(Debug)]
pub struct LoginLimiter {
    window: Duration,
    max_failures: usize,
    max_entries: usize,
    /// Failure times per client, oldest first.
    failures: Mutex<Failures>,
}

impl LoginLimiter {
    pub fn new() -> Self {
        Self::with_limits(WINDOW, MAX_FAILURES, MAX_ENTRIES)
    }

    pub fn with_limits(window: Duration, max_failures: usize, max_entries: usize) -> Self {
        Self {
            window,
            max_failures,
            max_entries,
            failures: Mutex::new(HashMap::new()),
        }
    }

    /// `Ok(())` if the client may try; otherwise how long until it may.
    pub fn check(&self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        let mut map = self.lock();
        self.prune(&mut map, now);
        match map.get(&client_key(ip)) {
            Some(times) if times.len() >= self.max_failures => {
                // The oldest failure is the first to leave the window.
                let oldest = times.first().copied().unwrap_or(now);
                Err((oldest + self.window).saturating_duration_since(now))
            }
            _ => Ok(()),
        }
    }

    /// Record a failed attempt.
    pub fn record_failure(&self, ip: IpAddr, now: Instant) {
        let mut map = self.lock();
        self.prune(&mut map, now);
        map.entry(client_key(ip)).or_default().push(now);
        // Still too many clients: evict those whose latest failure is oldest.
        while map.len() > self.max_entries {
            let oldest = map
                .iter()
                .min_by_key(|(_, t)| t.last().copied())
                .map(|(ip, _)| *ip);
            match oldest {
                Some(ip) => map.remove(&ip),
                None => break,
            };
        }
    }

    /// Forget a client (after a successful login).
    pub fn clear(&self, ip: IpAddr) {
        self.lock().remove(&client_key(ip));
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Drop failures older than the window, and clients left with none.
    fn prune(&self, map: &mut Failures, now: Instant) {
        map.retain(|_, times| {
            times.retain(|t| now.saturating_duration_since(*t) < self.window);
            !times.is_empty()
        });
    }

    fn lock(&self) -> MutexGuard<'_, Failures> {
        // A poisoned lock only means another thread panicked mid-update; the
        // data is still a valid map, so keep going.
        self.failures.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// IPv4 as is; IPv6 reduced to its /64 prefix.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::V6(o.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn blocks_after_max_failures_until_window_passes() {
        let l = LoginLimiter::with_limits(Duration::from_secs(60), 5, 100);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");
        for _ in 0..5 {
            assert!(l.check(a, t0).is_ok());
            l.record_failure(a, t0);
        }
        let wait = l.check(a, t0 + Duration::from_secs(10)).unwrap_err();
        assert_eq!(wait, Duration::from_secs(50));
        // Another client is unaffected.
        assert!(l.check(ip("192.0.2.2"), t0).is_ok());
        // After the window it is allowed again.
        assert!(l.check(a, t0 + Duration::from_secs(60)).is_ok());
    }

    #[test]
    fn success_clears() {
        let l = LoginLimiter::with_limits(Duration::from_secs(60), 2, 100);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");
        l.record_failure(a, t0);
        l.record_failure(a, t0);
        assert!(l.check(a, t0).is_err());
        l.clear(a);
        assert!(l.check(a, t0).is_ok());
    }

    #[test]
    fn memory_is_bounded() {
        let l = LoginLimiter::with_limits(Duration::from_secs(60), 5, 10);
        let t0 = Instant::now();
        for i in 0..100u8 {
            let at = t0 + Duration::from_millis(i.into());
            l.record_failure(ip(&format!("198.51.100.{i}")), at);
        }
        assert_eq!(l.len(), 10);
        // Expired entries are dropped.
        l.record_failure(ip("203.0.113.1"), t0 + Duration::from_secs(120));
        assert_eq!(l.len(), 1);
    }

    #[test]
    fn ipv6_uses_the_64_prefix() {
        let l = LoginLimiter::with_limits(Duration::from_secs(60), 1, 100);
        let t0 = Instant::now();
        l.record_failure(ip("2001:db8::1"), t0);
        assert!(l.check(ip("2001:db8::ffff"), t0).is_err());
        assert!(l.check(ip("2001:db8:0:1::1"), t0).is_ok());
    }
}
