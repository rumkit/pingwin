//! In-memory limiter for login attempts.
//!
//! Two limits, both over a sliding window:
//! - per client IP: [`MAX_ATTEMPTS`] attempts, then further ones are refused
//!   until the oldest attempt leaves the window;
//! - global: [`GLOBAL_MAX_ATTEMPTS`] attempts across all clients, so rotating
//!   addresses (a botnet, or many IPv6 /64s) cannot make guessing unlimited.
//!   The trade-off (a distributed attacker can keep the global budget full and
//!   block new logins) is explained in the README, "Design decisions".
//!
//! # Why attempts are counted up front, not failures afterwards
//!
//! Checking the limit and recording the outcome in two separate steps has a
//! race: verifying a password takes a while (and `await`s), so N parallel
//! requests could all pass the check before any of them recorded a failure.
//! [`LoginLimiter::try_begin`] therefore checks *and* records the attempt in one
//! critical section (one lock), and a successful login then calls
//! [`LoginLimiter::finish_success`] to give the attempt back.
//!
//! The current time is passed in (like the state machine) so tests need no
//! sleeping.
//!
//! Memory is bounded: only IPs with a recent attempt are stored, expired ones are
//! dropped on every call, and at most `max_entries` IPs are kept (the one whose
//! latest attempt is oldest is evicted first), so a flood of spoofed or rotating
//! addresses cannot grow the map without limit.
//!
//! IPv6 clients are keyed by their /64 prefix, since a single host usually owns a
//! whole /64 and could otherwise rotate addresses freely. IPv4-mapped IPv6
//! addresses (`::ffff:a.b.c.d`, which dual-stack sockets report for IPv4
//! clients) are first turned back into plain IPv4, otherwise all IPv4 clients
//! would share the one /64 `::ffff:0:0`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Attempts per client IP per window.
pub const MAX_ATTEMPTS: usize = 5;
/// Attempts across all clients per window.
pub const GLOBAL_MAX_ATTEMPTS: usize = 50;
pub const WINDOW: Duration = Duration::from_secs(60);
pub const MAX_ENTRIES: usize = 4096;

/// Everything the lock protects, so both limits change together.
#[derive(Debug, Default)]
struct Attempts {
    /// Attempt times per client, oldest first.
    per_client: HashMap<IpAddr, Vec<Instant>>,
    /// Attempt times of all clients, oldest first.
    global: Vec<Instant>,
}

/// Which limit refused an attempt, and for how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// This client used up its own attempts.
    Client(Duration),
    /// The budget shared by all clients is spent (this client may never have tried).
    Global(Duration),
}

impl Refused {
    pub fn wait(self) -> Duration {
        match self {
            Refused::Client(w) | Refused::Global(w) => w,
        }
    }
}

#[derive(Debug)]
pub struct LoginLimiter {
    window: Duration,
    max_attempts: usize,
    global_max_attempts: usize,
    max_entries: usize,
    attempts: Mutex<Attempts>,
}

impl LoginLimiter {
    pub fn new() -> Self {
        Self::with_limits(WINDOW, MAX_ATTEMPTS, GLOBAL_MAX_ATTEMPTS, MAX_ENTRIES)
    }

    pub fn with_limits(
        window: Duration,
        max_attempts: usize,
        global_max_attempts: usize,
        max_entries: usize,
    ) -> Self {
        Self {
            window,
            max_attempts,
            global_max_attempts,
            max_entries,
            attempts: Mutex::new(Attempts::default()),
        }
    }

    /// Ask to start a login attempt. `Ok(())` means the attempt is allowed *and
    /// has been counted*; `Err(..)` says which limit hit and how long until an
    /// attempt would be allowed (a refused attempt is not counted).
    ///
    /// Check and count happen under one lock, so concurrent requests cannot
    /// slip past the limit together (see the module docs).
    pub fn try_begin(&self, ip: IpAddr, now: Instant) -> Result<(), Refused> {
        let mut a = self.lock();
        self.prune(&mut a, now);
        let key = client_key(ip);

        // The oldest attempt is the first to leave the window.
        let wait_for = |times: &[Instant]| {
            let oldest = times.first().copied().unwrap_or(now);
            (oldest + self.window).saturating_duration_since(now)
        };
        if let Some(times) = a.per_client.get(&key)
            && times.len() >= self.max_attempts
        {
            return Err(Refused::Client(wait_for(times)));
        }
        if a.global.len() >= self.global_max_attempts {
            return Err(Refused::Global(wait_for(&a.global)));
        }

        a.per_client.entry(key).or_default().push(now);
        a.global.push(now);
        // Still too many clients: evict those whose latest attempt is oldest.
        while a.per_client.len() > self.max_entries {
            let oldest = a
                .per_client
                .iter()
                .min_by_key(|(_, t)| t.last().copied())
                .map(|(ip, _)| *ip);
            match oldest {
                Some(ip) => a.per_client.remove(&ip),
                None => break,
            };
        }
        Ok(())
    }

    /// The attempt succeeded: forget the client's attempts and remove exactly
    /// those entries from the global window, so a correct password never eats
    /// the budget.
    pub fn finish_success(&self, ip: IpAddr) {
        let mut a = self.lock();
        let times = a.per_client.remove(&client_key(ip)).unwrap_or_default();
        for t in times {
            remove_one(&mut a.global, t);
        }
    }

    /// The attempt never got to check a password (the server was busy): give
    /// back the one counted by [`try_begin`](Self::try_begin) at time `now`, so
    /// a refusal that is not the client's fault does not push it towards the limit.
    pub fn finish_aborted(&self, ip: IpAddr, now: Instant) {
        let mut a = self.lock();
        let key = client_key(ip);
        if let Some(times) = a.per_client.get_mut(&key) {
            remove_one(times, now);
            if times.is_empty() {
                a.per_client.remove(&key);
            }
        }
        remove_one(&mut a.global, now);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.lock().per_client.len()
    }

    /// Drop attempts older than the window, and clients left with none.
    fn prune(&self, a: &mut Attempts, now: Instant) {
        let window = self.window;
        a.per_client.retain(|_, times| {
            times.retain(|t| now.saturating_duration_since(*t) < window);
            !times.is_empty()
        });
        a.global
            .retain(|t| now.saturating_duration_since(*t) < window);
    }

    fn lock(&self) -> MutexGuard<'_, Attempts> {
        // A poisoned lock only means another thread panicked mid-update; the
        // data is still valid, so keep going.
        self.attempts.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Remove one occurrence of `t` (if still there; it may have left the window).
fn remove_one(times: &mut Vec<Instant>, t: Instant) {
    if let Some(i) = times.iter().position(|x| *x == t) {
        times.remove(i);
    }
}

/// IPv4 as is; IPv6 reduced to its /64 prefix. IPv4-mapped IPv6 counts as IPv4.
fn client_key(ip: IpAddr) -> IpAddr {
    // `to_canonical` turns `::ffff:192.0.2.1` into `192.0.2.1`.
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::V6(o.into())
        }
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn limiter(max: usize, global: usize, entries: usize) -> LoginLimiter {
        LoginLimiter::with_limits(Duration::from_secs(60), max, global, entries)
    }

    #[test]
    fn blocks_after_max_attempts_until_window_passes() {
        let l = limiter(5, 1000, 100);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");
        for _ in 0..5 {
            assert!(l.try_begin(a, t0).is_ok());
        }
        let wait = l
            .try_begin(a, t0 + Duration::from_secs(10))
            .unwrap_err()
            .wait();
        assert_eq!(wait, Duration::from_secs(50));
        // Another client is unaffected.
        assert!(l.try_begin(ip("192.0.2.2"), t0).is_ok());
        // After the window it is allowed again.
        assert!(l.try_begin(a, t0 + Duration::from_secs(60)).is_ok());
    }

    #[test]
    fn a_refused_attempt_is_not_counted() {
        let l = limiter(1, 1000, 100);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");
        assert!(l.try_begin(a, t0).is_ok());
        // Hammering while blocked must not extend the block.
        for s in 1..30 {
            assert!(l.try_begin(a, t0 + Duration::from_secs(s)).is_err());
        }
        assert!(l.try_begin(a, t0 + Duration::from_secs(60)).is_ok());
    }

    #[test]
    fn success_clears() {
        let l = limiter(2, 1000, 100);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");
        assert!(l.try_begin(a, t0).is_ok());
        assert!(l.try_begin(a, t0).is_ok());
        assert!(l.try_begin(a, t0).is_err());
        l.finish_success(a);
        assert!(l.try_begin(a, t0).is_ok());
    }

    #[test]
    fn global_budget_spans_clients_and_success_returns_a_slot() {
        let l = limiter(5, 3, 100);
        let t0 = Instant::now();
        for i in 1..=3 {
            assert!(l.try_begin(ip(&format!("192.0.2.{i}")), t0).is_ok());
        }
        // A fourth, brand-new client is refused: the global budget is spent.
        let refused = l.try_begin(ip("192.0.2.9"), t0).unwrap_err();
        assert!(matches!(refused, Refused::Global(_)));
        let wait = refused.wait();
        assert_eq!(wait, Duration::from_secs(60));
        // One client logs in successfully: its slot comes back.
        l.finish_success(ip("192.0.2.1"));
        assert!(l.try_begin(ip("192.0.2.9"), t0).is_ok());
        // The window passing frees everything.
        assert!(l.try_begin(ip("192.0.2.10"), t0 + WINDOW).is_ok());
    }

    #[test]
    fn memory_is_bounded() {
        let l = limiter(5, 10_000, 10);
        let t0 = Instant::now();
        for i in 0..100u8 {
            let at = t0 + Duration::from_millis(i.into());
            assert!(l.try_begin(ip(&format!("198.51.100.{i}")), at).is_ok());
        }
        assert_eq!(l.len(), 10);
        // Expired entries are dropped.
        assert!(
            l.try_begin(ip("203.0.113.1"), t0 + Duration::from_secs(120))
                .is_ok()
        );
        assert_eq!(l.len(), 1);
    }

    #[test]
    fn ipv6_uses_the_64_prefix() {
        let l = limiter(1, 1000, 100);
        let t0 = Instant::now();
        assert!(l.try_begin(ip("2001:db8::1"), t0).is_ok());
        assert!(l.try_begin(ip("2001:db8::ffff"), t0).is_err());
        assert!(l.try_begin(ip("2001:db8:0:1::1"), t0).is_ok());
    }

    #[test]
    fn ipv4_mapped_ipv6_is_keyed_per_ipv4_address() {
        let a = client_key(ip("::ffff:192.0.2.1"));
        let b = client_key(ip("::ffff:192.0.2.2"));
        assert_ne!(a, b);
        // Same client whichever way the socket reports it.
        assert_eq!(a, client_key(ip("192.0.2.1")));
        // A real IPv6 address is still keyed by its /64.
        assert_eq!(client_key(ip("2001:db8::1")), client_key(ip("2001:db8::2")));
        assert_ne!(
            client_key(ip("2001:db8::1")),
            client_key(ip("2001:db8:0:1::1"))
        );

        let l = limiter(1, 1000, 100);
        let t0 = Instant::now();
        assert!(l.try_begin(ip("::ffff:192.0.2.1"), t0).is_ok());
        assert!(l.try_begin(ip("::ffff:192.0.2.2"), t0).is_ok());
        assert!(l.try_begin(ip("::ffff:192.0.2.1"), t0).is_err());
    }

    #[test]
    fn success_removes_the_clients_own_entries_not_the_newest() {
        let l = limiter(5, 3, 100);
        let t0 = Instant::now();
        let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
        assert!(l.try_begin(a, t0).is_ok());
        assert!(l.try_begin(b, t0 + Duration::from_secs(10)).is_ok());
        assert!(l.try_begin(b, t0 + Duration::from_secs(20)).is_ok());
        // `a` succeeds: its (oldest) entry goes, b's two stay.
        l.finish_success(a);
        let at = t0 + Duration::from_secs(30);
        assert!(l.try_begin(ip("192.0.2.3"), at).is_ok());
        let wait = l.try_begin(ip("192.0.2.4"), at).unwrap_err().wait();
        // The oldest remaining entry is b's, from t0+10.
        assert_eq!(wait, Duration::from_secs(40));
    }

    #[test]
    fn aborted_attempts_are_given_back() {
        let l = limiter(2, 1000, 100);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");
        for _ in 0..50 {
            assert!(l.try_begin(a, t0).is_ok());
            l.finish_aborted(a, t0);
        }
        assert_eq!(l.len(), 0);
        assert!(l.try_begin(a, t0).is_ok());
        assert!(l.try_begin(a, t0).is_ok());
        assert!(l.try_begin(a, t0).is_err());
    }

    #[test]
    fn concurrent_try_begin_lets_exactly_the_limit_through() {
        let l = limiter(5, 1000, 100);
        let t0 = Instant::now();
        let a = ip("192.0.2.1");
        let allowed = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..64 {
                s.spawn(|| {
                    if l.try_begin(a, t0).is_ok() {
                        allowed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                });
            }
        });
        assert_eq!(allowed.into_inner(), 5);
    }
}
