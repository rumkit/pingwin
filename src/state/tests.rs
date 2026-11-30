//! Tests for the state machine. Times are made-up Unix ms values: the clock is
//! injected, so nothing here waits or reads the real time.

use super::*;
use FailureReason::{HandshakeReset, Refused, Timeout};

const MIN: i64 = 60_000;
const T0: i64 = 1_700_000_000_000;

fn policy(retry_count: u8) -> Policy {
    Policy {
        retry_delay: Duration::from_secs(3 * 60),
        retry_count,
    }
}

fn status(state: State, since_ms: i64) -> Status {
    Status {
        state,
        since_ms,
        retries_left: 0,
        last_reason: None,
        failing_since_ms: None,
    }
}

fn degraded(retries_left: u8, failing_since_ms: i64) -> Status {
    Status {
        state: State::Degraded,
        since_ms: failing_since_ms,
        retries_left,
        last_reason: Some(Timeout),
        failing_since_ms: Some(failing_since_ms),
    }
}

fn offline(failing_since_ms: i64, offline_since_ms: i64) -> Status {
    Status {
        state: State::Offline,
        since_ms: offline_since_ms,
        retries_left: 0,
        last_reason: Some(Timeout),
        failing_since_ms: Some(failing_since_ms),
    }
}

fn notifications(effects: &[Effect]) -> usize {
    effects
        .iter()
        .filter(|e| {
            matches!(
                e,
                Effect::NotifyOffline { .. } | Effect::NotifyRecovery { .. }
            )
        })
        .count()
}

/// One row per line of the SOW §4.3 table (plus the Unchecked variants of the
/// first two rows). Each row: start status, observation, expected new status,
/// expected effects. The default policy (retry_count 1, retry_delay 3 min) is
/// used unless the row says otherwise.
#[test]
fn every_row_of_the_table() {
    let now = T0 + 60 * MIN;
    let recheck = Effect::ScheduleRecheck {
        at_ms: now + 3 * MIN,
    };

    struct Row {
        name: &'static str,
        from: Status,
        obs: Observation,
        policy: Policy,
        to: Status,
        effects: Vec<Effect>,
    }

    let rows = [
        Row {
            name: "Unchecked, success -> Online, none",
            from: status(State::Unchecked, T0),
            obs: Observation::Success,
            policy: policy(1),
            to: status(State::Online, now),
            effects: vec![],
        },
        Row {
            name: "Online, success -> Online, none (since unchanged)",
            from: status(State::Online, T0),
            obs: Observation::Success,
            policy: policy(1),
            to: status(State::Online, T0),
            effects: vec![],
        },
        Row {
            name: "Unchecked, failure -> Degraded, log + re-check",
            from: status(State::Unchecked, T0),
            obs: Observation::Failure(Refused),
            policy: policy(1),
            to: Status {
                state: State::Degraded,
                since_ms: now,
                retries_left: 1,
                last_reason: Some(Refused),
                failing_since_ms: Some(now),
            },
            effects: vec![
                Effect::LogEvent {
                    from: State::Unchecked,
                    to: State::Degraded,
                    reason: Some(Refused),
                },
                recheck,
            ],
        },
        Row {
            name: "Online, failure -> Degraded, log + re-check",
            from: status(State::Online, T0),
            obs: Observation::Failure(Timeout),
            policy: policy(1),
            to: Status {
                state: State::Degraded,
                since_ms: now,
                retries_left: 1,
                last_reason: Some(Timeout),
                failing_since_ms: Some(now),
            },
            effects: vec![
                Effect::LogEvent {
                    from: State::Online,
                    to: State::Degraded,
                    reason: Some(Timeout),
                },
                recheck,
            ],
        },
        Row {
            name: "Degraded, re-check succeeds -> Online, log, no notification",
            from: degraded(1, T0),
            obs: Observation::Success,
            policy: policy(1),
            to: status(State::Online, now),
            effects: vec![Effect::LogEvent {
                from: State::Degraded,
                to: State::Online,
                reason: None,
            }],
        },
        Row {
            name: "Degraded, re-check fails, retries remain -> Degraded, re-check",
            from: degraded(2, T0),
            obs: Observation::Failure(Refused),
            policy: policy(2),
            to: Status {
                retries_left: 1,
                last_reason: Some(Refused),
                ..degraded(2, T0)
            },
            effects: vec![recheck],
        },
        Row {
            name: "Degraded, re-check fails, no retries left -> Offline, log + notify",
            from: degraded(1, T0),
            obs: Observation::Failure(HandshakeReset),
            policy: policy(1),
            to: Status {
                last_reason: Some(HandshakeReset),
                ..offline(T0, now)
            },
            effects: vec![
                Effect::LogEvent {
                    from: State::Degraded,
                    to: State::Offline,
                    reason: Some(HandshakeReset),
                },
                Effect::NotifyOffline {
                    failing_since_ms: T0,
                    offline_since_ms: now,
                    reason: HandshakeReset,
                },
            ],
        },
        Row {
            name: "Offline, failure -> Offline, none",
            from: offline(T0, T0 + 3 * MIN),
            obs: Observation::Failure(Refused),
            policy: policy(1),
            to: Status {
                last_reason: Some(Refused),
                ..offline(T0, T0 + 3 * MIN)
            },
            effects: vec![],
        },
        Row {
            name: "Offline, success -> Online, log + notify recovery",
            from: offline(T0, T0 + 3 * MIN),
            obs: Observation::Success,
            policy: policy(1),
            to: status(State::Online, now),
            effects: vec![
                Effect::LogEvent {
                    from: State::Offline,
                    to: State::Online,
                    reason: None,
                },
                Effect::NotifyRecovery {
                    outage: Duration::from_secs(60 * 60),
                    failing_since_ms: T0,
                    offline_since_ms: T0 + 3 * MIN,
                },
            ],
        },
    ];

    for row in rows {
        let t = step(row.from, row.obs, row.policy, now);
        assert_eq!(t.old_status, row.from, "{}", row.name);
        assert_eq!(t.new_status, row.to, "{}", row.name);
        assert_eq!(t.effects, row.effects, "{}", row.name);
    }
}

#[test]
fn unchecked_is_the_start_state() {
    let s = Status::unchecked(T0);
    assert_eq!(s.state, State::Unchecked);
    assert_eq!(s.since_ms, T0);
    assert_eq!(s.failing_since_ms, None);
}

#[test]
fn skipped_changes_nothing_in_any_state() {
    for from in [
        Status::unchecked(T0),
        status(State::Online, T0),
        degraded(1, T0),
        offline(T0, T0 + 3 * MIN),
    ] {
        let t = step(from, Observation::Skipped, policy(1), T0 + 10 * MIN);
        assert_eq!(t.new_status, from);
        assert!(t.effects.is_empty());
    }
}

/// Run a sequence of (minutes after T0, observation) and return all transitions.
fn run(policy: Policy, seq: &[(i64, Observation)]) -> Vec<Transition> {
    let mut s = Status::unchecked(T0);
    seq.iter()
        .map(|&(minute, obs)| {
            let t = step(s, obs, policy, T0 + minute * MIN);
            s = t.new_status;
            t
        })
        .collect()
}

#[test]
fn retry_exhaustion_with_retry_count_1() {
    use Observation::{Failure, Success};
    let ts = run(
        policy(1),
        &[(0, Success), (60, Failure(Timeout)), (63, Failure(Timeout))],
    );
    assert_eq!(ts[1].new_status.state, State::Degraded);
    assert_eq!(ts[1].new_status.retries_left, 1);
    assert_eq!(notifications(&ts[1].effects), 0);
    assert_eq!(ts[2].new_status.state, State::Offline);
    assert_eq!(
        ts[2].effects[1],
        Effect::NotifyOffline {
            failing_since_ms: T0 + 60 * MIN,
            offline_since_ms: T0 + 63 * MIN,
            reason: Timeout,
        }
    );
}

#[test]
fn retry_exhaustion_with_retry_count_2() {
    use Observation::{Failure, Success};
    let ts = run(
        policy(2),
        &[
            (0, Success),
            (60, Failure(Timeout)),
            (63, Failure(Refused)),
            (66, Failure(Timeout)),
        ],
    );
    let states: Vec<_> = ts
        .iter()
        .map(|t| (t.new_status.state, t.new_status.retries_left))
        .collect();
    assert_eq!(
        states,
        [
            (State::Online, 0),
            (State::Degraded, 2),
            (State::Degraded, 1),
            (State::Offline, 0),
        ]
    );
    // Each Degraded step schedules a re-check 3 minutes later; the second
    // failure does not log (the state did not change).
    assert_eq!(
        ts[2].effects,
        [Effect::ScheduleRecheck {
            at_ms: T0 + 66 * MIN
        }]
    );
    assert_eq!(notifications(&ts[3].effects), 1);
    // Degraded "since" stays at the first failure.
    assert_eq!(ts[2].new_status.since_ms, T0 + 60 * MIN);
}

#[test]
fn retry_count_0_goes_straight_to_offline() {
    let from = status(State::Online, T0);
    let now = T0 + 60 * MIN;
    let t = step(from, Observation::Failure(Timeout), policy(0), now);
    assert_eq!(t.new_status.state, State::Offline);
    assert_eq!(t.new_status.failing_since_ms, Some(now));
    assert_eq!(
        t.effects,
        [
            Effect::LogEvent {
                from: State::Online,
                to: State::Offline,
                reason: Some(Timeout),
            },
            Effect::NotifyOffline {
                failing_since_ms: now,
                offline_since_ms: now,
                reason: Timeout,
            },
        ]
    );
}

#[test]
fn recovery_duration_is_measured_from_first_failure() {
    use Observation::{Failure, Success};
    // Fails at minute 10, Offline at 13, back at 100: outage is 90 minutes.
    let ts = run(
        policy(1),
        &[
            (0, Success),
            (10, Failure(Timeout)),
            (13, Failure(Timeout)),
            (50, Failure(Timeout)),
            (100, Success),
        ],
    );
    assert_eq!(
        ts[4].effects[1],
        Effect::NotifyRecovery {
            outage: Duration::from_secs(90 * 60),
            failing_since_ms: T0 + 10 * MIN,
            offline_since_ms: T0 + 13 * MIN,
        }
    );
}

#[test]
fn recovery_with_clock_gone_backwards_reports_zero() {
    let from = offline(T0, T0);
    let t = step(from, Observation::Success, policy(1), T0 - MIN);
    assert!(matches!(
        t.effects[1],
        Effect::NotifyRecovery { outage, .. } if outage == Duration::ZERO
    ));
}

#[test]
fn missing_failing_since_falls_back_to_since_ms() {
    let now = T0 + 60 * MIN;
    // Offline since T0 + 3 min, but `failing_since_ms` was not restored.
    let restored_offline = Status {
        failing_since_ms: None,
        ..offline(T0, T0 + 3 * MIN)
    };
    let t = step(restored_offline, Observation::Success, policy(1), now);
    assert_eq!(
        t.effects[1],
        Effect::NotifyRecovery {
            outage: Duration::from_millis(u64::try_from(now - (T0 + 3 * MIN)).unwrap()),
            failing_since_ms: T0 + 3 * MIN,
            offline_since_ms: T0 + 3 * MIN,
        }
    );

    // Degraded since T0, `failing_since_ms` not restored, last retry fails.
    let restored_degraded = Status {
        failing_since_ms: None,
        ..degraded(1, T0)
    };
    let t = step(
        restored_degraded,
        Observation::Failure(Refused),
        policy(1),
        now,
    );
    assert_eq!(t.new_status.state, State::Offline);
    assert_eq!(t.new_status.failing_since_ms, Some(T0));
    assert_eq!(
        t.effects[1],
        Effect::NotifyOffline {
            failing_since_ms: T0,
            offline_since_ms: now,
            reason: Refused,
        }
    );
}

#[test]
fn degraded_with_no_retries_left_goes_offline_on_failure() {
    let now = T0 + 5 * MIN;
    let t = step(
        degraded(0, T0),
        Observation::Failure(Timeout),
        policy(1),
        now,
    );
    assert_eq!(t.new_status.state, State::Offline);
    assert_eq!(notifications(&t.effects), 1);
}

#[test]
fn lowering_retry_count_takes_effect_immediately() {
    let now = T0 + 5 * MIN;
    let t = step(
        degraded(3, T0),
        Observation::Failure(Timeout),
        policy(1),
        now,
    );
    assert_eq!(t.new_status.state, State::Offline);
    assert_eq!(notifications(&t.effects), 1);
}

#[test]
fn offline_notice_clamps_failing_since_when_clock_went_backwards() {
    // The first failure is "in the future" relative to now.
    let now = T0;
    let t = step(
        degraded(1, T0 + 10 * MIN),
        Observation::Failure(Timeout),
        policy(1),
        now,
    );
    assert_eq!(
        t.effects[1],
        Effect::NotifyOffline {
            failing_since_ms: now,
            offline_since_ms: now,
            reason: Timeout,
        }
    );
    assert_eq!(t.new_status.failing_since_ms, Some(now));

    // Recovering later: the outage is consistent with the clamped values.
    let later = now + 5 * MIN;
    let r = step(t.new_status, Observation::Success, policy(1), later);
    match r.effects.iter().find_map(|e| match e {
        Effect::NotifyRecovery {
            outage,
            failing_since_ms,
            offline_since_ms,
        } => Some((*outage, *failing_since_ms, *offline_since_ms)),
        _ => None,
    }) {
        Some((outage, failing, offline)) => {
            assert!(failing <= offline);
            assert!(outage > Duration::ZERO);
        }
        None => panic!("expected NotifyRecovery"),
    }
}

#[test]
fn offline_persists_without_repeated_notifications() {
    use Observation::{Failure, Success};
    let ts = run(
        policy(1),
        &[
            (0, Success),
            (10, Failure(Timeout)),
            (13, Failure(Timeout)),
            (70, Failure(Refused)),
            (130, Failure(Timeout)),
            (190, Failure(Timeout)),
        ],
    );
    for t in &ts[3..] {
        assert_eq!(t.new_status.state, State::Offline);
        assert_eq!(t.new_status.since_ms, T0 + 13 * MIN);
        assert!(t.effects.is_empty());
    }
}

#[test]
fn flapping_never_notifies_while_retries_absorb_it() {
    use Observation::{Failure, Success};
    // fail, ok, fail, ok ...: every failure is followed by a successful re-check.
    let seq: Vec<_> = (0..10)
        .map(|i| {
            let obs = if i % 2 == 0 {
                Failure(Timeout)
            } else {
                Success
            };
            (i * 3, obs)
        })
        .collect();
    let ts = run(policy(1), &seq);
    for (i, t) in ts.iter().enumerate() {
        let expected = if i % 2 == 0 {
            State::Degraded
        } else {
            State::Online
        };
        assert_eq!(t.new_status.state, expected);
        assert_eq!(notifications(&t.effects), 0);
        // Every change is logged.
        assert!(matches!(t.effects[0], Effect::LogEvent { .. }));
    }
}

#[test]
fn manual_check_while_degraded_counts_as_the_recheck() {
    // A "check now" one minute after the failure (before the scheduled re-check
    // at +3 min) uses up the retry just like the scheduled one would.
    let from = degraded(1, T0);
    let t = step(from, Observation::Failure(Timeout), policy(1), T0 + MIN);
    assert_eq!(t.new_status.state, State::Offline);
}

#[test]
fn recheck_at_picks_the_earliest() {
    let now = T0;
    let ping = step(
        status(State::Online, T0),
        Observation::Success,
        policy(1),
        now,
    );
    assert_eq!(recheck_at([&ping]), None);

    let ssh = step(
        status(State::Online, T0),
        Observation::Failure(Refused),
        policy(1),
        now,
    );
    let https = step(
        degraded(3, T0 - MIN),
        Observation::Failure(Timeout),
        Policy {
            retry_delay: Duration::from_secs(60),
            retry_count: 3,
        },
        now,
    );
    assert_eq!(recheck_at([&ping, &ssh]), Some(now + 3 * MIN));
    assert_eq!(recheck_at(&[ping, ssh, https]), Some(now + MIN));
    assert_eq!(recheck_at(&[]), None);
}

#[test]
fn stored_state_round_trip() {
    for state in [
        State::Unchecked,
        State::Online,
        State::Degraded,
        State::Offline,
    ] {
        assert_eq!(State::from_stored(state.to_stored()), state);
    }
    assert_eq!(
        State::from_stored(SubjectState::Unknown(200)),
        State::Unchecked
    );
}

/// Tiny deterministic pseudo-random generator (xorshift), so the property test
/// needs no extra crate and always runs the same sequences.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Property-style test: run many random observation sequences under different
/// policies and check invariants after every step.
#[test]
fn invariants_hold_for_random_sequences() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..500 {
        let pol = Policy {
            retry_delay: Duration::from_secs(rng.below(600)),
            retry_count: u8::try_from(rng.below(4)).unwrap(),
        };
        let mut s = Status::unchecked(T0);
        let mut now = T0;
        // true between a NotifyOffline and the matching NotifyRecovery.
        let mut alerted = false;

        for _ in 0..60 {
            now += i64::try_from(rng.below(10 * 60_000)).unwrap();
            let obs = match rng.below(3) {
                0 => Observation::Success,
                1 => Observation::Failure(Timeout),
                _ => Observation::Skipped,
            };
            let t = step(s, obs, pol, now);
            let (old, new) = (t.old_status.state, t.new_status.state);

            for e in &t.effects {
                match *e {
                    Effect::NotifyOffline { .. } => {
                        assert!(old != State::Offline && new == State::Offline);
                        assert!(!alerted, "two offline alerts without recovery");
                        alerted = true;
                    }
                    Effect::NotifyRecovery { .. } => {
                        assert!(old == State::Offline && new == State::Online);
                        assert!(alerted, "recovery without offline alert");
                        alerted = false;
                    }
                    Effect::ScheduleRecheck { at_ms } => {
                        assert_eq!(new, State::Degraded);
                        assert!(at_ms >= now);
                    }
                    Effect::LogEvent { from, to, .. } => {
                        assert_eq!((from, to), (old, new));
                    }
                }
            }
            // A LogEvent is emitted iff the state changed, except Unchecked -> Online.
            let logged = t
                .effects
                .iter()
                .any(|e| matches!(e, Effect::LogEvent { .. }));
            let expect_log = old != new && !(old == State::Unchecked && new == State::Online);
            assert_eq!(logged, expect_log, "{old:?} -> {new:?}, log mismatch");
            // A failure that leaves the subject Degraded schedules exactly one
            // re-check, exactly retry_delay from now.
            if new == State::Degraded && matches!(obs, Observation::Failure(_)) {
                let rechecks: Vec<_> = t
                    .effects
                    .iter()
                    .filter_map(|e| match e {
                        Effect::ScheduleRecheck { at_ms } => Some(*at_ms),
                        _ => None,
                    })
                    .collect();
                let delay = i64::try_from(pol.retry_delay.as_millis()).unwrap();
                assert_eq!(rechecks, [now + delay]);
            }
            // Offline is entered only with an alert.
            if new == State::Offline && old != State::Offline {
                assert_eq!(notifications(&t.effects), 1);
            }
            // Status consistency.
            match new {
                State::Degraded => {
                    assert!((1..=pol.retry_count).contains(&t.new_status.retries_left));
                    assert!(t.new_status.failing_since_ms.is_some());
                }
                State::Offline => {
                    assert_eq!(t.new_status.retries_left, 0);
                    assert!(t.new_status.failing_since_ms.is_some());
                }
                State::Online | State::Unchecked => {
                    assert_eq!(t.new_status.retries_left, 0);
                    assert_eq!(t.new_status.failing_since_ms, None);
                }
            }
            assert_eq!(alerted, new == State::Offline);
            if obs == Observation::Skipped {
                assert_eq!(t.new_status, s);
                assert!(t.effects.is_empty());
            }
            s = t.new_status;
        }
    }
}
