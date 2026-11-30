//! Pure, clock-injected state machine for each monitored subject (SOW §4.3).
//!
//! A *subject* is one thing that is checked: the host itself (ping) or one of its
//! services (SSH, HTTPS). Every subject has its own [`Status`] and moves between
//! these states:
//!
//! ```text
//!           success                          failure, retries remain
//!           +----+                           (schedule re-check)
//!           |    |                                +----+
//!           v    |                                v    |
//!   Unchecked / Online --------- failure ------> Degraded
//!         ^    ^        (log, schedule re-check)  |    |
//!         |    +------- success (log only) -------+    | failure, no retries left
//!         |                                            | (log, notify offline)
//!         |                                            v
//!         +------ success (log, notify recovery) --- Offline
//!                                                      |    ^
//!                                                      +----+
//!                                                  failure (nothing)
//! ```
//!
//! Arrows into "Unchecked / Online" always end in Online. With `retry_count = 0`
//! a failure skips Degraded and goes straight from Online to Offline (log, notify).
//!
//! In short: Unchecked behaves exactly like Online as a starting point. The first
//! failure moves to Degraded (logged, re-check scheduled, **no** alert). Only when
//! the re-checks are used up does the subject go Offline, and that is when the
//! owner is notified. Coming back from Offline sends a recovery alert; coming back
//! from Degraded is only logged.
//!
//! # Why pure and clock-injected?
//!
//! [`step`] does no I/O, reads no clock, spawns no tasks and touches no database.
//! It takes the current [`Status`], what the probe saw ([`Observation`]), the retry
//! [`Policy`] and the current time `now_ms`, and returns the new status plus a list
//! of [`Effect`]s: *descriptions* of what should happen (write an event, schedule a
//! re-check, send an alert). The scheduler (the impure part) carries them out.
//!
//! That split makes the rules easy to test: a test is just "given this status and
//! this observation at this time, expect this result", with made-up timestamps and
//! no waiting. It also keeps the rules in one place instead of scattered between
//! async code, the database and the notifier.
//!
//! # The retry counter
//!
//! `retry_count` in the [`Policy`] is the number of **re-checks** run after the
//! first failure before giving up. `retries_left` in the [`Status`] counts the
//! re-checks still to run:
//!
//! - First failure (from Unchecked/Online): enter Degraded with
//!   `retries_left = retry_count`, schedule a re-check at `now + retry_delay`.
//! - Each failed probe while Degraded uses one re-check: `retries_left -= 1`. If
//!   some are left, stay Degraded and schedule the next one; if none are left, go
//!   Offline and notify.
//! - `retry_count = 0` means "no re-checks": the first failure goes straight to
//!   Offline and notifies, because there is nothing to wait for.
//!
//! With the default `retry_count = 1`: fail → Degraded(1 left) → re-check fails →
//! Offline. With `retry_count = 2`: fail → Degraded(2) → fail → Degraded(1) → fail
//! → Offline.
//!
//! **Any** probe result that arrives while Degraded counts as the re-check, no
//! matter what triggered it (the scheduled retry, a regular interval run or a
//! manual "check now"). The state machine does not know or care why a check ran.
//!
//! # Skipped probes
//!
//! Service probes are skipped when the ping in the same run failed (SOW §4.2).
//! [`Observation::Skipped`] leaves the status untouched and produces no effects,
//! in every state. In particular a Degraded service does not use up a retry while
//! its host is down; it is re-evaluated by the next run in which the ping
//! succeeds.
//!
//! # Outage duration
//!
//! The outage is measured from the **first failed probe** (the moment the subject
//! entered Degraded, or Offline directly with `retry_count = 0`), because that is
//! when it actually became unreachable; going Offline only means we stopped
//! giving it the benefit of the doubt. [`Status::failing_since`] remembers that
//! time; the recovery alert carries both it and the Offline timestamp.

use std::time::Duration;

use crate::store::codes::{FailureReason, SubjectState};
use crate::store::schema::SubjectV1;

/// The state of one subject. Owned by this module, so the rules never have to deal
/// with the database's `Unknown(u8)` fallback (see [`State::from_stored`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Not checked yet (the spec's "Unknown").
    Unchecked,
    Online,
    /// Failed recently; re-checks are running before we call it Offline.
    Degraded,
    Offline,
}

impl State {
    /// Convert from the stored code. A code this binary does not know (written by
    /// a newer version) becomes `Unchecked`: the next probe then decides the real
    /// state, which is safer than guessing.
    pub fn from_stored(stored: SubjectState) -> Self {
        match stored {
            SubjectState::Unchecked | SubjectState::Unknown(_) => State::Unchecked,
            SubjectState::Online => State::Online,
            SubjectState::Degraded => State::Degraded,
            SubjectState::Offline => State::Offline,
        }
    }

    /// Convert to the stored code.
    pub fn to_stored(self) -> SubjectState {
        match self {
            State::Unchecked => SubjectState::Unchecked,
            State::Online => SubjectState::Online,
            State::Degraded => SubjectState::Degraded,
            State::Offline => SubjectState::Offline,
        }
    }
}

/// Everything the state machine remembers about one subject between runs.
///
/// Persisted by the scheduler in `subjects_v1` (see [`Status::to_row`] /
/// [`Status::from_row`]), in the same write transaction as the check results.
/// If `failing_since_ms` is missing on a Degraded or Offline status, [`step`]
/// falls back to `since_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    /// When `state` was entered (Unix ms, UTC).
    pub since_ms: i64,
    /// Re-checks still to run. Only meaningful while Degraded; 0 otherwise.
    pub retries_left: u8,
    /// Reason of the most recent failed probe; `None` after a success.
    pub last_reason: Option<FailureReason>,
    /// Time of the first failed probe of the current outage (Unix ms). `Some`
    /// while Degraded or Offline, `None` while Online or Unchecked.
    pub failing_since_ms: Option<i64>,
}

impl Status {
    /// The status of a subject that has never been checked.
    pub fn unchecked(now_ms: i64) -> Self {
        Status {
            state: State::Unchecked,
            since_ms: now_ms,
            retries_left: 0,
            last_reason: None,
            failing_since_ms: None,
        }
    }

    /// Convert from the stored row (see [`State::from_stored`] for unknown codes).
    /// An unknown failure-reason code is kept as `FailureReason::Unknown`.
    pub fn from_row(row: &SubjectV1) -> Self {
        Status {
            state: State::from_stored(SubjectState::from_code(row.state)),
            since_ms: row.state_since_ms,
            retries_left: row.retries_left,
            last_reason: row.last_reason.map(FailureReason::from_code),
            failing_since_ms: row.failing_since_ms,
        }
    }

    /// Convert to the row stored in `subjects_v1`.
    pub fn to_row(self) -> SubjectV1 {
        SubjectV1 {
            state: self.state.to_stored().code(),
            state_since_ms: self.since_ms,
            retries_left: self.retries_left,
            last_reason: self.last_reason.map(FailureReason::code),
            failing_since_ms: self.failing_since_ms,
        }
    }
}

/// What one probe of a subject saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    Success,
    Failure(FailureReason),
    /// Not probed in this run (service skipped because ping failed).
    Skipped,
}

/// Retry settings for one target (global defaults, optionally overridden per target).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Wait between a failure and its re-check.
    pub retry_delay: Duration,
    /// Number of re-checks after the first failure before going Offline.
    pub retry_count: u8,
}

/// Something the scheduler should do as a result of a [`step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Write a state-change entry to the event log.
    LogEvent {
        from: State,
        to: State,
        /// The failure that caused the change; `None` for a recovery.
        reason: Option<FailureReason>,
    },
    /// Run a re-check of the whole target at this time (Unix ms).
    ScheduleRecheck { at_ms: i64 },
    /// The subject just went Offline: alert the owner.
    NotifyOffline {
        /// First failed probe of this outage.
        failing_since_ms: i64,
        /// When it went Offline (now).
        offline_since_ms: i64,
        /// The failure that took it Offline.
        reason: FailureReason,
    },
    /// The subject just came back from Offline: alert the owner.
    NotifyRecovery {
        /// From the first failed probe until now.
        outage: Duration,
        failing_since_ms: i64,
        offline_since_ms: i64,
    },
}

/// Result of one [`step`]: the status to store and what to do about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    pub old_status: Status,
    pub new_status: Status,
    pub effects: Vec<Effect>,
}

/// Apply one observation to a subject's status at time `now_ms` (Unix ms).
///
/// This implements SOW §4.3 row by row; see the module docs for the rules.
pub fn step(status: Status, observation: Observation, policy: Policy, now_ms: i64) -> Transition {
    let mut new_status = status;
    let mut effects = Vec::new();

    match (status.state, observation) {
        // Skipped: nothing happened to this subject, so nothing changes.
        (_, Observation::Skipped) => {}

        // Unchecked / Online, success → Online, no side effect.
        (State::Unchecked | State::Online, Observation::Success) => {
            if status.state == State::Unchecked {
                new_status = settled(State::Online, now_ms);
            }
        }

        // Unchecked / Online, failure → Degraded (or Offline if no re-checks).
        (State::Unchecked | State::Online, Observation::Failure(reason)) => {
            if policy.retry_count == 0 {
                new_status = offline(now_ms, now_ms, reason);
                effects.push(log(status.state, State::Offline, Some(reason)));
                effects.push(Effect::NotifyOffline {
                    failing_since_ms: now_ms,
                    offline_since_ms: now_ms,
                    reason,
                });
            } else {
                new_status = Status {
                    state: State::Degraded,
                    since_ms: now_ms,
                    retries_left: policy.retry_count,
                    last_reason: Some(reason),
                    failing_since_ms: Some(now_ms),
                };
                effects.push(log(status.state, State::Degraded, Some(reason)));
                effects.push(recheck(policy, now_ms));
            }
        }

        // Degraded, re-check succeeds → Online, logged, no notification.
        (State::Degraded, Observation::Success) => {
            new_status = settled(State::Online, now_ms);
            effects.push(log(State::Degraded, State::Online, None));
        }

        // Degraded, re-check fails → one re-check used up.
        (State::Degraded, Observation::Failure(reason)) => {
            // Clamp to the current policy: lowering `retry_count` takes effect immediately.
            let retries_left = status
                .retries_left
                .min(policy.retry_count)
                .saturating_sub(1);
            let failing_since_ms = status.failing_since_ms.unwrap_or(status.since_ms);
            if retries_left > 0 {
                // Retries remain → stay Degraded, schedule another re-check.
                new_status.retries_left = retries_left;
                new_status.last_reason = Some(reason);
                effects.push(recheck(policy, now_ms));
            } else {
                // No retries left → Offline, logged, notify.
                // If the clock went backwards, never report failing after offline.
                let failing_since_ms = failing_since_ms.min(now_ms);
                new_status = offline(failing_since_ms, now_ms, reason);
                effects.push(log(State::Degraded, State::Offline, Some(reason)));
                effects.push(Effect::NotifyOffline {
                    failing_since_ms,
                    offline_since_ms: now_ms,
                    reason,
                });
            }
        }

        // Offline, failure → stay Offline, no side effect (no repeated alerts).
        (State::Offline, Observation::Failure(reason)) => {
            new_status.last_reason = Some(reason);
        }

        // Offline, success → Online, logged, notify recovery with outage duration.
        (State::Offline, Observation::Success) => {
            let failing_since_ms = status.failing_since_ms.unwrap_or(status.since_ms);
            new_status = settled(State::Online, now_ms);
            effects.push(log(State::Offline, State::Online, None));
            effects.push(Effect::NotifyRecovery {
                outage: elapsed(failing_since_ms, now_ms),
                failing_since_ms,
                offline_since_ms: status.since_ms,
            });
        }
    }

    Transition {
        old_status: status,
        new_status,
        effects,
    }
}

/// For the scheduler: given the transitions of all subjects of one target in one
/// run, when should the target be re-checked? Returns the earliest
/// [`Effect::ScheduleRecheck`] time, or `None` if no re-check is needed.
///
/// The scheduler keeps ONE next-run time per target. The result **replaces** the
/// pending re-check, and `None` **cancels** it. A pending re-check takes priority
/// over the regular interval run (SOW §4.4). Why: a stale timer left behind would
/// fire a second probe and use up retries faster than `retry_delay` allows.
pub fn recheck_at<'a>(transitions: impl IntoIterator<Item = &'a Transition>) -> Option<i64> {
    transitions
        .into_iter()
        .flat_map(|t| &t.effects)
        .filter_map(|effect| match effect {
            Effect::ScheduleRecheck { at_ms } => Some(*at_ms),
            _ => None,
        })
        .min()
}

/// A healthy status (Online) entered at `now_ms`.
fn settled(state: State, now_ms: i64) -> Status {
    Status {
        state,
        since_ms: now_ms,
        retries_left: 0,
        last_reason: None,
        failing_since_ms: None,
    }
}

fn offline(failing_since_ms: i64, now_ms: i64, reason: FailureReason) -> Status {
    Status {
        state: State::Offline,
        since_ms: now_ms,
        retries_left: 0,
        last_reason: Some(reason),
        failing_since_ms: Some(failing_since_ms),
    }
}

fn log(from: State, to: State, reason: Option<FailureReason>) -> Effect {
    Effect::LogEvent { from, to, reason }
}

fn recheck(policy: Policy, now_ms: i64) -> Effect {
    // `Duration` is unsigned and can be huge; clamp instead of overflowing.
    let delay_ms = i64::try_from(policy.retry_delay.as_millis()).unwrap_or(i64::MAX);
    Effect::ScheduleRecheck {
        at_ms: now_ms.saturating_add(delay_ms),
    }
}

/// Time from `start_ms` to `end_ms`. If the clock went backwards (e.g. the host
/// clock was corrected), report zero rather than a negative duration.
fn elapsed(start_ms: i64, end_ms: i64) -> Duration {
    let ms = end_ms.saturating_sub(start_ms);
    Duration::from_millis(u64::try_from(ms).unwrap_or(0))
}

#[cfg(test)]
mod tests;
