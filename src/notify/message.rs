//! Turning state changes into one readable message per target (SOW §4.5).
//!
//! The scheduler runs all probes of a target together and gets one
//! [`crate::state::Transition`] per subject. It hands them over as
//! `&[(SubjectKind, Transition)]`; [`TargetChange::from_transitions`] converts them
//! into this module's own input type, so the notifier does not depend on the
//! state machine's internals beyond that one conversion.
//!
//! # Rules
//!
//! - Only `Offline` and `Recovered` changes are notifiable. If a run has none
//!   (for example a service went Degraded, or nothing changed), [`render`] returns
//!   `None` and nothing is sent.
//! - One message per target lists **all** subjects:
//!   `ie-node: ping OK, ssh OK, https OFFLINE (handshake_reset) since 14:02 UTC`.
//! - If the host itself (ping) goes Offline, the message is only
//!   `ie-node: HOST OFFLINE (timeout) since 14:02 UTC`. Service probes are skipped
//!   while the host is down, so listing them would only be noise.
//! - "since" is the time of the **first failed probe** of the outage, because that is
//!   when the subject really became unreachable (see `state`, "Outage duration").
//! - Recoveries say how long the outage lasted: `https RECOVERED after 12m (down since 14:02 UTC)`.
//!
//! # Times
//!
//! Stored times are Unix milliseconds in UTC. For display they are converted to the
//! configured `display_tz` with `jiff`, which carries its own copy of the IANA tz
//! database (feature `tzdb-bundle-always`); a `FROM scratch` image has no
//! `/usr/share/zoneinfo`. Times are shown as `HH:MM ZONE`. The date is added only when
//! it differs from the date of the message itself, so a night-long outage reads
//! `since 2026-11-29 23:40 UTC`.

use std::time::Duration;

use jiff::tz::TimeZone;

use super::markup;
use crate::state::{Effect, State, Transition};
use crate::store::codes::{FailureReason, SubjectKind};
use crate::time::zoned;

/// What happened to one target in one check run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetChange {
    pub target_id: u32,
    pub target_name: String,
    /// When the run happened (Unix ms); the message's own time.
    pub at_ms: i64,
    pub subjects: Vec<SubjectChange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectChange {
    pub kind: SubjectKind,
    pub change: Change,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Just went Offline.
    Offline {
        reason: FailureReason,
        failing_since_ms: i64,
        offline_since_ms: i64,
    },
    /// Just came back from Offline.
    Recovered {
        outage: Duration,
        failing_since_ms: i64,
    },
    /// No notifiable change; this is the subject's state now.
    Current(State),
}

impl TargetChange {
    /// Convert the scheduler's per-run output. The scheduler will emit exactly this
    /// shape (`RunReport.transitions`):
    ///
    /// ```text
    /// notifier.handle(TargetChange::from_transitions(
    ///     report.target_id, &report.target_name, report.started_ms, &report.transitions))
    /// ```
    pub fn from_transitions(
        target_id: u32,
        target_name: &str,
        at_ms: i64,
        transitions: &[(SubjectKind, Transition)],
    ) -> Self {
        let mut subjects: Vec<SubjectChange> = transitions
            .iter()
            .map(|(kind, t)| SubjectChange {
                kind: *kind,
                change: change_of(t),
            })
            .collect();
        // Stable display order: ping, ssh, https.
        subjects.sort_by_key(|s| s.kind.code());
        TargetChange {
            target_id,
            target_name: target_name.to_owned(),
            at_ms,
            subjects,
        }
    }

    /// Does this run contain anything worth a message?
    pub fn is_notifiable(&self) -> bool {
        self.subjects
            .iter()
            .any(|s| !matches!(s.change, Change::Current(_)))
    }
}

fn change_of(t: &Transition) -> Change {
    for effect in &t.effects {
        match *effect {
            Effect::NotifyOffline {
                failing_since_ms,
                offline_since_ms,
                reason,
            } => {
                return Change::Offline {
                    reason,
                    failing_since_ms,
                    offline_since_ms,
                };
            }
            Effect::NotifyRecovery {
                outage,
                failing_since_ms,
                ..
            } => {
                return Change::Recovered {
                    outage,
                    failing_since_ms,
                };
            }
            _ => {}
        }
    }
    Change::Current(t.new_status.state)
}

/// Build the message text, or `None` if nothing notifiable changed.
///
/// The text carries bold markers (see [`markup`]): the target name and each status
/// (`web-1: host RECOVERED`, `ssh OFFLINE`) are bold, reasons, durations and times are
/// not. Use [`markup::plain`] for email and [`markup::html`] for Telegram.
pub fn render(change: &TargetChange, tz: &TimeZone) -> Option<String> {
    if !change.is_notifiable() {
        return None;
    }
    let at = change.at_ms;

    // Host offline: one short message, no service details.
    for s in &change.subjects {
        if s.kind == SubjectKind::Ping
            && let Change::Offline {
                reason,
                failing_since_ms,
                ..
            } = &s.change
        {
            return Some(format!(
                "{} ({}) since {}",
                markup::bold(&format!("{}: HOST OFFLINE", change.target_name)),
                reason.label(),
                format_time(*failing_since_ms, at, tz),
            ));
        }
    }

    let parts: Vec<String> = change
        .subjects
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let label = match s.kind {
                // "host" reads better than "ping" next to RECOVERED.
                SubjectKind::Ping if matches!(s.change, Change::Recovered { .. }) => "host",
                kind => kind.label(),
            };
            // The first status shares its bold run with the target name:
            // `web-1: host RECOVERED`.
            let bold_status = |status: &str| {
                let status = format!("{label} {status}");
                if i == 0 {
                    markup::bold(&format!("{}: {status}", change.target_name))
                } else {
                    markup::bold(&status)
                }
            };
            match &s.change {
                Change::Offline {
                    reason,
                    failing_since_ms,
                    ..
                } => format!(
                    "{} ({}) since {}",
                    bold_status("OFFLINE"),
                    reason.label(),
                    format_time(*failing_since_ms, at, tz)
                ),
                Change::Recovered {
                    outage,
                    failing_since_ms,
                } => format!(
                    "{} after {} (down since {})",
                    bold_status("RECOVERED"),
                    human_duration(*outage),
                    format_time(*failing_since_ms, at, tz)
                ),
                Change::Current(State::Online) => bold_status("OK"),
                Change::Current(State::Degraded) => bold_status("degraded"),
                Change::Current(State::Offline) => bold_status("OFFLINE"),
                Change::Current(State::Unchecked) => bold_status("unchecked"),
            }
        })
        .collect();
    Some(parts.join(", "))
}

/// `14:02 UTC`, or `2026-11-29 23:40 UTC` when `ms` is on another local date than
/// `reference_ms`.
pub fn format_time(ms: i64, reference_ms: i64, tz: &TimeZone) -> String {
    match (zoned(ms, tz), zoned(reference_ms, tz)) {
        (Some(t), Some(r)) if t.date() == r.date() => t.strftime("%H:%M %Z").to_string(),
        (Some(t), _) => t.strftime("%Y-%m-%d %H:%M %Z").to_string(),
        (None, _) => format!("{ms} ms"),
    }
}

/// Always with the date: `2026-11-30 14:02 UTC`. Used where there is no reference
/// time, such as "delayed (originally ...)".
pub fn format_time_full(ms: i64, tz: &TimeZone) -> String {
    zoned(ms, tz).map_or_else(
        || format!("{ms} ms"),
        |t| t.strftime("%Y-%m-%d %H:%M %Z").to_string(),
    )
}

/// `45s`, `12m`, `3h 12m`, `2d 4h`. Zero minor units are left out (`3h`).
pub fn human_duration(d: Duration) -> String {
    let secs = d.as_secs();
    let (days, hours, mins) = (secs / 86_400, secs % 86_400 / 3_600, secs % 3_600 / 60);
    let join = |major: String, minor: u64, unit: &str| {
        if minor == 0 {
            major
        } else {
            format!("{major} {minor}{unit}")
        }
    };
    if days > 0 {
        join(format!("{days}d"), hours, "h")
    } else if hours > 0 {
        join(format!("{hours}h"), mins, "m")
    } else if mins > 0 {
        format!("{mins}m")
    } else {
        format!("{secs}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `render` without the bold markers, as the email shows it.
    fn render_plain(c: &TargetChange, tz: &TimeZone) -> Option<String> {
        render(c, tz).map(|t| markup::plain(&t))
    }
    use crate::state::Status;
    use jiff::Timestamp;

    fn ts(s: &str) -> i64 {
        s.parse::<Timestamp>().unwrap().as_millisecond()
    }

    fn offline(reason: FailureReason, since: &str) -> Change {
        Change::Offline {
            reason,
            failing_since_ms: ts(since),
            offline_since_ms: ts(since) + 60_000,
        }
    }

    fn change(subjects: Vec<(SubjectKind, Change)>) -> TargetChange {
        TargetChange {
            target_id: 1,
            target_name: "ie-node".into(),
            at_ms: ts("2026-11-30T14:03:00Z"),
            subjects: subjects
                .into_iter()
                .map(|(kind, change)| SubjectChange { kind, change })
                .collect(),
        }
    }

    #[test]
    fn spec_example_in_utc() {
        let c = change(vec![
            (SubjectKind::Ping, Change::Current(State::Online)),
            (SubjectKind::Ssh, Change::Current(State::Online)),
            (
                SubjectKind::Https,
                offline(FailureReason::HandshakeReset, "2026-11-30T14:02:00Z"),
            ),
        ]);
        assert_eq!(
            render_plain(&c, &TimeZone::UTC).unwrap(),
            "ie-node: ping OK, ssh OK, https OFFLINE (handshake_reset) since 14:02 UTC"
        );
    }

    #[test]
    fn times_use_the_display_zone() {
        let c = change(vec![
            (SubjectKind::Ping, Change::Current(State::Online)),
            (
                SubjectKind::Ssh,
                offline(FailureReason::Timeout, "2026-11-30T14:02:00Z"),
            ),
        ]);
        let tokyo = TimeZone::get("Asia/Tokyo").unwrap();
        assert_eq!(
            render_plain(&c, &tokyo).unwrap(),
            "ie-node: ping OK, ssh OFFLINE (timeout) since 23:02 JST"
        );
        let ny = TimeZone::get("America/New_York").unwrap();
        assert!(render_plain(&c, &ny).unwrap().ends_with("since 09:02 EST"));
    }

    #[test]
    fn host_offline_suppresses_service_alerts() {
        let c = change(vec![
            (
                SubjectKind::Ping,
                offline(FailureReason::Timeout, "2026-11-30T14:02:00Z"),
            ),
            (SubjectKind::Ssh, Change::Current(State::Online)),
            (
                SubjectKind::Https,
                offline(FailureReason::HandshakeReset, "2026-11-30T14:02:00Z"),
            ),
        ]);
        let text = render_plain(&c, &TimeZone::UTC).unwrap();
        assert_eq!(text, "ie-node: HOST OFFLINE (timeout) since 14:02 UTC");
        assert!(!text.contains("ssh") && !text.contains("https"));
    }

    #[test]
    fn recovery_shows_outage_duration() {
        let c = change(vec![
            (SubjectKind::Ping, Change::Current(State::Online)),
            (
                SubjectKind::Https,
                Change::Recovered {
                    outage: Duration::from_secs(12 * 60 + 5),
                    failing_since_ms: ts("2026-11-30T13:51:00Z"),
                },
            ),
        ]);
        assert_eq!(
            render_plain(&c, &TimeZone::UTC).unwrap(),
            "ie-node: ping OK, https RECOVERED after 12m (down since 13:51 UTC)"
        );
    }

    #[test]
    fn date_is_added_when_the_outage_started_on_another_day() {
        let c = change(vec![(
            SubjectKind::Ping,
            Change::Recovered {
                outage: Duration::from_secs(15 * 3600 + 23 * 60),
                failing_since_ms: ts("2026-11-29T22:40:00Z"),
            },
        )]);
        assert_eq!(
            render_plain(&c, &TimeZone::UTC).unwrap(),
            "ie-node: host RECOVERED after 15h 23m (down since 2026-11-29 22:40 UTC)"
        );
    }

    #[test]
    fn nothing_notifiable_means_no_message() {
        let c = change(vec![
            (SubjectKind::Ping, Change::Current(State::Online)),
            (SubjectKind::Ssh, Change::Current(State::Degraded)),
        ]);
        assert!(!c.is_notifiable());
        assert_eq!(render_plain(&c, &TimeZone::UTC), None);
        assert_eq!(render_plain(&change(vec![]), &TimeZone::UTC), None);
    }

    #[test]
    fn durations_are_human_readable() {
        let d = |s| human_duration(Duration::from_secs(s));
        assert_eq!(d(0), "0s");
        assert_eq!(d(45), "45s");
        assert_eq!(d(60), "1m");
        assert_eq!(d(12 * 60 + 59), "12m");
        assert_eq!(d(3600), "1h");
        assert_eq!(d(3 * 3600 + 12 * 60), "3h 12m");
        assert_eq!(d(2 * 86_400 + 4 * 3600), "2d 4h");
        assert_eq!(d(2 * 86_400), "2d");
    }

    #[test]
    fn full_time_always_has_a_date() {
        assert_eq!(
            format_time_full(ts("2026-11-30T14:02:00Z"), &TimeZone::UTC),
            "2026-11-30 14:02 UTC"
        );
    }

    // ---- conversion from the state machine's transitions

    fn status(state: State) -> Status {
        Status {
            state,
            since_ms: 0,
            retries_left: 0,
            last_reason: None,
            failing_since_ms: None,
        }
    }

    fn transition(new: State, effects: Vec<Effect>) -> Transition {
        Transition {
            old_status: status(State::Online),
            new_status: status(new),
            effects,
        }
    }

    #[test]
    fn converts_transitions_and_sorts_subjects() {
        let t_off = transition(
            State::Offline,
            vec![
                Effect::LogEvent {
                    from: State::Degraded,
                    to: State::Offline,
                    reason: Some(FailureReason::Refused),
                },
                Effect::NotifyOffline {
                    failing_since_ms: 1000,
                    offline_since_ms: 2000,
                    reason: FailureReason::Refused,
                },
            ],
        );
        let t_rec = transition(
            State::Online,
            vec![Effect::NotifyRecovery {
                outage: Duration::from_secs(90),
                failing_since_ms: 500,
                offline_since_ms: 600,
            }],
        );
        let t_ok = transition(State::Online, vec![]);
        let t_deg = transition(State::Degraded, vec![Effect::ScheduleRecheck { at_ms: 5 }]);

        let c = TargetChange::from_transitions(
            9,
            "n",
            3000,
            &[
                (SubjectKind::Https, t_off),
                (SubjectKind::Ssh, t_rec),
                (SubjectKind::Ping, t_ok),
            ],
        );
        let kinds: Vec<_> = c.subjects.iter().map(|s| s.kind).collect();
        assert_eq!(
            kinds,
            vec![SubjectKind::Ping, SubjectKind::Ssh, SubjectKind::Https]
        );
        assert_eq!(c.subjects[0].change, Change::Current(State::Online));
        assert_eq!(
            c.subjects[1].change,
            Change::Recovered {
                outage: Duration::from_secs(90),
                failing_since_ms: 500
            }
        );
        assert!(matches!(c.subjects[2].change, Change::Offline { .. }));
        assert_eq!((c.target_id, c.at_ms), (9, 3000));

        // Degraded alone is logged only.
        let c = TargetChange::from_transitions(9, "n", 3000, &[(SubjectKind::Ssh, t_deg)]);
        assert!(!c.is_notifiable());
    }

    #[test]
    fn name_and_status_are_bold_details_are_not() {
        let c = change(vec![
            (SubjectKind::Ping, Change::Current(State::Online)),
            (
                SubjectKind::Ssh,
                offline(FailureReason::Refused, "2026-11-30T14:02:00Z"),
            ),
        ]);
        assert_eq!(
            markup::html(&render(&c, &TimeZone::UTC).unwrap()),
            "<b>ie-node: ping OK</b>, <b>ssh OFFLINE</b> (refused) since 14:02 UTC"
        );
        let host = change(vec![(
            SubjectKind::Ping,
            offline(FailureReason::Timeout, "2026-11-30T14:02:00Z"),
        )]);
        assert_eq!(
            markup::html(&render(&host, &TimeZone::UTC).unwrap()),
            "<b>ie-node: HOST OFFLINE</b> (timeout) since 14:02 UTC"
        );
    }

    #[test]
    fn hostile_target_name_is_escaped_in_html() {
        let mut c = change(vec![(
            SubjectKind::Ping,
            offline(FailureReason::Timeout, "2026-11-30T14:02:00Z"),
        )]);
        c.target_name = "a<b&c>".into();
        let text = render(&c, &TimeZone::UTC).unwrap();
        assert_eq!(
            markup::html(&text),
            "<b>a&lt;b&amp;c&gt;: HOST OFFLINE</b> (timeout) since 14:02 UTC"
        );
        assert_eq!(
            markup::plain(&text),
            "a<b&c>: HOST OFFLINE (timeout) since 14:02 UTC"
        );
    }
}
