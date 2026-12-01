//! Text and CSS class names for the stored enums. Always text AND class: state is
//! never shown by colour alone.

use crate::store::codes::{EventKind, SubjectState, Trigger};

pub fn state_label(s: SubjectState) -> &'static str {
    match s {
        SubjectState::Online => "Online",
        SubjectState::Degraded => "Degraded",
        SubjectState::Offline => "Offline",
        SubjectState::Unchecked => "Unchecked",
        SubjectState::Unknown(_) => "Unknown",
    }
}

/// CSS class: `st-online`, `st-degraded`, ...
pub fn state_class(s: SubjectState) -> &'static str {
    match s {
        SubjectState::Online => "st-online",
        SubjectState::Degraded => "st-degraded",
        SubjectState::Offline => "st-offline",
        SubjectState::Unchecked | SubjectState::Unknown(_) => "st-unchecked",
    }
}

pub fn trigger_label(t: Trigger) -> &'static str {
    match t {
        Trigger::Scheduled => "scheduled",
        Trigger::Retry => "re-check",
        Trigger::Manual => "manual",
        Trigger::Unknown(_) => "unknown",
    }
}

/// Event kinds in the order the filter lists them: (slug used in the URL, label, kind).
pub const EVENT_KINDS: &[(&str, &str, EventKind)] = &[
    ("state_change", "State changes", EventKind::StateChange),
    (
        "notification_sent",
        "Notifications sent",
        EventKind::NotificationSent,
    ),
    (
        "notification_failed",
        "Notification failures",
        EventKind::NotificationFailed,
    ),
    ("channel_down", "Channel outages", EventKind::ChannelDown),
    (
        "channel_restored",
        "Channel recoveries",
        EventKind::ChannelRestored,
    ),
    ("test_message", "Test messages", EventKind::TestMessage),
    ("target_changed", "Target changes", EventKind::TargetChanged),
    (
        "notification_discarded",
        "Notifications discarded",
        EventKind::NotificationDiscarded,
    ),
];

pub fn event_kind_label(kind: EventKind) -> &'static str {
    EVENT_KINDS
        .iter()
        .find(|(_, _, k)| *k == kind)
        .map_or("Unknown event", |(_, label, _)| label)
}

/// RTT as text: `12 ms`, or `-` when there is none.
pub fn rtt_text(rtt: Option<u16>) -> String {
    rtt.map_or_else(|| "-".to_owned(), |ms| format!("{ms} ms"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_known_event_kind_has_a_filter_entry() {
        for kind in EventKind::ALL {
            assert!(
                EVENT_KINDS.iter().any(|(_, _, k)| k == kind),
                "{kind:?} missing"
            );
        }
        let slugs: std::collections::HashSet<_> = EVENT_KINDS.iter().map(|e| e.0).collect();
        assert_eq!(slugs.len(), EVENT_KINDS.len());
    }
}
