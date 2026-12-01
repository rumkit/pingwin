//! Enums that are stored in the database as `u8` codes.
//!
//! **Codes are append-only.** Once a code has shipped it must never be renumbered or
//! reused, even if its variant is removed: old rows on disk still carry it. To add a
//! variant, give it the next unused number.
//!
//! Decoding never fails: a code this binary does not know becomes `Unknown(code)`.
//! That way an older binary can still read rows written by a newer one (e.g. after a
//! rollback) instead of refusing to start.
//!
//! The `u8_codes!` macro below just writes the boring `code()` / `from_code()` match
//! arms for us, so each enum's code table stays a short, readable list.

/// Define an enum with fixed `u8` codes plus an `Unknown(u8)` fallback variant.
macro_rules! u8_codes {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident = $code:literal, )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $( $(#[$vmeta])* $variant, )+
            /// A code this binary does not know (written by a newer version).
            Unknown(u8),
        }

        // Same attributes as the enum, so an `allow(dead_code)` there covers the helpers too.
        $(#[$meta])*
        impl $name {
            /// Every known variant, in code order. Used by tests.
            #[allow(dead_code)]
            pub const ALL: &'static [$name] = &[ $( $name::$variant, )+ ];

            /// The `u8` stored on disk.
            pub fn code(self) -> u8 {
                match self {
                    $( $name::$variant => $code, )+
                    $name::Unknown(code) => code,
                }
            }

            /// Decode a stored `u8`; unknown codes become `Unknown(code)`.
            pub fn from_code(code: u8) -> Self {
                match code {
                    $( $code => $name::$variant, )+
                    other => $name::Unknown(other),
                }
            }
        }
    };
}

u8_codes! {
    /// What is being checked: the host itself (ping) or one of its services.
    pub enum SubjectKind {
        Ping = 0,
        Ssh = 1,
        Https = 2,
    }
}

u8_codes! {
    /// State of one subject (SOW §4.3).
    pub enum SubjectState {
        /// Not checked yet. Called "Unknown" in the spec; renamed here because
        /// `Unknown(u8)` is the "unrecognised code" fallback on every stored enum.
        Unchecked = 0,
        Online = 1,
        Degraded = 2,
        Offline = 3,
    }
}

u8_codes! {
    /// Overall result of one probe.
    pub enum ProbeOutcome {
        Success = 0,
        Failure = 1,
        /// Service probe not run because the ping in the same run failed.
        Skipped = 2,
    }
}

u8_codes! {
    /// Why a probe failed, as precisely as we can tell (SOW §4.2).
    pub enum FailureReason {
        /// No answer in time (ping or TCP connect).
        Timeout = 0,
        /// ICMP error / network or host unreachable.
        Unreachable = 1,
        /// Could not open or use the socket locally.
        SocketError = 2,
        /// TCP RST in response to SYN.
        Refused = 3,
        /// Connection established, then reset before the probe finished.
        ResetAfterConnect = 4,
        /// SSH: no banner within the timeout.
        NoBanner = 5,
        /// SSH: something other than `SSH-...` was received.
        BadBanner = 6,
        HandshakeTimeout = 7,
        HandshakeReset = 8,
        /// Other TLS error; the message goes in the row's `detail`.
        HandshakeError = 9,
        /// DNS lookup failed.
        ResolveFailed = 10,
    }
}

impl SubjectKind {
    /// Short lowercase name for display, e.g. `ping`.
    pub fn label(self) -> &'static str {
        match self {
            SubjectKind::Ping => "ping",
            SubjectKind::Ssh => "ssh",
            SubjectKind::Https => "https",
            SubjectKind::Unknown(_) => "unknown",
        }
    }
}

impl ProbeOutcome {
    /// Short lowercase name for display, e.g. `success`.
    pub fn label(self) -> &'static str {
        match self {
            ProbeOutcome::Success => "success",
            ProbeOutcome::Failure => "failure",
            ProbeOutcome::Skipped => "skipped",
            ProbeOutcome::Unknown(_) => "unknown",
        }
    }
}

impl FailureReason {
    /// The snake_case name used in the spec and in reports, e.g. `handshake_reset`.
    pub fn label(self) -> &'static str {
        match self {
            FailureReason::Timeout => "timeout",
            FailureReason::Unreachable => "unreachable",
            FailureReason::SocketError => "socket_error",
            FailureReason::Refused => "refused",
            FailureReason::ResetAfterConnect => "reset_after_connect",
            FailureReason::NoBanner => "no_banner",
            FailureReason::BadBanner => "bad_banner",
            FailureReason::HandshakeTimeout => "handshake_timeout",
            FailureReason::HandshakeReset => "handshake_reset",
            FailureReason::HandshakeError => "handshake_error",
            FailureReason::ResolveFailed => "resolve_failed",
            FailureReason::Unknown(_) => "unknown",
        }
    }
}

u8_codes! {
    /// Why a check ran.
    pub enum Trigger {
        Scheduled = 0,
        Retry = 1,
        Manual = 2,
    }
}

u8_codes! {
    /// Type of an entry in the event log.
    pub enum EventKind {
        StateChange = 0,
        NotificationSent = 1,
        NotificationFailed = 2,
        ChannelDown = 3,
        ChannelRestored = 4,
        TestMessage = 5,
        TargetChanged = 6,
        /// A queued notification was dropped without being delivered (owner action,
        /// or its channel was disabled).
        NotificationDiscarded = 7,
    }
}

u8_codes! {
    /// Delivery status of one notification on one channel.
    pub enum ChannelStatus {
        Pending = 0,
        Delivered = 1,
        Failed = 2,
        Discarded = 3,
        /// This channel was not needed (e.g. email when Telegram worked).
        NotUsed = 4,
    }
}

impl Trigger {
    /// Lowercase name for display and CSV, e.g. `scheduled`.
    pub fn label(self) -> &'static str {
        match self {
            Trigger::Scheduled => "scheduled",
            Trigger::Retry => "retry",
            Trigger::Manual => "manual",
            Trigger::Unknown(_) => "unknown",
        }
    }
}

impl SubjectState {
    /// Lowercase name for CSV.
    pub fn label(self) -> &'static str {
        match self {
            SubjectState::Unchecked => "unchecked",
            SubjectState::Online => "online",
            SubjectState::Degraded => "degraded",
            SubjectState::Offline => "offline",
            SubjectState::Unknown(_) => "unknown",
        }
    }
}

impl EventKind {
    /// snake_case name for CSV.
    pub fn label(self) -> &'static str {
        match self {
            EventKind::StateChange => "state_change",
            EventKind::NotificationSent => "notification_sent",
            EventKind::NotificationFailed => "notification_failed",
            EventKind::ChannelDown => "channel_down",
            EventKind::ChannelRestored => "channel_restored",
            EventKind::TestMessage => "test_message",
            EventKind::TargetChanged => "target_changed",
            EventKind::NotificationDiscarded => "notification_discarded",
            EventKind::Unknown(_) => "unknown",
        }
    }
}

impl ChannelStatus {
    /// Lowercase name for CSV.
    pub fn label(self) -> &'static str {
        match self {
            ChannelStatus::Pending => "pending",
            ChannelStatus::Delivered => "delivered",
            ChannelStatus::Failed => "failed",
            ChannelStatus::Discarded => "discarded",
            ChannelStatus::NotUsed => "not_used",
            ChannelStatus::Unknown(_) => "unknown",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round-trip every known code, check codes are unique, and check that the
    /// first unused code decodes to `Unknown` and encodes back to itself.
    macro_rules! round_trip {
        ($name:ident, $t:ty) => {
            #[test]
            fn $name() {
                let mut seen = std::collections::HashSet::new();
                for v in <$t>::ALL {
                    assert!(seen.insert(v.code()), "duplicate code {}", v.code());
                    assert_eq!(<$t>::from_code(v.code()), *v);
                }
                let next = u8::try_from(<$t>::ALL.len()).unwrap();
                assert_eq!(<$t>::from_code(next), <$t>::Unknown(next));
                assert_eq!(<$t>::Unknown(next).code(), next);
                assert_eq!(<$t>::from_code(255), <$t>::Unknown(255));
            }
        };
    }

    round_trip!(subject_kind, SubjectKind);
    round_trip!(subject_state, SubjectState);
    round_trip!(probe_outcome, ProbeOutcome);
    round_trip!(failure_reason, FailureReason);
    round_trip!(trigger, Trigger);
    round_trip!(event_kind, EventKind);
    round_trip!(channel_status, ChannelStatus);

    #[test]
    fn failure_labels_are_unique() {
        let labels: std::collections::HashSet<_> =
            FailureReason::ALL.iter().map(|r| r.label()).collect();
        assert_eq!(labels.len(), FailureReason::ALL.len());
        assert_eq!(FailureReason::HandshakeReset.label(), "handshake_reset");
        assert_eq!(FailureReason::Unknown(200).label(), "unknown");
    }

    /// Pin a few codes: if one of these fails, someone renumbered a shipped code.
    #[test]
    fn shipped_codes_are_stable() {
        assert_eq!(SubjectKind::Https.code(), 2);
        assert_eq!(SubjectState::Offline.code(), 3);
        assert_eq!(FailureReason::ResolveFailed.code(), 10);
        assert_eq!(Trigger::Manual.code(), 2);
        assert_eq!(EventKind::TargetChanged.code(), 6);
        assert_eq!(EventKind::NotificationDiscarded.code(), 7);
        assert_eq!(ChannelStatus::NotUsed.code(), 4);
    }
}
