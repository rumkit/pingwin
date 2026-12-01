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
//! The `u8_codes!` macro below just writes the boring `code()` / `from_code()` /
//! `label()` match arms for us, so each enum's table stays a short, readable list:
//! `Variant = code => "label"`. The label is the lowercase name used in logs, CSV
//! files and messages; `Unknown(_)` is labelled `unknown`.

/// Define an enum with fixed `u8` codes and labels plus an `Unknown(u8)` fallback
/// variant.
macro_rules! u8_codes {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident = $code:literal => $label:literal, )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $( $(#[$vmeta])* $variant, )+
            /// A code this binary does not know (written by a newer version).
            Unknown(u8),
        }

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

            /// Lowercase name for logs, CSV and messages, e.g. `handshake_reset`.
            pub fn label(self) -> &'static str {
                match self {
                    $( $name::$variant => $label, )+
                    $name::Unknown(_) => "unknown",
                }
            }
        }
    };
}

u8_codes! {
    /// What is being checked: the host itself (ping) or one of its services.
    pub enum SubjectKind {
        Ping = 0 => "ping",
        Ssh = 1 => "ssh",
        Https = 2 => "https",
    }
}

u8_codes! {
    /// State of one subject (SOW §4.3).
    pub enum SubjectState {
        /// Not checked yet. Called "Unknown" in the spec; renamed here because
        /// `Unknown(u8)` is the "unrecognised code" fallback on every stored enum.
        Unchecked = 0 => "unchecked",
        Online = 1 => "online",
        Degraded = 2 => "degraded",
        Offline = 3 => "offline",
    }
}

u8_codes! {
    /// Overall result of one probe.
    pub enum ProbeOutcome {
        Success = 0 => "success",
        Failure = 1 => "failure",
        /// Service probe not run because the ping in the same run failed.
        Skipped = 2 => "skipped",
    }
}

u8_codes! {
    /// Why a probe failed, as precisely as we can tell (SOW §4.2). The labels are
    /// the snake_case names used in the spec and in reports.
    pub enum FailureReason {
        /// No answer in time (ping or TCP connect).
        Timeout = 0 => "timeout",
        /// ICMP error / network or host unreachable.
        Unreachable = 1 => "unreachable",
        /// Could not open or use the socket locally.
        SocketError = 2 => "socket_error",
        /// TCP RST in response to SYN.
        Refused = 3 => "refused",
        /// Connection established, then reset before the probe finished.
        ResetAfterConnect = 4 => "reset_after_connect",
        /// SSH: no banner within the timeout.
        NoBanner = 5 => "no_banner",
        /// SSH: something other than `SSH-...` was received.
        BadBanner = 6 => "bad_banner",
        HandshakeTimeout = 7 => "handshake_timeout",
        HandshakeReset = 8 => "handshake_reset",
        /// Other TLS error; the message goes in the row's `detail`.
        HandshakeError = 9 => "handshake_error",
        /// DNS lookup failed.
        ResolveFailed = 10 => "resolve_failed",
    }
}

u8_codes! {
    /// Why a check ran.
    pub enum Trigger {
        Scheduled = 0 => "scheduled",
        Retry = 1 => "retry",
        Manual = 2 => "manual",
    }
}

u8_codes! {
    /// Type of an entry in the event log.
    pub enum EventKind {
        StateChange = 0 => "state_change",
        NotificationSent = 1 => "notification_sent",
        NotificationFailed = 2 => "notification_failed",
        ChannelDown = 3 => "channel_down",
        ChannelRestored = 4 => "channel_restored",
        TestMessage = 5 => "test_message",
        TargetChanged = 6 => "target_changed",
        /// A queued notification was dropped without being delivered (owner action,
        /// or its channel was disabled).
        NotificationDiscarded = 7 => "notification_discarded",
    }
}

u8_codes! {
    /// Delivery status of one notification on one channel.
    pub enum ChannelStatus {
        Pending = 0 => "pending",
        Delivered = 1 => "delivered",
        Failed = 2 => "failed",
        Discarded = 3 => "discarded",
        /// This channel was not needed (e.g. email when Telegram worked).
        NotUsed = 4 => "not_used",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round-trip every known code, check that codes and labels are unique, and
    /// that the first unused code decodes to `Unknown` and encodes back to itself.
    macro_rules! round_trip {
        ($($t:ty),+) => {$({
            let mut codes = std::collections::HashSet::new();
            let mut labels = std::collections::HashSet::new();
            for v in <$t>::ALL {
                assert!(codes.insert(v.code()), "duplicate code {}", v.code());
                assert!(labels.insert(v.label()), "duplicate label {}", v.label());
                assert_eq!(<$t>::from_code(v.code()), *v);
            }
            let next = u8::try_from(<$t>::ALL.len()).unwrap();
            assert_eq!(<$t>::from_code(next), <$t>::Unknown(next));
            assert_eq!(<$t>::Unknown(next).code(), next);
            assert_eq!(<$t>::Unknown(next).label(), "unknown");
        })+};
    }

    #[test]
    fn codes_round_trip_and_unknown_codes_survive() {
        round_trip!(
            SubjectKind,
            SubjectState,
            ProbeOutcome,
            FailureReason,
            Trigger,
            EventKind,
            ChannelStatus
        );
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
