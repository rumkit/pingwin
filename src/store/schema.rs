//! Table definitions and row/key types, one block per table version.
//!
//! Rules (see CLAUDE.md, "Storage"):
//! - Rows and composite keys are named structs deriving `redb_derive::Key` / `Value`.
//!   The derive records every field's type in the table's type name, so if a struct
//!   changes without a migration, opening the table fails with `TableTypeMismatch`
//!   instead of silently misreading old bytes.
//! - Table names carry a version (`targets_v1`). Changing a row type means a new
//!   struct and a new table (`targets_v2`) plus a migration; the old struct stays here
//!   so that migration can still read the old table.
//! - Times are `i64` Unix milliseconds, UTC. Enums are `u8` codes from
//!   [`super::codes`]. RTTs are whole milliseconds rounded up; `None` = no reply.
//! - Key structs derive `Ord`: redb sorts keys field by field in declaration order,
//!   so `(target_id, time)` keys keep one target's history together and in time order.

use redb::TableDefinition;
use redb_derive::{Key, Value};

/// `meta`: bookkeeping such as the schema version. Not versioned itself: its shape
/// (`&str` → `u64`) must never change.
pub const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
/// Key in [`META`]: number of applied migrations.
pub const SCHEMA_VERSION_KEY: &str = "schema_version";

// ---------------------------------------------------------------- v1 (seed)

/// `targets_v1`: target id → configuration.
pub const TARGETS_V1: TableDefinition<u32, TargetV1> = TableDefinition::new("targets_v1");

#[derive(Debug, Clone, PartialEq, Eq, Value)]
pub struct TargetV1 {
    /// Unique display name.
    pub name: String,
    /// IP address or hostname.
    pub host: String,
    pub enabled: bool,
    pub interval_secs: u32,
    /// `Some(port)` when the SSH probe is enabled.
    pub ssh_port: Option<u16>,
    /// `Some(port)` when the HTTPS probe is enabled.
    pub https_port: Option<u16>,
    /// SNI / Host name for HTTPS; `None` = use `host`.
    pub https_sni: Option<String>,
    /// Also send `GET /` and record the status code.
    pub https_get: bool,
    /// Per-target overrides of the global settings; `None` = use the global value.
    pub retry_delay_secs: Option<u32>,
    pub retry_count: Option<u8>,
    pub created_ms: i64,
}

/// `subjects_v1`: (target, subject kind) → current state. There is no `next_run`:
/// the scheduler keeps next-run times in memory and derives them at startup from
/// the last check (see `scheduler`).
pub const SUBJECTS_V1: TableDefinition<SubjectKeyV1, SubjectV1> =
    TableDefinition::new("subjects_v1");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Key, Value)]
pub struct SubjectKeyV1 {
    pub target_id: u32,
    /// [`super::codes::SubjectKind`] code.
    pub kind: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Value)]
pub struct SubjectV1 {
    /// [`super::codes::SubjectState`] code.
    pub state: u8,
    pub state_since_ms: i64,
    pub retries_left: u8,
    /// [`super::codes::FailureReason`] code of the most recent failed probe;
    /// `None` after a success.
    pub last_reason: Option<u8>,
    /// Time of the first failed probe of the current outage; `Some` while Degraded
    /// or Offline. Needed for the outage duration in the recovery alert.
    pub failing_since_ms: Option<i64>,
}

/// `checks_v1`: (target, start time) → one check run.
pub const CHECKS_V1: TableDefinition<CheckKeyV1, CheckV1> = TableDefinition::new("checks_v1");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Key, Value)]
pub struct CheckKeyV1 {
    pub target_id: u32,
    pub started_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Value)]
pub struct CheckV1 {
    /// [`super::codes::Trigger`] code.
    pub trigger: u8,
    pub finished_ms: i64,
}

/// `probe_results_v1`: (target, start time, subject kind) → result of one probe.
pub const PROBE_RESULTS_V1: TableDefinition<ProbeKeyV1, ProbeResultV1> =
    TableDefinition::new("probe_results_v1");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Key, Value)]
pub struct ProbeKeyV1 {
    pub target_id: u32,
    pub started_ms: i64,
    /// [`super::codes::SubjectKind`] code.
    pub kind: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Value)]
pub struct ProbeResultV1 {
    /// [`super::codes::ProbeOutcome`] code.
    pub outcome: u8,
    /// [`super::codes::FailureReason`] code; `None` unless the probe failed.
    pub failure: Option<u8>,
    /// Free-text detail, e.g. a TLS error message.
    pub detail: Option<String>,
    /// Ping: best reply; SSH/HTTPS: TCP connect time.
    pub rtt_ms: Option<u16>,
    /// HTTPS only: TLS handshake time, after the TCP connect.
    pub tls_handshake_ms: Option<u16>,
    /// Ping only: one entry per echo request, `None` = lost.
    pub ping_rtts_ms: Vec<Option<u16>>,
    /// HTTPS only: was the certificate valid (recorded, not enforced).
    pub cert_valid: Option<bool>,
    /// HTTPS with `GET /` only.
    pub http_status: Option<u16>,
}

/// `events_v1`: (time, sequence) → event log entry. `seq` disambiguates events in the
/// same millisecond.
pub const EVENTS_V1: TableDefinition<EventKeyV1, EventV1> = TableDefinition::new("events_v1");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Key, Value)]
pub struct EventKeyV1 {
    pub time_ms: i64,
    pub seq: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Value)]
pub struct EventV1 {
    pub target_id: Option<u32>,
    /// [`super::codes::EventKind`] code.
    pub kind: u8,
    /// Human-readable text, always set. The structured fields below carry the same
    /// information for the timeline page (milestone 5), so it never has to parse
    /// this text.
    pub message: String,
    /// State changes only: [`super::codes::SubjectKind`] code of the subject.
    pub subject: Option<u8>,
    /// State changes only: [`super::codes::SubjectState`] code before the change.
    pub from_state: Option<u8>,
    /// State changes only: [`super::codes::SubjectState`] code after the change.
    pub to_state: Option<u8>,
    /// State changes only: [`super::codes::FailureReason`] code that caused it;
    /// `None` for a recovery.
    pub reason: Option<u8>,
}

/// `notifications_v1`: notification id → message and per-channel delivery status.
pub const NOTIFICATIONS_V1: TableDefinition<u64, NotificationV1> =
    TableDefinition::new("notifications_v1");

#[derive(Debug, Clone, PartialEq, Eq, Value)]
pub struct NotificationV1 {
    pub message: String,
    pub created_ms: i64,
    /// [`super::codes::ChannelStatus`] code.
    pub telegram_status: u8,
    /// [`super::codes::ChannelStatus`] code.
    pub email_status: u8,
    /// Telegram send attempts so far.
    pub telegram_attempts: u32,
    /// Email send attempts so far (counted separately: the give-up limit is per channel).
    pub email_attempts: u32,
    pub last_error: Option<String>,
    pub delivered_ms: Option<i64>,
}

/// `settings_v1`: setting name → value (as text; typed parsing happens above the store).
pub const SETTINGS_V1: TableDefinition<&str, &str> = TableDefinition::new("settings_v1");
