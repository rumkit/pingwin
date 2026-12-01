//! Test helpers shared by the retention, export and dump tests: a temporary store
//! and small functions that seed rows.

use crate::store::checks::RunRecord;
use crate::store::codes::{
    ChannelStatus, EventKind, ProbeOutcome, SubjectKind, SubjectState, Trigger,
};
use crate::store::events::NewEvent;
use crate::store::schema::{NotificationV1, ProbeResultV1, TargetV1};
use crate::store::{Store, Target};

pub const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// The "now" of the tests: 2023-11-14 22:13:20 UTC.
pub const NOW_MS: i64 = 1_700_000_000_000;

pub fn open() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("pingwin.redb")).unwrap();
    (dir, store)
}

pub async fn target(store: &Store, name: &str) -> Target {
    store
        .create_target(TargetV1 {
            name: name.into(),
            host: "192.0.2.1".into(),
            enabled: true,
            interval_secs: 3600,
            ssh_port: Some(22),
            https_port: None,
            https_sni: None,
            https_get: false,
            retry_delay_secs: None,
            retry_count: None,
            created_ms: 1,
        })
        .await
        .unwrap()
}

pub fn probe_row(outcome: ProbeOutcome, detail: Option<&str>) -> ProbeResultV1 {
    ProbeResultV1 {
        outcome: outcome.code(),
        failure: None,
        detail: detail.map(str::to_owned),
        rtt_ms: Some(5),
        tls_handshake_ms: None,
        ping_rtts_ms: vec![Some(5)],
        cert_valid: None,
        http_status: None,
    }
}

/// Save a run with a ping and an ssh probe result and no events.
pub async fn seed_run(store: &Store, target_id: u32, started_ms: i64) {
    seed_run_with(store, target_id, started_ms, Some("ok")).await;
}

pub async fn seed_run_with(store: &Store, target_id: u32, started_ms: i64, detail: Option<&str>) {
    let saved = store
        .save_run(RunRecord {
            target_id,
            started_ms,
            finished_ms: started_ms + 10,
            trigger: Trigger::Scheduled,
            probes: vec![
                (SubjectKind::Ping, probe_row(ProbeOutcome::Success, detail)),
                (SubjectKind::Ssh, probe_row(ProbeOutcome::Success, None)),
            ],
            subjects: vec![],
            remove_subjects: vec![],
            events: vec![],
        })
        .await
        .unwrap();
    assert!(saved);
}

/// A state-change event of `subject` of `target_id`.
pub async fn state_event(store: &Store, time_ms: i64, target_id: u32, subject: SubjectKind) {
    store
        .append_event(NewEvent {
            time_ms,
            target_id: Some(target_id),
            kind: EventKind::StateChange,
            message: format!("{}: change at {time_ms}", subject.label()),
            subject: Some(subject),
            from_state: Some(SubjectState::Online),
            to_state: Some(SubjectState::Offline),
            reason: None,
        })
        .await
        .unwrap();
}

pub async fn plain_event(store: &Store, time_ms: i64, target_id: Option<u32>) {
    store
        .append_event(NewEvent::plain(
            time_ms,
            target_id,
            EventKind::NotificationSent,
            "sent",
        ))
        .await
        .unwrap();
}

pub async fn notification(
    store: &Store,
    created_ms: i64,
    telegram: ChannelStatus,
    email: ChannelStatus,
) -> u64 {
    store
        .insert_notification(NotificationV1 {
            // Bold markers as real alerts have; every reader must strip them.
            message: format!("{} at {created_ms}", crate::notify::markup::bold("message")),
            created_ms,
            telegram_status: telegram.code(),
            email_status: email.code(),
            telegram_attempts: 1,
            email_attempts: 0,
            last_error: None,
            delivered_ms: None,
        })
        .await
        .unwrap()
}
