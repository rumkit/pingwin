//! Tests of the store operations (targets, runs, events, settings).

use super::checks::{CheckEntry, RunRecord};
use super::codes::{EventKind, FailureReason, ProbeOutcome, SubjectKind, SubjectState, Trigger};
use super::events::NewEvent;
use super::schema::*;
use super::*;

fn open() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("pingwin.redb")).unwrap();
    (dir, store)
}

fn row(name: &str) -> TargetV1 {
    TargetV1 {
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
    }
}

fn probe_row(outcome: ProbeOutcome) -> ProbeResultV1 {
    ProbeResultV1 {
        outcome: outcome.code(),
        failure: None,
        detail: None,
        rtt_ms: Some(5),
        tls_handshake_ms: None,
        ping_rtts_ms: vec![Some(5)],
        cert_valid: None,
        http_status: None,
    }
}

fn subject_row(state: SubjectState) -> SubjectV1 {
    SubjectV1 {
        state: state.code(),
        state_since_ms: 1,
        retries_left: 1,
        last_reason: Some(FailureReason::Timeout.code()),
        failing_since_ms: Some(1),
    }
}

fn event(time_ms: i64, target_id: u32, message: &str) -> NewEvent {
    NewEvent {
        time_ms,
        target_id: Some(target_id),
        kind: EventKind::StateChange,
        message: message.into(),
    }
}

/// A run with a ping probe, a ping subject and one event.
fn run(target_id: u32, started_ms: i64) -> RunRecord {
    RunRecord {
        target_id,
        started_ms,
        finished_ms: started_ms + 10,
        trigger: Trigger::Scheduled,
        probes: vec![(SubjectKind::Ping, probe_row(ProbeOutcome::Success))],
        subjects: vec![(SubjectKind::Ping, subject_row(SubjectState::Degraded))],
        remove_subjects: vec![],
        events: vec![event(
            started_ms + 10,
            target_id,
            "ping: online -> degraded",
        )],
    }
}

#[tokio::test]
async fn target_crud_and_unique_names() {
    let (_dir, store) = open();
    let a = store.create_target(row("web")).await.unwrap();
    let b = store.create_target(row("db")).await.unwrap();
    assert_eq!((a.id, b.id), (1, 2));
    assert_eq!(store.get_target(1).await.unwrap(), Some(a.clone()));
    assert_eq!(store.get_target(9).await.unwrap(), None);
    assert_eq!(store.list_targets().await.unwrap(), [a.clone(), b.clone()]);
    assert_eq!(store.get_target_by_name("DB").await.unwrap(), Some(b));

    // Names are unique, ignoring case.
    let err = store.create_target(row("WEB")).await.unwrap_err();
    assert!(matches!(err, StoreError::NameTaken(_)), "{err}");

    // Update: own name is fine, another target's name is not.
    let mut changed = a.row.clone();
    changed.interval_secs = 600;
    assert!(store.update_target(1, changed.clone()).await.unwrap());
    assert_eq!(
        store
            .get_target(1)
            .await
            .unwrap()
            .unwrap()
            .row
            .interval_secs,
        600
    );
    changed.name = "db".into();
    let err = store.update_target(1, changed).await.unwrap_err();
    assert!(matches!(err, StoreError::NameTaken(_)), "{err}");
    assert!(!store.update_target(9, row("x")).await.unwrap());
}

#[tokio::test]
async fn invalid_targets_are_rejected_and_ids_are_not_reused() {
    let (_dir, store) = open();
    let mut r = row("web");
    r.interval_secs = 60; // under 5 minutes
    assert!(matches!(
        store.create_target(r.clone()).await,
        Err(StoreError::InvalidTarget(_))
    ));
    r.interval_secs = 8 * 24 * 3600; // over 7 days
    assert!(store.create_target(r).await.is_err());
    assert!(store.create_target(row("  ")).await.is_err());

    let a = store.create_target(row("a")).await.unwrap();
    assert!(store.delete_target(a.id).await.unwrap());
    let b = store.create_target(row("a")).await.unwrap();
    assert_eq!((a.id, b.id), (1, 2));
}

#[tokio::test]
async fn save_run_writes_everything_in_one_go() {
    let (_dir, store) = open();
    let t = store.create_target(row("web")).await.unwrap();
    assert!(store.save_run(run(t.id, 1_000)).await.unwrap());

    let checks = store.checks_between(t.id, 0, i64::MAX, 10).await.unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].trigger, Trigger::Scheduled);
    assert_eq!(checks[0].finished_ms, 1_010);
    let probes = store
        .probe_results_between(t.id, 0, i64::MAX, 10)
        .await
        .unwrap();
    assert_eq!(probes.len(), 1);
    assert_eq!(probes[0].kind, SubjectKind::Ping);
    let subjects = store.subjects(t.id).await.unwrap();
    assert_eq!(
        subjects,
        [(SubjectKind::Ping, subject_row(SubjectState::Degraded))]
    );
    let events = store.events_between(0, i64::MAX, 10).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].message, "ping: online -> degraded");

    // A later run replaces the subject row and can remove another one.
    let mut second = run(t.id, 2_000);
    second.subjects = vec![(SubjectKind::Ssh, subject_row(SubjectState::Online))];
    second.remove_subjects = vec![SubjectKind::Ping];
    assert!(store.save_run(second).await.unwrap());
    let kinds: Vec<SubjectKind> = store
        .subjects(t.id)
        .await
        .unwrap()
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    assert_eq!(kinds, [SubjectKind::Ssh]);
}

#[tokio::test]
async fn save_run_for_a_missing_target_writes_nothing() {
    let (_dir, store) = open();
    assert!(!store.save_run(run(42, 1_000)).await.unwrap());
    assert!(store.last_check(42).await.unwrap().is_none());
    assert!(store.subjects(42).await.unwrap().is_empty());
    assert!(
        store
            .probe_results_between(42, 0, i64::MAX, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .events_between(0, i64::MAX, 10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn events_in_the_same_millisecond_get_increasing_seq() {
    let (_dir, store) = open();
    for message in ["one", "two", "three"] {
        store.append_event(event(5_000, 1, message)).await.unwrap();
    }
    store.append_event(event(6_000, 1, "later")).await.unwrap();
    let events = store.events_between(5_000, 5_000, 10).await.unwrap();
    let seqs: Vec<(u32, &str)> = events
        .iter()
        .rev()
        .map(|e| (e.seq, e.message.as_str()))
        .collect();
    assert_eq!(seqs, [(0, "one"), (1, "two"), (2, "three")]);
    // Newest first, and the limit cuts the old end.
    let events = store.events_between(0, i64::MAX, 2).await.unwrap();
    assert_eq!(events[0].message, "later");
    assert_eq!(events[1].message, "three");
}

#[tokio::test]
async fn last_check_is_per_target_and_the_newest() {
    let (_dir, store) = open();
    let a = store.create_target(row("a")).await.unwrap();
    let b = store.create_target(row("b")).await.unwrap();
    assert!(store.last_check(a.id).await.unwrap().is_none());
    for t in [1_000, 3_000, 2_000] {
        store.save_run(run(a.id, t)).await.unwrap();
    }
    store.save_run(run(b.id, 9_000)).await.unwrap();
    assert_eq!(
        store.last_check(a.id).await.unwrap().unwrap().started_ms,
        3_000
    );
    assert_eq!(
        store.last_check(b.id).await.unwrap().unwrap().started_ms,
        9_000
    );
}

#[tokio::test]
async fn range_reads_respect_bounds_limit_and_order() {
    let (_dir, store) = open();
    let a = store.create_target(row("a")).await.unwrap();
    let b = store.create_target(row("b")).await.unwrap();
    for t in [1_000, 2_000, 3_000, 4_000, 5_000] {
        store.save_run(run(a.id, t)).await.unwrap();
    }
    store.save_run(run(b.id, 3_500)).await.unwrap();

    let starts = |checks: Vec<CheckEntry>| -> Vec<i64> {
        checks.into_iter().map(|c| c.started_ms).collect()
    };
    // Bounds are inclusive, only this target's rows, newest first.
    let got = store.checks_between(a.id, 2_000, 4_000, 10).await.unwrap();
    assert_eq!(starts(got), [4_000, 3_000, 2_000]);
    // The limit keeps the newest rows.
    let got = store.checks_between(a.id, 0, i64::MAX, 2).await.unwrap();
    assert_eq!(starts(got), [5_000, 4_000]);
    let got = store.checks_between(a.id, 6_000, 7_000, 10).await.unwrap();
    assert!(got.is_empty());

    let probes = store
        .probe_results_between(a.id, 2_000, 3_000, 10)
        .await
        .unwrap();
    assert_eq!(
        probes.iter().map(|p| p.started_ms).collect::<Vec<_>>(),
        [3_000, 2_000]
    );
    let probes = store
        .probe_results_between(a.id, 0, i64::MAX, 1)
        .await
        .unwrap();
    assert_eq!(probes.len(), 1);
}

#[tokio::test]
async fn deleting_a_target_removes_its_data_but_not_other_targets() {
    let (_dir, store) = open();
    let a = store.create_target(row("a")).await.unwrap();
    let b = store.create_target(row("b")).await.unwrap();
    for t in [1_000, 2_000] {
        store.save_run(run(a.id, t)).await.unwrap();
        store.save_run(run(b.id, t)).await.unwrap();
    }

    assert!(store.delete_target(a.id).await.unwrap());
    assert!(!store.delete_target(a.id).await.unwrap());
    assert!(store.get_target(a.id).await.unwrap().is_none());
    assert!(store.subjects(a.id).await.unwrap().is_empty());
    assert!(store.last_check(a.id).await.unwrap().is_none());
    assert!(
        store
            .probe_results_between(a.id, 0, i64::MAX, 10)
            .await
            .unwrap()
            .is_empty()
    );

    // Target b is untouched; the event log is kept.
    assert_eq!(store.subjects(b.id).await.unwrap().len(), 1);
    assert_eq!(
        store
            .checks_between(b.id, 0, i64::MAX, 10)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        store
            .probe_results_between(b.id, 0, i64::MAX, 10)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        store.events_between(0, i64::MAX, 10).await.unwrap().len(),
        4
    );
}

/// The fields added to the `seed` migration survive a round trip.
#[tokio::test]
async fn seed_fields_are_present() {
    let (_dir, store) = open();
    let t = store.create_target(row("web")).await.unwrap();
    let mut r = run(t.id, 1_000);
    r.probes[0].1.tls_handshake_ms = Some(18);
    r.subjects[0].1.last_reason = Some(FailureReason::HandshakeReset.code());
    r.subjects[0].1.failing_since_ms = Some(777);
    store.save_run(r).await.unwrap();

    let subject = &store.subjects(t.id).await.unwrap()[0].1;
    assert_eq!(
        subject.last_reason,
        Some(FailureReason::HandshakeReset.code())
    );
    assert_eq!(subject.failing_since_ms, Some(777));
    let probe = &store
        .probe_results_between(t.id, 0, i64::MAX, 1)
        .await
        .unwrap()[0];
    assert_eq!(probe.row.tls_handshake_ms, Some(18));
}

#[tokio::test]
async fn typed_settings_read_what_was_stored() {
    let (_dir, store) = open();
    assert_eq!(store.load_settings().await.unwrap(), Settings::default());
    store.set_setting("retry_count", "3").await.unwrap();
    store.set_setting("retry_delay_secs", "30").await.unwrap();
    let s = store.load_settings().await.unwrap();
    assert_eq!((s.retry_count, s.retry_delay.as_secs()), (3, 30));
}

#[test]
fn a_second_open_reports_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pingwin.redb");
    let _first = Store::open(&path).unwrap();
    let err = Store::open(&path).err().unwrap();
    assert!(matches!(err, StoreError::AlreadyOpen), "{err}");
    assert!(err.to_string().contains("pingwin serve"));
}
