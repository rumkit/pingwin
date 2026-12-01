//! Tests of the store operations (targets, runs, events, settings).

use super::checks::{CheckEntry, ProbeEntry, RunRecord};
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

/// All probe rows of a target, newest run first.
async fn all_probes(store: &Store, id: u32) -> Vec<ProbeEntry> {
    store
        .runs_between(id, i64::MIN, i64::MAX, usize::MAX)
        .await
        .unwrap()
        .into_iter()
        .flat_map(|(_, probes)| probes)
        .collect()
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
    NewEvent::plain(time_ms, Some(target_id), EventKind::StateChange, message)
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

    let runs = store.runs_between(t.id, 0, i64::MAX, 10).await.unwrap();
    assert_eq!(runs.len(), 1);
    let (check, probes) = &runs[0];
    assert_eq!(check.trigger, Trigger::Scheduled);
    assert_eq!(check.finished_ms, 1_010);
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
    assert!(all_probes(&store, 42).await.is_empty());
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

/// A run with probes of the given kinds.
fn run_with(target_id: u32, started_ms: i64, kinds: &[SubjectKind]) -> RunRecord {
    let mut r = run(target_id, started_ms);
    r.probes = kinds
        .iter()
        .map(|k| (*k, probe_row(ProbeOutcome::Success)))
        .collect();
    r
}

#[tokio::test]
async fn runs_between_groups_probes_and_limits_by_runs() {
    let (_dir, store) = open();
    let a = store.create_target(row("a")).await.unwrap();
    let b = store.create_target(row("b")).await.unwrap();
    let kinds = [SubjectKind::Ping, SubjectKind::Ssh, SubjectKind::Https];
    for t in [1_000, 2_000, 3_000, 4_000, 5_000] {
        store.save_run(run_with(a.id, t, &kinds)).await.unwrap();
    }
    store
        .save_run(run_with(b.id, 3_500, &kinds[..1]))
        .await
        .unwrap();

    let shape = |runs: Vec<(CheckEntry, Vec<ProbeEntry>)>| -> Vec<(i64, usize)> {
        runs.into_iter()
            .map(|(c, p)| {
                // Every probe belongs to its run, ordered by kind.
                assert!(p.iter().all(|e| e.started_ms == c.started_ms));
                assert!(p.windows(2).all(|w| w[0].kind.code() < w[1].kind.code()));
                (c.started_ms, p.len())
            })
            .collect()
    };
    // Inclusive bounds, only this target, newest first.
    let got = store.runs_between(a.id, 2_000, 4_000, 10).await.unwrap();
    assert_eq!(shape(got), [(4_000, 3), (3_000, 3), (2_000, 3)]);
    // The limit counts RUNS (3 probe rows each), and keeps the newest.
    let got = store.runs_between(a.id, 0, i64::MAX, 2).await.unwrap();
    assert_eq!(shape(got), [(5_000, 3), (4_000, 3)]);
    // Limit 1 and limit 0, empty ranges, other target.
    let got = store.runs_between(a.id, 0, i64::MAX, 1).await.unwrap();
    assert_eq!(shape(got), [(5_000, 3)]);
    let got = store.runs_between(a.id, 0, i64::MAX, 0).await.unwrap();
    assert!(got.is_empty());
    let got = store.runs_between(a.id, 6_000, 7_000, 10).await.unwrap();
    assert!(got.is_empty());
    assert_eq!(
        shape(store.runs_between(b.id, 0, i64::MAX, 10).await.unwrap()),
        [(3_500, 1)]
    );
}

#[tokio::test]
async fn runs_between_pages_without_gaps_or_repeats() {
    let (_dir, store) = open();
    let t = store.create_target(row("a")).await.unwrap();
    for n in 1..=7 {
        store.save_run(run(t.id, n * 1_000)).await.unwrap();
    }
    // Walk back in pages of 3: each page ends just before the oldest run of the
    // previous one, so `to = oldest - 1`.
    let mut seen = Vec::new();
    let mut to = i64::MAX;
    loop {
        let page = store.runs_between(t.id, 0, to, 3).await.unwrap();
        if page.is_empty() {
            break;
        }
        assert!(page.len() <= 3);
        seen.extend(page.iter().map(|(c, _)| c.started_ms));
        to = page.last().unwrap().0.started_ms - 1;
    }
    assert_eq!(seen, [7_000, 6_000, 5_000, 4_000, 3_000, 2_000, 1_000]);
    // Exactly `limit` runs in range, and one fewer than the limit.
    let got = store.runs_between(t.id, 5_000, 7_000, 3).await.unwrap();
    assert_eq!(got.len(), 3);
    let got = store.runs_between(t.id, 5_000, 7_000, 4).await.unwrap();
    assert_eq!(got.len(), 3);
}

#[tokio::test]
async fn target_overview_matches_the_entry_of_overview() {
    let (_dir, store) = open();
    let a = store.create_target(row("a")).await.unwrap();
    let b = store.create_target(row("b")).await.unwrap();
    store
        .save_run(run_with(a.id, 1_000, &[SubjectKind::Ping]))
        .await
        .unwrap();
    let all = store.overview().await.unwrap();
    for t in [&a, &b] {
        let one = store.target_overview(t.id).await.unwrap();
        assert_eq!(one.as_ref(), all.iter().find(|o| o.target.id == t.id));
    }
    assert_eq!(store.target_overview(999).await.unwrap(), None);
}

#[tokio::test]
async fn overview_reads_every_target_with_its_last_run() {
    let (_dir, store) = open();
    let a = store.create_target(row("a")).await.unwrap();
    let b = store.create_target(row("b")).await.unwrap();
    let c = store.create_target(row("c")).await.unwrap();

    store
        .save_run(run_with(a.id, 1_000, &[SubjectKind::Ping]))
        .await
        .unwrap();
    store
        .save_run(run_with(
            a.id,
            2_000,
            &[SubjectKind::Ping, SubjectKind::Ssh],
        ))
        .await
        .unwrap();
    store
        .save_run(run_with(b.id, 1_500, &[SubjectKind::Ping]))
        .await
        .unwrap();

    let overview = store.overview().await.unwrap();
    let ids: Vec<u32> = overview.iter().map(|o| o.target.id).collect();
    assert_eq!(ids, [a.id, b.id, c.id]);
    let last = |o: &super::overview::TargetOverview| {
        o.last_run.as_ref().map(|(c, p)| (c.started_ms, p.len()))
    };
    assert_eq!(last(&overview[0]), Some((2_000, 2)));
    assert_eq!(last(&overview[1]), Some((1_500, 1)));
    assert_eq!(last(&overview[2]), None); // never checked
    assert_eq!(overview[0].subjects.len(), 1);
    assert_eq!(overview[0].target, a);
    assert!(overview[2].subjects.is_empty());
}

#[tokio::test]
async fn state_change_events_keep_their_structured_fields() {
    let (_dir, store) = open();
    let mut change = event(1_000, 1, "ssh: online -> degraded (timeout)");
    change.subject = Some(SubjectKind::Ssh);
    change.from_state = Some(SubjectState::Online);
    change.to_state = Some(SubjectState::Degraded);
    change.reason = Some(FailureReason::Timeout);
    store.append_event(change).await.unwrap();
    store
        .append_event(event(2_000, 2, "other target"))
        .await
        .unwrap();
    store.append_event(event(3_000, 1, "later")).await.unwrap();

    let got = store.events_for_target(1, 0, i64::MAX, 10).await.unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].message, "later");
    assert_eq!(got[0].subject, None);
    assert_eq!(got[1].subject, Some(SubjectKind::Ssh));
    assert_eq!(got[1].from_state, Some(SubjectState::Online));
    assert_eq!(got[1].to_state, Some(SubjectState::Degraded));
    assert_eq!(got[1].reason, Some(FailureReason::Timeout));

    // Time bounds and limit apply to this target's events, not to the whole log.
    let got = store.events_for_target(1, 0, 2_500, 10).await.unwrap();
    assert_eq!(got.len(), 1);
    let got = store.events_for_target(1, 0, i64::MAX, 1).await.unwrap();
    assert_eq!(got[0].message, "later");
    // Newer events of other targets are skipped, and the limit is still filled.
    store.append_event(event(4_000, 2, "noise")).await.unwrap();
    store.append_event(event(5_000, 2, "noise")).await.unwrap();
    let got = store.events_for_target(1, 0, i64::MAX, 2).await.unwrap();
    assert_eq!(got.len(), 2);
    let got = store.events_for_target(7, 0, i64::MAX, 5).await.unwrap();
    assert!(got.is_empty());
}

#[tokio::test]
async fn names_and_hosts_are_trimmed() {
    let (_dir, store) = open();
    let mut r = row("  web ");
    r.host = " 192.0.2.9\t".into();
    let a = store.create_target(r).await.unwrap();
    assert_eq!(
        (a.row.name.as_str(), a.row.host.as_str()),
        ("web", "192.0.2.9")
    );
    // " WEB" and "web" are the same name.
    let err = store.create_target(row(" WEB")).await.unwrap_err();
    assert!(matches!(err, StoreError::NameTaken(_)), "{err}");
    assert!(store.get_target_by_name(" web ").await.unwrap().is_some());
    // Updating checks the trimmed name and stores the trimmed form too.
    let b = store.create_target(row("db")).await.unwrap();
    let err = store.update_target(b.id, row(" web")).await.unwrap_err();
    assert!(matches!(err, StoreError::NameTaken(_)), "{err}");
    let mut r = row("  db2  ");
    r.host = " h ".into();
    assert!(store.update_target(b.id, r).await.unwrap());
    let got = store.get_target(b.id).await.unwrap().unwrap();
    assert_eq!((got.row.name.as_str(), got.row.host.as_str()), ("db2", "h"));
    // A host of only spaces is empty.
    let mut r = row("x");
    r.host = "   ".into();
    assert!(store.create_target(r).await.is_err());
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
    assert!(all_probes(&store, a.id).await.is_empty());

    // Target b is untouched; the event log is kept.
    assert_eq!(store.subjects(b.id).await.unwrap().len(), 1);
    assert_eq!(all_probes(&store, b.id).await.len(), 2);
    assert_eq!(
        store.events_between(0, i64::MAX, 10).await.unwrap().len(),
        4
    );
}

#[tokio::test]
async fn events_newest_first_pages_by_exact_key_and_filters() {
    let (_dir, store) = open();
    // Three events in one millisecond (seq 0, 1, 2), then two later ones.
    for (time_ms, target, kind) in [
        (1_000, 1, EventKind::StateChange),
        (1_000, 2, EventKind::StateChange),
        (1_000, 1, EventKind::TestMessage),
        (2_000, 1, EventKind::StateChange),
        (3_000, 2, EventKind::TestMessage),
    ] {
        let message = format!("{time_ms}/{target}");
        store
            .append_event(NewEvent::plain(time_ms, Some(target), kind, message))
            .await
            .unwrap();
    }
    let keys = |events: Vec<super::events::EventEntry>| -> Vec<(i64, u32)> {
        events.iter().map(|e| (e.time_ms, e.seq)).collect()
    };
    let all = store
        .events_newest_first(None, None, None, 10)
        .await
        .unwrap();
    assert_eq!(
        keys(all),
        [(3_000, 0), (2_000, 0), (1_000, 2), (1_000, 1), (1_000, 0)]
    );
    // Strictly before the cursor, including within the same millisecond.
    let before = store
        .events_newest_first(Some((1_000, 2)), None, None, 10)
        .await
        .unwrap();
    assert_eq!(keys(before), [(1_000, 1), (1_000, 0)]);
    // Target filter, kind filter, both, and the limit.
    let t1 = store
        .events_newest_first(None, Some(1), None, 10)
        .await
        .unwrap();
    assert_eq!(keys(t1), [(2_000, 0), (1_000, 2), (1_000, 0)]);
    let tests = store
        .events_newest_first(None, None, Some(EventKind::TestMessage), 10)
        .await
        .unwrap();
    assert_eq!(keys(tests), [(3_000, 0), (1_000, 2)]);
    let both = store
        .events_newest_first(None, Some(2), Some(EventKind::StateChange), 10)
        .await
        .unwrap();
    assert_eq!(keys(both), [(1_000, 1)]);
    let limited = store
        .events_newest_first(None, Some(1), None, 2)
        .await
        .unwrap();
    assert_eq!(keys(limited), [(2_000, 0), (1_000, 2)]);
    // No match at all: empty, not an error.
    let none = store
        .events_newest_first(None, Some(9), None, 10)
        .await
        .unwrap();
    assert!(none.is_empty());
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
