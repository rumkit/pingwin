//! Retention tests: real temporary database, seeded old and new rows.

use std::sync::Arc;

use super::*;
use crate::probe::ProbeResult;
use crate::scheduler::{self, BoxFuture, CheckNowResult, ProbeRunner};
use crate::store::codes::{ChannelStatus, SubjectKind};
use crate::test_seed::*;

/// No pause between batches, small batches.
fn opts(batch_rows: usize) -> Options {
    Options {
        batch_rows,
        batch_pause: Duration::ZERO,
    }
}

struct FixedClock(i64);

impl Clock for FixedClock {
    fn now_ms(&self) -> i64 {
        self.0
    }
}

async fn run_count(store: &Store, id: u32) -> usize {
    store
        .runs_between(id, i64::MIN, i64::MAX, usize::MAX)
        .await
        .unwrap()
        .len()
}

async fn probe_count(store: &Store, id: u32) -> usize {
    store
        .runs_between(id, i64::MIN, i64::MAX, usize::MAX)
        .await
        .unwrap()
        .iter()
        .map(|(_, probes)| probes.len())
        .sum()
}

async fn event_times(store: &Store) -> Vec<i64> {
    let mut times: Vec<i64> = store
        .events_between(i64::MIN, i64::MAX, usize::MAX)
        .await
        .unwrap()
        .iter()
        .map(|e| e.time_ms)
        .collect();
    times.sort_unstable();
    times
}

#[tokio::test]
async fn deletes_only_old_rows_of_the_right_kinds() {
    let (_dir, store) = open();
    let a = target(&store, "a").await;
    let b = target(&store, "b").await;
    for t in [&a, &b] {
        for days_ago in [60, 40, 31, 29, 10, 1] {
            seed_run(&store, t.id, NOW_MS - days_ago * DAY_MS).await;
        }
    }
    // Events. The cutoff is 30 days ago.
    // a/ping: state changes at 60d, 45d (the kept one), 5d.
    for d in [60, 45, 5] {
        state_event(&store, NOW_MS - d * DAY_MS, a.id, SubjectKind::Ping).await;
    }
    // a/ssh: a single old change at 50d: it is the latest before the cutoff, kept.
    state_event(&store, NOW_MS - 50 * DAY_MS, a.id, SubjectKind::Ssh).await;
    // b/ping: only a new change, nothing old to keep.
    state_event(&store, NOW_MS - 2 * DAY_MS, b.id, SubjectKind::Ping).await;
    // Plain events: the old one goes, the new one stays.
    plain_event(&store, NOW_MS - 70 * DAY_MS, Some(a.id)).await;
    plain_event(&store, NOW_MS - 3 * DAY_MS, Some(a.id)).await;

    let old = NOW_MS - 90 * DAY_MS;
    let delivered = notification(
        &store,
        old,
        ChannelStatus::Delivered,
        ChannelStatus::NotUsed,
    )
    .await;
    let failed = notification(&store, old, ChannelStatus::Failed, ChannelStatus::Discarded).await;
    let pending_tg =
        notification(&store, old, ChannelStatus::Pending, ChannelStatus::NotUsed).await;
    let pending_mail =
        notification(&store, old, ChannelStatus::Failed, ChannelStatus::Pending).await;
    let fresh = notification(
        &store,
        NOW_MS - DAY_MS,
        ChannelStatus::Delivered,
        ChannelStatus::NotUsed,
    )
    .await;

    let report = run_once(&store, NOW_MS, 30, opts(10_000)).await.unwrap();
    // Per target the runs at 60, 40 and 31 days are old: 3 checks, 6 probes.
    assert_eq!(report.checks, 6);
    assert_eq!(report.probe_results, 12);
    // Deleted: a/ping 60d and the plain event at 70d.
    assert_eq!(report.events, 2);
    assert_eq!(report.notifications, 2);

    for t in [&a, &b] {
        assert_eq!(run_count(&store, t.id).await, 3);
        assert_eq!(probe_count(&store, t.id).await, 6);
    }
    assert_eq!(
        event_times(&store).await,
        vec![
            NOW_MS - 50 * DAY_MS,
            NOW_MS - 45 * DAY_MS,
            NOW_MS - 5 * DAY_MS,
            NOW_MS - 3 * DAY_MS,
            NOW_MS - 2 * DAY_MS,
        ]
    );
    let left: Vec<u64> = store
        .recent_notifications(100)
        .await
        .unwrap()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(left, vec![fresh, pending_mail, pending_tg]);
    assert!(!left.contains(&delivered) && !left.contains(&failed));

    // Targets stay.
    assert_eq!(store.list_targets().await.unwrap().len(), 2);
}

#[tokio::test]
async fn batches_span_several_transactions() {
    let (_dir, store) = open();
    let a = target(&store, "a").await;
    let b = target(&store, "b").await;
    for i in 0..10 {
        seed_run(&store, a.id, NOW_MS - (100 + i) * DAY_MS).await;
    }
    for i in 0..4 {
        seed_run(&store, b.id, NOW_MS - (100 + i) * DAY_MS).await;
    }
    seed_run(&store, b.id, NOW_MS - DAY_MS).await;
    for i in 0..7 {
        notification(
            &store,
            NOW_MS - (100 + i) * DAY_MS,
            ChannelStatus::Delivered,
            ChannelStatus::NotUsed,
        )
        .await;
    }

    // 14 old runs = 14 checks + 28 probes = 42 rows at about 5 rows per batch,
    // plus 7 notifications at 5 per batch.
    let report = run_once(&store, NOW_MS, 30, opts(5)).await.unwrap();
    assert_eq!((report.checks, report.probe_results), (14, 28));
    assert_eq!(report.notifications, 7);
    // A batch ends after the run that reaches 5 rows: 2 runs (6 rows) each, so
    // 7 batches of runs, plus 2 of notifications.
    assert_eq!(report.batches, 9, "{report:?}");
    assert_eq!(run_count(&store, a.id).await, 0);
    assert_eq!(run_count(&store, b.id).await, 1);
    // A run is never split: the survivor still has both probes.
    assert_eq!(probe_count(&store, b.id).await, 2);
}

#[tokio::test]
async fn second_run_deletes_nothing() {
    let (_dir, store) = open();
    let a = target(&store, "a").await;
    seed_run(&store, a.id, NOW_MS - 100 * DAY_MS).await;
    state_event(&store, NOW_MS - 100 * DAY_MS, a.id, SubjectKind::Ping).await;
    state_event(&store, NOW_MS - 99 * DAY_MS, a.id, SubjectKind::Ping).await;
    notification(
        &store,
        NOW_MS - 100 * DAY_MS,
        ChannelStatus::Delivered,
        ChannelStatus::NotUsed,
    )
    .await;

    let first = run_once(&store, NOW_MS, 30, opts(100)).await.unwrap();
    // 1 check + 2 probes + 1 event + 1 notification.
    assert_eq!(first.total(), 5);
    let second = run_once(&store, NOW_MS, 30, opts(100)).await.unwrap();
    assert_eq!(second, Report::default());
    assert_eq!(event_times(&store).await, vec![NOW_MS - 99 * DAY_MS]);
}

#[tokio::test]
async fn empty_database_is_fine() {
    let (_dir, store) = open();
    assert_eq!(
        run_once(&store, NOW_MS, 365, Options::default())
            .await
            .unwrap(),
        Report::default()
    );
}

#[tokio::test]
async fn compaction_is_requested_after_a_big_prune_and_done_at_next_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pingwin.redb");
    let store = Store::open(&path).unwrap();
    let a = target(&store, "a").await;
    for i in 0..4_000 {
        seed_run(&store, a.id, NOW_MS - 100 * DAY_MS + i).await;
    }
    assert!(!store.compaction_requested().await.unwrap());
    let report = run_once(&store, NOW_MS, 30, opts(10_000)).await.unwrap();
    assert!(report.total() >= COMPACT_THRESHOLD);
    assert!(store.compaction_requested().await.unwrap());

    // A shared store cannot be compacted: the request stays.
    let mut shared = store.clone();
    assert_eq!(shared.compact_if_requested().unwrap(), None);
    drop(shared);
    drop(store);

    // As at `serve` startup: sole handle, so it works.
    let mut store = Store::open(&path).unwrap();
    let (before, after) = store.compact_if_requested().unwrap().unwrap();
    assert!(after < before, "{before} -> {after}");
    assert_eq!(store.compact_if_requested().unwrap(), None);
    assert!(!store.compaction_requested().await.unwrap());
    // Still usable.
    seed_run(&store, a.id, NOW_MS).await;
    assert_eq!(run_count(&store, a.id).await, 1);
}

/// A probe runner that always succeeds.
struct AlwaysUp;

impl ProbeRunner for AlwaysUp {
    fn run(&self, _spec: crate::probe::CheckSpec) -> BoxFuture<Vec<ProbeResult>> {
        Box::pin(async { vec![ProbeResult::success(SubjectKind::Ping, "fake")] })
    }
}

#[tokio::test]
async fn scheduler_keeps_working_on_the_same_store() {
    let (_dir, store) = open();
    let a = target(&store, "a").await;
    seed_run(&store, a.id, NOW_MS - 100 * DAY_MS).await;

    let scheduler = scheduler::start(scheduler::Deps {
        runner: Arc::new(AlwaysUp),
        ..scheduler::Deps::production(store.clone())
    })
    .await
    .unwrap();
    let handle = scheduler.handle();

    // Prune against the real current time, one row per batch, while the
    // scheduler is running on the same store.
    let now = scheduler::SystemClock.now_ms();
    let report = run_once(&store, now, 30, opts(1)).await.unwrap();
    assert_eq!(report.checks, 1);

    // The scheduler can still write: a manual check lands in the database.
    let mut result = handle.check_now(a.id).await;
    while result == Some(CheckNowResult::Busy) {
        tokio::time::sleep(Duration::from_millis(20)).await;
        result = handle.check_now(a.id).await;
    }
    for _ in 0..250 {
        if run_count(&store, a.id).await >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(run_count(&store, a.id).await >= 1);
    scheduler.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn task_runs_after_the_delay_then_daily_and_uses_the_setting() {
    let (_dir, store) = open();
    let a = target(&store, "a").await;
    seed_run(&store, a.id, NOW_MS - 20 * DAY_MS).await;
    seed_run(&store, a.id, NOW_MS - 400 * DAY_MS).await;
    store.set_setting("retention_days", "10").await.unwrap();

    let task = spawn(
        store.clone(),
        Arc::new(FixedClock(NOW_MS)),
        FIRST_RUN_DELAY,
        RUN_PERIOD,
        opts(100),
    );

    // Nothing before the first delay.
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(run_count(&store, a.id).await, 2);

    wait_for_runs(&store, a.id, 0).await;

    // Rows that become old later are removed by the next daily run, not before.
    seed_run(&store, a.id, NOW_MS - 15 * DAY_MS).await;
    tokio::time::sleep(Duration::from_secs(60 * 60)).await;
    assert_eq!(run_count(&store, a.id).await, 1);
    tokio::time::sleep(RUN_PERIOD).await;
    wait_for_runs(&store, a.id, 0).await;

    task.shutdown().await;
}

async fn wait_for_runs(store: &Store, id: u32, expected: usize) {
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_secs(10)).await;
        if run_count(store, id).await == expected {
            return;
        }
    }
    assert_eq!(run_count(store, id).await, expected);
}
