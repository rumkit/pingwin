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

    // 13 old runs (a keeps its newest) = 13 checks + 26 probes = 39 rows at about
    // 5 rows per batch, plus 7 notifications at 5 per batch.
    let report = run_once(&store, NOW_MS, 30, opts(5)).await.unwrap();
    assert_eq!((report.checks, report.probe_results), (13, 26));
    assert_eq!(report.notifications, 7);
    // A batch ends after the run that reaches 5 rows: 2 runs (6 rows) each, so
    // 7 batches of runs, plus 2 of notifications.
    assert_eq!(report.batches, 9, "{report:?}");
    assert_eq!(run_count(&store, a.id).await, 1);
    assert_eq!(run_count(&store, b.id).await, 1);
    // A run is never split: the survivor still has both probes.
    assert_eq!(probe_count(&store, b.id).await, 2);
}

#[tokio::test]
async fn second_run_deletes_nothing() {
    let (_dir, store) = open();
    let a = target(&store, "a").await;
    seed_run(&store, a.id, NOW_MS - 100 * DAY_MS).await;
    seed_run(&store, a.id, NOW_MS - DAY_MS).await;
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
    // Still usable (the newest old run was kept, plus the new one).
    seed_run(&store, a.id, NOW_MS).await;
    assert_eq!(run_count(&store, a.id).await, 2);
}

/// A probe runner that always succeeds.
struct AlwaysUp;

impl ProbeRunner for AlwaysUp {
    fn run(&self, _spec: crate::probe::CheckSpec) -> BoxFuture<Vec<ProbeResult>> {
        Box::pin(async { vec![ProbeResult::success(SubjectKind::Ping, "fake")] })
    }
}

/// A large prune and the scheduler's writes really overlap. Virtual time (paused
/// clock, fixed wall clock), so nothing here waits for real time.
#[tokio::test(start_paused = true)]
async fn scheduler_keeps_working_while_a_large_prune_runs() {
    let (_dir, store) = open();
    let a = target(&store, "a").await;
    let b = target(&store, "b").await;
    for i in 0..1_500 {
        seed_run(&store, b.id, NOW_MS - 100 * DAY_MS + i).await;
    }
    seed_run(&store, b.id, NOW_MS - 1000).await;

    let scheduler = scheduler::start(scheduler::Deps {
        runner: Arc::new(AlwaysUp),
        clock: Arc::new(FixedClock(NOW_MS)),
        ..scheduler::Deps::production(store.clone())
    })
    .await
    .unwrap();
    let handle = scheduler.handle();

    // 1500 old runs = 4500 rows at about 60 rows per batch: about 75 write
    // transactions, 5 ms (virtual) apart.
    let pruning = tokio::spawn({
        let store = store.clone();
        let options = Options {
            batch_rows: 60,
            batch_pause: Duration::from_millis(5),
        };
        async move { run_once(&store, NOW_MS, 30, options).await }
    });

    // While the prune is running: a manual check of `a`.
    let mut result = handle.check_now(a.id).await;
    while result == Some(CheckNowResult::Busy) {
        tokio::time::sleep(Duration::from_millis(1)).await;
        result = handle.check_now(a.id).await;
    }
    assert_eq!(result, Some(CheckNowResult::Started));
    assert!(!pruning.is_finished(), "the prune must still be running");

    // Its run lands in the database (virtual time: a bounded loop of simulated
    // sleeps, not a wait on the real clock).
    for _ in 0..1000 {
        if run_count(&store, a.id).await >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(run_count(&store, a.id).await >= 1);

    let report = pruning.await.unwrap().unwrap();
    assert_eq!(report.checks, 1_500);
    assert_eq!(run_count(&store, b.id).await, 1);
    scheduler.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn task_runs_after_the_delay_then_daily_and_uses_the_current_setting() {
    let (_dir, store) = open();
    let a = target(&store, "a").await;
    for days_ago in [400, 20, 8] {
        seed_run(&store, a.id, NOW_MS - days_ago * DAY_MS).await;
    }
    // A recent run, as the scheduler would have written (the clock guard wants one).
    seed_run(&store, a.id, NOW_MS - 3_600_000).await;
    store.set_setting("retention_days", "30").await.unwrap();

    let task = spawn(
        store.clone(),
        Arc::new(FixedClock(NOW_MS)),
        FIRST_RUN_DELAY,
        RUN_PERIOD,
        opts(100),
    );

    // Nothing before the first delay.
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(run_count(&store, a.id).await, 4);

    // First run, 30 days: only the 400 day old run goes.
    wait_for_runs(&store, a.id, 3).await;

    // The setting changes; the next run uses the new value, and not before.
    store.set_setting("retention_days", "5").await.unwrap();
    tokio::time::sleep(Duration::from_secs(60 * 60)).await;
    assert_eq!(run_count(&store, a.id).await, 3);
    tokio::time::sleep(RUN_PERIOD).await;
    wait_for_runs(&store, a.id, 1).await;

    task.shutdown().await;
}

// ---------------------------------------------------------------- boundaries

/// "Older than the cutoff" is strict: a row exactly at the cutoff stays, one
/// millisecond earlier goes.
#[tokio::test]
async fn rows_exactly_at_the_cutoff_stay() {
    let (_dir, store) = open();
    let a = target(&store, "a").await;
    let cutoff = NOW_MS - 30 * DAY_MS;
    for t in [cutoff - 1, cutoff, NOW_MS] {
        seed_run(&store, a.id, t).await;
        plain_event(&store, t, Some(a.id)).await;
        notification(&store, t, ChannelStatus::Delivered, ChannelStatus::NotUsed).await;
    }

    let report = run_once(&store, NOW_MS, 30, opts(100)).await.unwrap();
    assert_eq!((report.checks, report.probe_results), (1, 2));
    assert_eq!(report.events, 1);
    assert_eq!(report.notifications, 1);

    let runs = store
        .runs_between(a.id, i64::MIN, i64::MAX, usize::MAX)
        .await
        .unwrap();
    let mut started: Vec<i64> = runs.iter().map(|(c, _)| c.started_ms).collect();
    started.sort_unstable();
    assert_eq!(started, vec![cutoff, NOW_MS]);
    assert_eq!(event_times(&store).await, vec![cutoff, NOW_MS]);
    let mut created: Vec<i64> = Vec::new();
    for (id, _) in store.recent_notifications(10).await.unwrap() {
        created.push(
            store
                .get_notification(id)
                .await
                .unwrap()
                .unwrap()
                .created_ms,
        );
    }
    created.sort_unstable();
    assert_eq!(created, vec![cutoff, NOW_MS]);
}

// ----------------------------------------------------- newest run, clock guard

#[tokio::test]
async fn the_newest_run_of_every_target_is_kept() {
    let (_dir, store) = open();
    let a = target(&store, "a").await;
    let b = target(&store, "b").await;
    for t in [&a, &b] {
        seed_run(&store, t.id, NOW_MS - 300 * DAY_MS).await;
        seed_run(&store, t.id, NOW_MS - 200 * DAY_MS).await;
    }
    // b is disabled: its last result must survive too.
    let mut row = b.row.clone();
    row.enabled = false;
    store.update_target(b.id, row).await.unwrap();

    // Far in the future everything is "old".
    let report = run_once(&store, NOW_MS + 5_000 * DAY_MS, 30, opts(100))
        .await
        .unwrap();
    assert_eq!(report.checks, 2);
    for t in [&a, &b] {
        let runs = store
            .runs_between(t.id, i64::MIN, i64::MAX, usize::MAX)
            .await
            .unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].0.started_ms, NOW_MS - 200 * DAY_MS);
        assert_eq!(runs[0].1.len(), 2, "its probe results stay with it");
    }
}

#[tokio::test]
async fn a_normal_guarded_run_works_and_a_clock_jump_is_skipped() {
    let (_dir, store) = open();
    let a = target(&store, "a").await;
    seed_run(&store, a.id, NOW_MS - 100 * DAY_MS).await;
    seed_run(&store, a.id, NOW_MS - 50 * DAY_MS).await;
    seed_run(&store, a.id, NOW_MS - 1000).await;

    // Normal: first run ever (no previous run recorded), a fresh run exists.
    let report = run_checked(&store, NOW_MS, 30, opts(100)).await.unwrap();
    assert_eq!(report.unwrap().checks, 2);
    assert_eq!(store.last_retention_ms().await.unwrap(), Some(NOW_MS));

    // A day later, still normal.
    seed_run(&store, a.id, NOW_MS + DAY_MS - 1000).await;
    let report = run_checked(&store, NOW_MS + DAY_MS, 30, opts(100))
        .await
        .unwrap();
    assert!(report.is_some());

    // The clock jumps 20 days ahead (even with a "fresh" run at the new time).
    seed_run(&store, a.id, NOW_MS + 21 * DAY_MS - 1000).await;
    let before = run_count(&store, a.id).await;
    let jumped = NOW_MS + 21 * DAY_MS;
    assert_eq!(
        check_clock(&store, jumped).await.unwrap(),
        Some(Skip::ClockJumped {
            last_run_ms: NOW_MS + DAY_MS
        })
    );
    assert!(
        run_checked(&store, jumped, 1, opts(100))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(run_count(&store, a.id).await, before);
    // The skipped run is remembered, so the next daily run goes ahead.
    assert_eq!(store.last_retention_ms().await.unwrap(), Some(jumped));
    let next = run_checked(&store, jumped + DAY_MS, 30, opts(100))
        .await
        .unwrap();
    assert!(next.is_some());
}

#[tokio::test]
async fn a_clock_far_in_the_future_deletes_nothing_when_runs_look_stale() {
    let (_dir, store) = open();
    let a = target(&store, "a").await;
    let b = target(&store, "b").await;
    for t in [&a, &b] {
        seed_run(&store, t.id, NOW_MS - 40 * DAY_MS).await;
        seed_run(&store, t.id, NOW_MS - 1000).await;
    }
    // No previous run recorded, but the newest run is years older than `now`
    // while targets are enabled.
    let future = NOW_MS + 3_000 * DAY_MS;
    assert_eq!(
        check_clock(&store, future).await.unwrap(),
        Some(Skip::NoRecentRuns {
            newest_run_ms: Some(NOW_MS - 1000)
        })
    );
    assert!(
        run_checked(&store, future, 30, opts(100))
            .await
            .unwrap()
            .is_none()
    );
    for t in [&a, &b] {
        assert_eq!(run_count(&store, t.id).await, 2);
    }

    // With every target disabled there is no scheduler to compare with: runs
    // are allowed (and still keep each target's newest run).
    for t in [&a, &b] {
        let mut row = t.row.clone();
        row.enabled = false;
        store.update_target(t.id, row).await.unwrap();
    }
    let report = run_checked(&store, future + DAY_MS, 30, opts(100))
        .await
        .unwrap();
    assert_eq!(report.unwrap().checks, 2);
    for t in [&a, &b] {
        assert_eq!(run_count(&store, t.id).await, 1);
    }
}

/// An enabled target that never ran yet counts as "no recent run".
#[tokio::test]
async fn enabled_target_without_runs_skips() {
    let (_dir, store) = open();
    target(&store, "a").await;
    assert_eq!(
        check_clock(&store, NOW_MS).await.unwrap(),
        Some(Skip::NoRecentRuns {
            newest_run_ms: None
        })
    );
}

#[tokio::test]
async fn kept_state_changes_of_deleted_targets_are_pruned() {
    let (_dir, store) = open();
    let a = target(&store, "a").await;
    let b = target(&store, "b").await;
    state_event(&store, NOW_MS - 90 * DAY_MS, a.id, SubjectKind::Ping).await;
    state_event(&store, NOW_MS - 90 * DAY_MS + 1, b.id, SubjectKind::Ping).await;
    store.delete_target(b.id).await.unwrap();

    let report = run_once(&store, NOW_MS, 30, opts(100)).await.unwrap();
    assert_eq!(report.events, 1);
    assert_eq!(event_times(&store).await, vec![NOW_MS - 90 * DAY_MS]);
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
