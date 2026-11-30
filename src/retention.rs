//! The daily retention job (SOW §4.7): delete history older than `retention_days`.
//!
//! # What is deleted
//! Everything strictly older than `now - retention_days`:
//! - **checks and probe results** (a check goes together with its probe results),
//! - **notifications** that are no longer open (every channel delivered, failed,
//!   discarded or not used),
//! - **events**, except the latest state change of each subject older than the
//!   cutoff. The SOW does not list events, but they would grow forever. The
//!   timeline of a range starting at the cutoff needs to know what state each
//!   subject was in at that moment, and that single event says so, so it stays.
//!
//! A target's **newest run is never deleted**, however old (see
//! `Store::prune_runs_batch`): every target keeps at least one run. A disabled
//! target thus keeps its last result.
//!
//! Never deleted: targets, current subject states, and notifications that are still
//! waiting for delivery (some channel `Pending`), whatever their age.
//!
//! # Wall-clock guard
//! If the system clock jumps far ahead, "older than `retention_days`" would match
//! all of the history. [`run_checked`], which the daily job uses, therefore skips
//! a run (with a warning) when
//! - `now` is more than [`MAX_CLOCK_JUMP`] (7 days) past the previous retention
//!   run (`last_retention_now_ms` in `meta`), or
//! - at least one target is enabled but the newest stored run is older than
//!   [`MAX_RUN_AGE`] (2 days) before `now`: the scheduler writes runs all the
//!   time, so either it is not running or the clock is wrong.
//!
//! A skipped run still records its `now`, so after a long legitimate downtime the
//! next daily run goes through (a clock that stays wrong is stopped by the second
//! rule while the newest run is stale, and by the "newest run per target stays"
//! rule in any case).
//!
//! # Batches
//! Rows go in batches of [`BATCH_ROWS`], each batch in its own write transaction
//! (see `store::prune`). A huge first prune is therefore many short transactions
//! with a short pause between them, and the scheduler's writes interleave.
//!
//! # Compaction
//! redb reuses freed pages but never shrinks the file, and `Database::compact`
//! needs `&mut Database`, while every `Store` clone shares the database through an
//! `Arc`. Compacting while the scheduler, notifier and web server hold clones is
//! not possible. So the job only **requests** compaction (a flag in the `meta`
//! table) when a run deleted at least [`COMPACT_THRESHOLD`] rows, and `serve`
//! compacts at its next start, when it is the only handle (see
//! `Store::compact_if_requested`). The file stops growing right after the first
//! prune because the freed pages are reused; it shrinks at the next restart.
//!
//! # Time
//! The clock is injected ([`Clock`]) and delays use `tokio::time`, so tests run on
//! virtual time.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::scheduler::Clock;
use crate::store::{Store, StoreError};

/// Rows deleted per write transaction.
pub const BATCH_ROWS: usize = 10_000;
/// Pause between two batches, so the scheduler's writes get the write lock.
pub const BATCH_PAUSE: Duration = Duration::from_millis(50);
/// First run this long after startup (let the scheduler's startup work finish).
pub const FIRST_RUN_DELAY: Duration = Duration::from_secs(60);
/// Time between runs.
pub const RUN_PERIOD: Duration = Duration::from_secs(24 * 60 * 60);
/// A run that deleted at least this many rows asks for compaction at next start.
pub const COMPACT_THRESHOLD: u64 = 10_000;

/// A run is skipped if `now` is more than this past the previous run.
pub const MAX_CLOCK_JUMP: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// A run is skipped if targets are enabled and the newest run is older than this.
pub const MAX_RUN_AGE: Duration = Duration::from_secs(2 * 24 * 60 * 60);

const MS_PER_DAY: i64 = 24 * 60 * 60 * 1000;

/// Tunables, replaceable in tests.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub batch_rows: usize,
    pub batch_pause: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            batch_rows: BATCH_ROWS,
            batch_pause: BATCH_PAUSE,
        }
    }
}

/// What one run deleted.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub checks: u64,
    pub probe_results: u64,
    pub events: u64,
    pub notifications: u64,
    /// Write transactions used.
    pub batches: u64,
}

impl Report {
    pub fn total(&self) -> u64 {
        self.checks + self.probe_results + self.events + self.notifications
    }
}

/// Delete everything older than `retention_days` before `now_ms`. Returns what was
/// deleted. Running it again right away deletes nothing.
pub async fn run_once(
    store: &Store,
    now_ms: i64,
    retention_days: u32,
    options: Options,
) -> Result<Report, StoreError> {
    let cutoff_ms = now_ms.saturating_sub(i64::from(retention_days).saturating_mul(MS_PER_DAY));
    let limit = options.batch_rows.max(1);
    let mut report = Report::default();

    loop {
        let done = store.prune_runs_batch(cutoff_ms, limit).await?;
        if done.rows() == 0 {
            break;
        }
        report.checks += done.checks;
        report.probe_results += done.probes;
        report.batches += 1;
        tokio::time::sleep(options.batch_pause).await;
    }

    let keep = store.events_to_keep(cutoff_ms).await?;
    loop {
        let n = store
            .prune_events_batch(cutoff_ms, keep.clone(), limit)
            .await?;
        if n == 0 {
            break;
        }
        report.events += n;
        report.batches += 1;
        tokio::time::sleep(options.batch_pause).await;
    }

    loop {
        let n = store.prune_notifications_batch(cutoff_ms, limit).await?;
        if n == 0 {
            break;
        }
        report.notifications += n;
        report.batches += 1;
        tokio::time::sleep(options.batch_pause).await;
    }

    if report.total() >= COMPACT_THRESHOLD {
        store.request_compaction().await?;
    }
    Ok(report)
}

/// Why a run is skipped, see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// `now` is far past the previous run (or the clock was set forward).
    ClockJumped { last_run_ms: i64 },
    /// A target is enabled but there is no run from the last [`MAX_RUN_AGE`].
    NoRecentRuns { newest_run_ms: Option<i64> },
}

/// Check the clock guard for `now_ms`.
pub async fn check_clock(store: &Store, now_ms: i64) -> Result<Option<Skip>, StoreError> {
    if let Some(last_run_ms) = store.last_retention_ms().await?
        && now_ms.saturating_sub(last_run_ms) > duration_ms(MAX_CLOCK_JUMP)
    {
        return Ok(Some(Skip::ClockJumped { last_run_ms }));
    }
    let any_enabled = store.list_targets().await?.iter().any(|t| t.row.enabled);
    if any_enabled {
        let newest_run_ms = store.newest_check_ms().await?;
        if newest_run_ms.is_none_or(|ms| ms < now_ms.saturating_sub(duration_ms(MAX_RUN_AGE))) {
            return Ok(Some(Skip::NoRecentRuns { newest_run_ms }));
        }
    }
    Ok(None)
}

fn duration_ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// [`run_once`] behind the clock guard. `Ok(None)` means the run was skipped (a
/// warning is logged). Either way `now_ms` is remembered as the last run time.
pub async fn run_checked(
    store: &Store,
    now_ms: i64,
    retention_days: u32,
    options: Options,
) -> Result<Option<Report>, StoreError> {
    let report = match check_clock(store, now_ms).await? {
        Some(skip) => {
            tracing::warn!(
                ?skip,
                now_ms,
                "retention: system clock looks wrong, skipping this run"
            );
            None
        }
        None => Some(run_once(store, now_ms, retention_days, options).await?),
    };
    store.set_last_retention_ms(now_ms).await?;
    Ok(report)
}

/// The running background task. Stop it with [`RetentionTask::shutdown`].
pub struct RetentionTask {
    stop: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

impl RetentionTask {
    /// Stop the task. A batch that is being written still commits (it is one
    /// atomic transaction), then the task ends.
    pub async fn shutdown(self) {
        // An error only means the task already ended.
        let _ = self.stop.send(true);
        if let Err(e) = self.handle.await {
            tracing::warn!(error = %e, "retention task ended abnormally");
        }
    }
}

/// Start the job: first run after `first_delay`, then every `period`. The
/// retention setting is read again before each run, so a change in the settings
/// applies without a restart.
pub fn spawn(
    store: Store,
    clock: Arc<dyn Clock>,
    first_delay: Duration,
    period: Duration,
    options: Options,
) -> RetentionTask {
    let (stop, mut stop_rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        let mut delay = first_delay;
        loop {
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                _ = stop_rx.changed() => return,
            }
            tokio::select! {
                () = run_logged(&store, clock.now_ms(), options) => {}
                _ = stop_rx.changed() => return,
            }
            delay = period;
        }
    });
    RetentionTask { stop, handle }
}

/// One run with its outcome logged; errors are logged, never fatal (the next run
/// is a day away, and nothing depends on this one).
async fn run_logged(store: &Store, now_ms: i64, options: Options) {
    let settings = match store.load_settings().await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "retention: cannot read settings, skipping this run");
            return;
        }
    };
    if settings.retention_days_ignored {
        let value = store.get_setting("retention_days").await.ok().flatten();
        tracing::warn!(
            value = ?value,
            used = settings.retention_days,
            "retention_days is not a number from 1 to 3650, using the default"
        );
    }
    match run_checked(store, now_ms, settings.retention_days, options).await {
        Ok(None) => {}
        Ok(Some(report)) => tracing::info!(
            retention_days = settings.retention_days,
            checks = report.checks,
            probe_results = report.probe_results,
            events = report.events,
            notifications = report.notifications,
            batches = report.batches,
            compaction_requested = report.total() >= COMPACT_THRESHOLD,
            "retention run finished"
        ),
        Err(e) => tracing::warn!(error = %e, "retention run failed"),
    }
}

#[cfg(test)]
mod tests;
