//! Deleting old history for the retention job (`crate::retention`), and the
//! compaction flag.
//!
//! Every `prune_*_batch` function is **one write transaction** that deletes at most
//! about `limit` rows and returns how many it removed. The caller repeats until it
//! returns zero. Because each batch commits on its own, a huge first prune never
//! holds one giant transaction, and the scheduler's `save_run` writes can run
//! between two batches.
//!
//! "Older than the cutoff" always means a time (or, for notifications, a
//! `created_ms`) strictly below `cutoff_ms`.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use redb::{ReadableDatabase, ReadableTable};

use super::codes::EventKind;
use super::schema::*;
use super::{Store, StoreError};

/// Key in [`META`]: set to 1 by the retention job after a large prune; `serve`
/// compacts the file at its next start and clears it (see [`Store::compact_if_requested`]).
const COMPACT_REQUESTED_KEY: &str = "compact_requested";

/// Key in [`META`]: `now` of the last retention run (Unix ms).
const LAST_RETENTION_KEY: &str = "last_retention_now_ms";
/// Key in [`META`]: failed or interrupted compaction attempts since the request.
const COMPACT_ATTEMPTS_KEY: &str = "compact_attempts";
/// After this many failed attempts the compaction request is dropped.
const MAX_COMPACT_ATTEMPTS: u64 = 3;

/// Rows removed by one [`Store::prune_runs_batch`] call.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RunsPruned {
    pub checks: u64,
    pub probes: u64,
}

impl RunsPruned {
    pub fn rows(self) -> u64 {
        self.checks + self.probes
    }
}

impl Store {
    /// Delete old check runs: each check row together with its probe results, in
    /// the same transaction, so a reader never sees a check without its probes.
    /// Stops once about `limit` rows (checks plus probes) are gone; a run is never
    /// split, so the count can exceed `limit` by a few probe rows.
    ///
    /// The tables are keyed `(target_id, time, ...)`, so a target's old rows are
    /// one contiguous run at the start of its key range. The loop hops from target
    /// to target instead of scanning the whole table.
    ///
    /// **A target's newest run is never deleted**, however old: there is always
    /// at least one run per target left. That also means a wrong (far future)
    /// clock cannot empty the history completely, and a disabled target keeps its
    /// last result.
    pub async fn prune_runs_batch(
        &self,
        cutoff_ms: i64,
        limit: usize,
    ) -> Result<RunsPruned, StoreError> {
        self.run(move |db| {
            let txn = db.begin_write()?;
            let mut done = RunsPruned::default();
            {
                let mut checks = txn.open_table(CHECKS_V1)?;
                let mut probes = txn.open_table(PROBE_RESULTS_V1)?;
                let mut next_target = 0u32;
                loop {
                    // The first check of the first target at or after `next_target`.
                    let first = checks
                        .range(
                            CheckKeyV1 {
                                target_id: next_target,
                                started_ms: i64::MIN,
                            }..,
                        )?
                        .next()
                        .transpose()?
                        .map(|(key, _)| key.value());
                    let Some(first) = first else { break };
                    let target_id = first.target_id;
                    // Rows strictly before this time may go: older than the cutoff
                    // and older than the target's newest run.
                    let newest = checks
                        .range(
                            CheckKeyV1 {
                                target_id,
                                started_ms: i64::MIN,
                            }..=CheckKeyV1 {
                                target_id,
                                started_ms: i64::MAX,
                            },
                        )?
                        .next_back()
                        .transpose()?
                        .map_or(i64::MIN, |(key, _)| key.value().started_ms);
                    let cutoff_ms = cutoff_ms.min(newest);
                    if first.started_ms < cutoff_ms {
                        let budget = limit.saturating_sub(done.rows() as usize).max(1);
                        let old: Range<CheckKeyV1> = CheckKeyV1 {
                            target_id,
                            started_ms: i64::MIN,
                        }..CheckKeyV1 {
                            target_id,
                            started_ms: cutoff_ms,
                        };
                        let keys = checks
                            .range(old)?
                            .take(budget)
                            .map(|item| item.map(|(key, _)| key.value()))
                            .collect::<Result<Vec<_>, _>>()?;
                        for key in keys {
                            if done.rows() as usize >= limit {
                                break;
                            }
                            let probe_keys = probes
                                .range(super::checks::probe_range(
                                    target_id,
                                    key.started_ms,
                                    key.started_ms,
                                ))?
                                .map(|item| item.map(|(k, _)| k.value()))
                                .collect::<Result<Vec<_>, _>>()?;
                            for probe_key in probe_keys {
                                probes.remove(probe_key)?;
                                done.probes += 1;
                            }
                            checks.remove(key)?;
                            done.checks += 1;
                        }
                        if done.rows() as usize >= limit {
                            break;
                        }
                    }
                    let Some(next) = target_id.checked_add(1) else {
                        break;
                    };
                    next_target = next;
                }
            }
            txn.commit()?;
            Ok(done)
        })
        .await
    }

    /// The events that must survive pruning at `cutoff_ms`: for every subject
    /// `(target, kind)`, the **latest state-change event older than the cutoff**.
    ///
    /// The timeline of a range that starts at the cutoff needs the state the
    /// subject was in at that moment, and that is what this event says. (If a
    /// subject has no state change older than the cutoff, nothing needs keeping
    /// for it.) A single read transaction scanning only the old part of the log.
    ///
    /// Subjects of targets that no longer exist are not kept: nothing can show
    /// their timeline any more.
    pub async fn events_to_keep(&self, cutoff_ms: i64) -> Result<BTreeSet<EventKeyV1>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(EVENTS_V1)?;
            let targets = txn.open_table(TARGETS_V1)?;
            let mut latest: BTreeMap<(u32, u8), EventKeyV1> = BTreeMap::new();
            for item in table.range(events_before(cutoff_ms))? {
                let (key, row) = item?;
                let row = row.value();
                if let (Some(target), Some(subject), true) = (
                    row.target_id,
                    row.subject,
                    row.kind == EventKind::StateChange.code(),
                ) {
                    if targets.get(target)?.is_none() {
                        continue;
                    }
                    // Ascending order: a later event overwrites an earlier one.
                    latest.insert((target, subject), key.value());
                }
            }
            Ok(latest.into_values().collect())
        })
        .await
    }

    /// Delete up to `limit` events older than the cutoff, except those in `keep`
    /// (from [`Store::events_to_keep`]).
    pub async fn prune_events_batch(
        &self,
        cutoff_ms: i64,
        keep: BTreeSet<EventKeyV1>,
        limit: usize,
    ) -> Result<u64, StoreError> {
        self.run(move |db| {
            let txn = db.begin_write()?;
            let removed = {
                let mut table = txn.open_table(EVENTS_V1)?;
                let mut doomed = Vec::new();
                for item in table.range(events_before(cutoff_ms))? {
                    if doomed.len() >= limit {
                        break;
                    }
                    let key = item?.0.value();
                    if !keep.contains(&key) {
                        doomed.push(key);
                    }
                }
                for key in &doomed {
                    table.remove(*key)?;
                }
                doomed.len() as u64
            };
            txn.commit()?;
            Ok(removed)
        })
        .await
    }

    /// Delete up to `limit` notifications that are created before the cutoff and
    /// **no longer open** (no channel `Pending`). Open ones are the delivery queue
    /// and stay whatever their age.
    pub async fn prune_notifications_batch(
        &self,
        cutoff_ms: i64,
        limit: usize,
    ) -> Result<u64, StoreError> {
        self.run(move |db| {
            let txn = db.begin_write()?;
            let removed = {
                let mut table = txn.open_table(NOTIFICATIONS_V1)?;
                let mut doomed = Vec::new();
                for item in table.iter()? {
                    if doomed.len() >= limit {
                        break;
                    }
                    let (id, row) = item?;
                    let row = row.value();
                    if row.created_ms < cutoff_ms && !row.is_open() {
                        doomed.push(id.value());
                    }
                }
                for id in &doomed {
                    table.remove(*id)?;
                }
                doomed.len() as u64
            };
            txn.commit()?;
            Ok(removed)
        })
        .await
    }

    /// `now` of the last retention run (Unix ms), for the clock guard in
    /// `crate::retention`. `None` if it never ran.
    pub async fn last_retention_ms(&self) -> Result<Option<i64>, StoreError> {
        self.run(|db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(META)?;
            Ok(table
                .get(LAST_RETENTION_KEY)?
                .map(|v| i64::try_from(v.value()).unwrap_or(i64::MAX)))
        })
        .await
    }

    /// Remember `now_ms` as the time of the last retention run.
    pub async fn set_last_retention_ms(&self, now_ms: i64) -> Result<(), StoreError> {
        self.run(move |db| {
            let txn = db.begin_write()?;
            txn.open_table(META)?
                .insert(LAST_RETENTION_KEY, u64::try_from(now_ms).unwrap_or(0))?;
            txn.commit()?;
            Ok(())
        })
        .await
    }

    /// Start time of the newest check of any target.
    pub async fn newest_check_ms(&self) -> Result<Option<i64>, StoreError> {
        let mut newest = None;
        for target in self.list_targets().await? {
            if let Some(check) = self.last_check(target.id).await? {
                newest = newest.max(Some(check.started_ms));
            }
        }
        Ok(newest)
    }

    /// Ask for the file to be compacted the next time `serve` starts.
    pub async fn request_compaction(&self) -> Result<(), StoreError> {
        self.run(|db| {
            let txn = db.begin_write()?;
            txn.open_table(META)?.insert(COMPACT_REQUESTED_KEY, 1)?;
            txn.commit()?;
            Ok(())
        })
        .await
    }

    /// Whether [`Store::request_compaction`] was called since the last compaction.
    /// Tests only; startup uses [`Store::compact_if_requested`].
    #[cfg(test)]
    pub async fn compaction_requested(&self) -> Result<bool, StoreError> {
        self.run(|db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(META)?;
            Ok(table
                .get(COMPACT_REQUESTED_KEY)?
                .is_some_and(|v| v.value() != 0))
        })
        .await
    }

    /// Compact the file if the retention job asked for it. **Blocking**, and takes
    /// `&mut self`: redb can only compact with exclusive access to the `Database`,
    /// and a `Store` clone shares it through an `Arc`. So this works only while
    /// this is the sole handle, i.e. right after [`Store::open`] at startup before
    /// anything cloned the store. Returns `Ok(Some((bytes_before, bytes_after)))`
    /// if it compacted, `Ok(None)` if there was nothing to do or the store is
    /// shared (then the request stays for the next start).
    ///
    /// A failing compaction must not keep the service from starting, and must not
    /// be retried at every start forever: each attempt is counted in [`META`]
    /// before it begins, and after [`MAX_COMPACT_ATTEMPTS`] failed attempts the
    /// request is dropped with a warning. The caller logs an `Err` and carries on
    /// with the opened store.
    ///
    /// redb compaction is crash-consistent: if the process is killed in the middle,
    /// the file is merely repaired at the next open (the attempt counter then
    /// limits how often it is retried).
    pub fn compact_if_requested(&mut self) -> Result<Option<(u64, u64)>, StoreError> {
        self.compact_with(|db| db.compact(redb::CompactionMode::default()).map(|_| ()))
    }

    /// [`Store::compact_if_requested`] with the compaction itself injectable, so a
    /// test can make it fail.
    fn compact_with(
        &mut self,
        compact: impl FnOnce(&mut redb::Database) -> Result<(), redb::CompactionError>,
    ) -> Result<Option<(u64, u64)>, StoreError> {
        let (requested, attempts) = {
            let txn = self.db.begin_read()?;
            let table = txn.open_table(META)?;
            let flag = table
                .get(COMPACT_REQUESTED_KEY)?
                .is_some_and(|v| v.value() != 0);
            let attempts = table.get(COMPACT_ATTEMPTS_KEY)?.map_or(0, |v| v.value());
            (flag, attempts)
        };
        if !requested {
            return Ok(None);
        }
        let Some(db) = std::sync::Arc::get_mut(&mut self.db) else {
            return Ok(None);
        };
        if attempts >= MAX_COMPACT_ATTEMPTS {
            tracing::warn!(
                attempts,
                "giving up on database compaction after repeated failures"
            );
            let txn = db.begin_write()?;
            {
                let mut meta = txn.open_table(META)?;
                meta.remove(COMPACT_REQUESTED_KEY)?;
                meta.remove(COMPACT_ATTEMPTS_KEY)?;
            }
            txn.commit()?;
            return Ok(None);
        }
        // Count the attempt first, so a crash or kill during compaction also counts.
        let txn = db.begin_write()?;
        txn.open_table(META)?
            .insert(COMPACT_ATTEMPTS_KEY, attempts + 1)?;
        txn.commit()?;

        let size = |path: &std::path::Path| std::fs::metadata(path).map_or(0, |m| m.len());
        let before = size(&self.path);
        // Compaction needs no open transactions; `get_mut` proved there are no
        // other handles, and we hold none.
        compact(db).map_err(redb::Error::from)?;
        let txn = db.begin_write()?;
        {
            let mut meta = txn.open_table(META)?;
            meta.remove(COMPACT_REQUESTED_KEY)?;
            meta.remove(COMPACT_ATTEMPTS_KEY)?;
        }
        txn.commit()?;
        Ok(Some((before, size(&self.path))))
    }
}

/// Event keys with `time_ms < cutoff_ms`.
fn events_before(cutoff_ms: i64) -> Range<EventKeyV1> {
    EventKeyV1 {
        time_ms: i64::MIN,
        seq: 0,
    }..EventKeyV1 {
        time_ms: cutoff_ms,
        seq: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failing(_: &mut redb::Database) -> Result<(), redb::CompactionError> {
        Err(redb::CompactionError::PersistentSavepointExists)
    }

    #[tokio::test]
    async fn failed_compactions_are_counted_then_given_up() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("pingwin.redb")).unwrap();
        store.request_compaction().await.unwrap();

        // Three failures: each is an error, the request stays.
        for _ in 0..3 {
            assert!(store.compact_with(failing).is_err());
            assert!(store.compaction_requested().await.unwrap());
        }
        // The fourth start gives up: no error, flag cleared, closure not even called.
        let result = store.compact_with(|_| panic!("must not be attempted"));
        assert_eq!(result.unwrap(), None);
        assert!(!store.compaction_requested().await.unwrap());
        // And the store still works.
        store.set_setting("k", "v").await.unwrap();
    }

    #[tokio::test]
    async fn successful_compaction_resets_the_attempt_counter() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("pingwin.redb")).unwrap();
        store.request_compaction().await.unwrap();
        assert!(store.compact_with(failing).is_err());
        assert!(store.compact_if_requested().unwrap().is_some());
        // A later request starts counting from zero again.
        store.request_compaction().await.unwrap();
        for _ in 0..3 {
            assert!(store.compact_with(failing).is_err());
        }
    }
}
