//! Deleting old history for the retention job (`crate::retention`).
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

/// Key in [`META`]: `now` of the last retention run (Unix ms).
const LAST_RETENTION_KEY: &str = "last_retention_now_ms";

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
