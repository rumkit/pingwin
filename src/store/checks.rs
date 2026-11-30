//! Check runs: the check row, its probe results, the subject states and the events
//! of one run are written together, and read back by time range.

use std::ops::RangeInclusive;

use redb::{ReadableDatabase, ReadableTable};

use super::codes::{SubjectKind, Trigger};
use super::events::{NewEvent, insert_event};
use super::schema::*;
use super::{Store, StoreError};

/// Everything one check run leaves behind. [`Store::save_run`] writes all of it in
/// ONE write transaction: after a crash you see either the whole run or none of it,
/// never a check row without its subject states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRecord {
    pub target_id: u32,
    pub started_ms: i64,
    pub finished_ms: i64,
    pub trigger: Trigger,
    pub probes: Vec<(SubjectKind, ProbeResultV1)>,
    /// New state of the subjects that were part of this run.
    pub subjects: Vec<(SubjectKind, SubjectV1)>,
    /// Subjects to delete (a service that was disabled).
    pub remove_subjects: Vec<SubjectKind>,
    pub events: Vec<NewEvent>,
}

/// A stored check row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckEntry {
    pub started_ms: i64,
    pub trigger: Trigger,
    pub finished_ms: i64,
}

/// A stored probe result row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeEntry {
    pub started_ms: i64,
    pub kind: SubjectKind,
    pub row: ProbeResultV1,
}

pub(super) fn check_range(target_id: u32, from_ms: i64, to_ms: i64) -> RangeInclusive<CheckKeyV1> {
    CheckKeyV1 {
        target_id,
        started_ms: from_ms,
    }..=CheckKeyV1 {
        target_id,
        started_ms: to_ms,
    }
}

pub(super) fn probe_range(target_id: u32, from_ms: i64, to_ms: i64) -> RangeInclusive<ProbeKeyV1> {
    ProbeKeyV1 {
        target_id,
        started_ms: from_ms,
        kind: u8::MIN,
    }..=ProbeKeyV1 {
        target_id,
        started_ms: to_ms,
        kind: u8::MAX,
    }
}

fn check_entry(key: CheckKeyV1, row: CheckV1) -> CheckEntry {
    CheckEntry {
        started_ms: key.started_ms,
        trigger: Trigger::from_code(row.trigger),
        finished_ms: row.finished_ms,
    }
}

impl Store {
    /// Write one check run atomically (see [`RunRecord`]).
    ///
    /// Returns `Ok(false)` and writes nothing if the target no longer exists. The
    /// check happens inside the same transaction, so a target deleted while its
    /// check was running cannot get orphaned rows.
    pub async fn save_run(&self, run: RunRecord) -> Result<bool, StoreError> {
        self.run(move |db| {
            let txn = db.begin_write()?;
            let target_id = run.target_id;
            if txn.open_table(TARGETS_V1)?.get(target_id)?.is_none() {
                return Ok(false);
            }
            txn.open_table(CHECKS_V1)?.insert(
                CheckKeyV1 {
                    target_id,
                    started_ms: run.started_ms,
                },
                &CheckV1 {
                    trigger: run.trigger.code(),
                    finished_ms: run.finished_ms,
                },
            )?;
            {
                let mut probes = txn.open_table(PROBE_RESULTS_V1)?;
                for (kind, row) in &run.probes {
                    let key = ProbeKeyV1 {
                        target_id,
                        started_ms: run.started_ms,
                        kind: kind.code(),
                    };
                    probes.insert(key, row)?;
                }
            }
            {
                let mut subjects = txn.open_table(SUBJECTS_V1)?;
                for (kind, row) in &run.subjects {
                    let key = SubjectKeyV1 {
                        target_id,
                        kind: kind.code(),
                    };
                    subjects.insert(key, row)?;
                }
                for kind in &run.remove_subjects {
                    let key = SubjectKeyV1 {
                        target_id,
                        kind: kind.code(),
                    };
                    subjects.remove(key)?;
                }
            }
            {
                let mut events = txn.open_table(EVENTS_V1)?;
                for event in &run.events {
                    insert_event(&mut events, event)?;
                }
            }
            txn.commit()?;
            Ok(true)
        })
        .await
    }

    /// The most recent check of a target: one reverse read at the end of the
    /// target's key range.
    pub async fn last_check(&self, target_id: u32) -> Result<Option<CheckEntry>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(CHECKS_V1)?;
            let last = table
                .range(check_range(target_id, i64::MIN, i64::MAX))?
                .next_back()
                .transpose()?;
            Ok(last.map(|(key, row)| check_entry(key.value(), row.value())))
        })
        .await
    }

    /// Checks of a target with `from_ms <= started <= to_ms`, **newest first**, at
    /// most `limit`.
    pub async fn checks_between(
        &self,
        target_id: u32,
        from_ms: i64,
        to_ms: i64,
        limit: usize,
    ) -> Result<Vec<CheckEntry>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(CHECKS_V1)?;
            let mut out = Vec::new();
            for entry in table
                .range(check_range(target_id, from_ms, to_ms))?
                .rev()
                .take(limit)
            {
                let (key, row) = entry?;
                out.push(check_entry(key.value(), row.value()));
            }
            Ok(out)
        })
        .await
    }

    /// Probe results of a target with `from_ms <= started <= to_ms`, **newest
    /// first** (ties by subject kind, descending), at most `limit` rows.
    pub async fn probe_results_between(
        &self,
        target_id: u32,
        from_ms: i64,
        to_ms: i64,
        limit: usize,
    ) -> Result<Vec<ProbeEntry>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(PROBE_RESULTS_V1)?;
            let mut out = Vec::new();
            for entry in table
                .range(probe_range(target_id, from_ms, to_ms))?
                .rev()
                .take(limit)
            {
                let (key, row) = entry?;
                let key = key.value();
                out.push(ProbeEntry {
                    started_ms: key.started_ms,
                    kind: SubjectKind::from_code(key.kind),
                    row: row.value(),
                });
            }
            Ok(out)
        })
        .await
    }
}
