//! Check runs: the check row, its probe results, the subject states and the events
//! of one run are written together, and read back by time range.

use std::ops::RangeInclusive;

use redb::{ReadableDatabase, ReadableTable};

use super::codes::{ProbeOutcome, SubjectKind, Trigger};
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

/// One check run with its probe results.
pub type RunEntry = (CheckEntry, Vec<ProbeEntry>);

/// The probe results of the run that started at `started_ms`, ordered by subject
/// kind. Takes an open table so callers can read several tables in one
/// transaction.
pub(super) fn probes_of(
    table: &impl ReadableTable<ProbeKeyV1, ProbeResultV1>,
    target_id: u32,
    started_ms: i64,
) -> Result<Vec<ProbeEntry>, StoreError> {
    let mut out = Vec::new();
    for item in table.range(probe_range(target_id, started_ms, started_ms))? {
        let (key, row) = item?;
        let key = key.value();
        out.push(ProbeEntry {
            started_ms: key.started_ms,
            kind: SubjectKind::from_code(key.kind),
            row: row.value(),
        });
    }
    Ok(out)
}

/// The newest run of a target, from already open tables.
pub(super) fn last_run_of(
    checks: &impl ReadableTable<CheckKeyV1, CheckV1>,
    probes: &impl ReadableTable<ProbeKeyV1, ProbeResultV1>,
    target_id: u32,
) -> Result<Option<RunEntry>, StoreError> {
    let Some(last) = checks
        .range(check_range(target_id, i64::MIN, i64::MAX))?
        .next_back()
        .transpose()?
    else {
        return Ok(None);
    };
    let check = check_entry(last.0.value(), last.1.value());
    let results = probes_of(probes, target_id, check.started_ms)?;
    Ok(Some((check, results)))
}

pub(super) fn check_entry(key: CheckKeyV1, row: CheckV1) -> CheckEntry {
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
            // The key is (target, start time). Two runs of one target with the same
            // start millisecond (only possible after the wall clock jumped back)
            // overwrite each other: the later write wins and the earlier run's
            // check row (and the probe rows of the same kinds) are lost.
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
    #[allow(
        dead_code,
        reason = "used by the events and history pages (milestone 5) and tests"
    )]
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

    /// Runs of a target (a check plus its probe results) with
    /// `from_ms <= started <= to_ms`, **newest first**, at most `limit` **runs**
    /// (not probe rows). Probes of a run are ordered by subject kind.
    ///
    /// Everything is read in ONE read transaction, so the result is a consistent
    /// snapshot: a run saved meanwhile cannot show up as a check without probes.
    pub async fn runs_between(
        &self,
        target_id: u32,
        from_ms: i64,
        to_ms: i64,
        limit: usize,
    ) -> Result<Vec<RunEntry>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let checks = txn.open_table(CHECKS_V1)?;
            let probes = txn.open_table(PROBE_RESULTS_V1)?;
            let mut out = Vec::new();
            for item in checks
                .range(check_range(target_id, from_ms, to_ms))?
                .rev()
                .take(limit)
            {
                let (key, row) = item?;
                let check = check_entry(key.value(), row.value());
                let results = probes_of(&probes, target_id, check.started_ms)?;
                out.push((check, results));
            }
            Ok(out)
        })
        .await
    }

    /// The ping series of a target for charting: `(started_ms, rtt, lost_any)` for
    /// every run with `from_ms <= started <= to_ms` that has a decided ping probe,
    /// **oldest first**, at most the newest `limit` runs.
    ///
    /// - `rtt` is the ping RTT of a successful probe, `None` for a failed one.
    /// - `lost_any` is true when the probe failed or any single reply of its burst
    ///   was lost.
    ///
    /// Unlike [`Store::runs_between`] this keeps three small fields per run instead
    /// of whole check and probe rows, so a year of 5-minute checks (~105 000 runs)
    /// stays a couple of megabytes. One read transaction, one range scan over the
    /// probe table (keys are `(target, time, kind)`, so a target's probes of any
    /// kind in a time range are contiguous).
    pub async fn ping_series(
        &self,
        target_id: u32,
        from_ms: i64,
        to_ms: i64,
        limit: usize,
    ) -> Result<Vec<(i64, Option<u16>, bool)>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let probes = txn.open_table(PROBE_RESULTS_V1)?;
            let mut out = Vec::new();
            for item in probes.range(probe_range(target_id, from_ms, to_ms))?.rev() {
                if out.len() >= limit {
                    break;
                }
                let (key, row) = item?;
                let key = key.value();
                if SubjectKind::from_code(key.kind) != SubjectKind::Ping {
                    continue;
                }
                let row = row.value();
                match ProbeOutcome::from_code(row.outcome) {
                    ProbeOutcome::Success => {
                        if let Some(rtt) = row.rtt_ms {
                            let partial = row.ping_rtts_ms.iter().any(Option::is_none);
                            out.push((key.started_ms, Some(rtt), partial));
                        }
                    }
                    ProbeOutcome::Failure => out.push((key.started_ms, None, true)),
                    _ => {}
                }
            }
            out.reverse();
            Ok(out)
        })
        .await
    }

    /// The most recent run of a target with its probe results (`None` if it was
    /// never checked). One read transaction.
    #[allow(dead_code, reason = "used by the dashboard (milestone 5)")]
    pub async fn last_run(&self, target_id: u32) -> Result<Option<RunEntry>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let checks = txn.open_table(CHECKS_V1)?;
            let probes = txn.open_table(PROBE_RESULTS_V1)?;
            last_run_of(&checks, &probes, target_id)
        })
        .await
    }
}
