//! The dashboard's read path: everything the overview page needs in one go.

use redb::{ReadableDatabase, ReadableTable};

use super::checks::{RunEntry, last_run_of};
use super::codes::SubjectKind;
use super::schema::*;
use super::targets::{Target, subjects_of};
use super::{Store, StoreError};

/// One target with its current subject states and its most recent run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetOverview {
    pub target: Target,
    pub subjects: Vec<(SubjectKind, SubjectV1)>,
    /// `None` if the target was never checked.
    pub last_run: Option<RunEntry>,
}

impl Store {
    /// One target with its subjects and last run (one read transaction), or
    /// `None` if there is no such target. Same data as one entry of `overview`.
    pub async fn target_overview(&self, id: u32) -> Result<Option<TargetOverview>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let targets = txn.open_table(TARGETS_V1)?;
            let Some(row) = targets.get(id)?.map(|v| v.value()) else {
                return Ok(None);
            };
            let subjects = txn.open_table(SUBJECTS_V1)?;
            let checks = txn.open_table(CHECKS_V1)?;
            let probes = txn.open_table(PROBE_RESULTS_V1)?;
            Ok(Some(TargetOverview {
                target: Target { id, row },
                subjects: subjects_of(&subjects, id)?,
                last_run: last_run_of(&checks, &probes, id)?,
            }))
        })
        .await
    }

    /// Every target (ordered by id) with its subjects and last run, read in ONE
    /// read transaction. Calling `list_targets`, `subjects` and `last_check` per
    /// target instead would be many transactions and could show a target's state
    /// from one moment next to another target's from a later one.
    pub async fn overview(&self) -> Result<Vec<TargetOverview>, StoreError> {
        self.run(|db| {
            let txn = db.begin_read()?;
            let targets = txn.open_table(TARGETS_V1)?;
            let subjects = txn.open_table(SUBJECTS_V1)?;
            let checks = txn.open_table(CHECKS_V1)?;
            let probes = txn.open_table(PROBE_RESULTS_V1)?;
            let mut out = Vec::new();
            for entry in targets.iter()? {
                let (id, row) = entry?;
                let id = id.value();
                out.push(TargetOverview {
                    target: Target {
                        id,
                        row: row.value(),
                    },
                    subjects: subjects_of(&subjects, id)?,
                    last_run: last_run_of(&checks, &probes, id)?,
                });
            }
            Ok(out)
        })
        .await
    }
}
