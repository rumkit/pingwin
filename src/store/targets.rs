//! Targets: create, read, update and delete, plus the per-target subject rows.

use std::ops::RangeInclusive;
use std::time::Duration;

use redb::{ReadableDatabase, ReadableTable};

use super::codes::SubjectKind;
use super::schema::*;
use super::{Store, StoreError};

/// Shortest and longest allowed check interval (SOW §4.1).
pub const MIN_INTERVAL: Duration = Duration::from_secs(5 * 60);
pub const MAX_INTERVAL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Key in the `meta` table: the id the next created target gets. A counter
/// instead of "highest id + 1" so that ids of deleted targets are never reused
/// (old events still mention them).
const NEXT_TARGET_ID_KEY: &str = "next_target_id";

/// A stored target: its id and its configuration row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub id: u32,
    pub row: TargetV1,
}

/// Check a target row before it is stored. The dashboard and the CLI show the
/// message to the user as it is.
///
/// Returns the row to store: name and host are **trimmed**, so "web" and " web"
/// are the same name (and a host pasted with a trailing space still resolves).
fn validate(mut row: TargetV1) -> Result<TargetV1, StoreError> {
    let bad = |msg: &str| Err(StoreError::InvalidTarget(msg.to_owned()));
    row.name = row.name.trim().to_owned();
    row.host = row.host.trim().to_owned();
    if row.name.is_empty() {
        return bad("the name must not be empty");
    }
    if row.host.is_empty() {
        return bad("the host must not be empty");
    }
    let interval = Duration::from_secs(u64::from(row.interval_secs));
    if !(MIN_INTERVAL..=MAX_INTERVAL).contains(&interval) {
        return bad("the interval must be between 5 minutes and 7 days");
    }
    Ok(row)
}

/// Is `name` already used by a target other than `except_id`? Names are compared
/// case-insensitively, so "Web" and "web" cannot both exist.
fn name_taken(
    table: &impl ReadableTable<u32, TargetV1>,
    name: &str,
    except_id: Option<u32>,
) -> Result<bool, StoreError> {
    let wanted = name.to_lowercase();
    for entry in table.iter()? {
        let (id, row) = entry?;
        if Some(id.value()) != except_id && row.value().name.to_lowercase() == wanted {
            return Ok(true);
        }
    }
    Ok(false)
}

/// All subject keys of one target.
pub(super) fn subject_range(target_id: u32) -> RangeInclusive<SubjectKeyV1> {
    SubjectKeyV1 {
        target_id,
        kind: u8::MIN,
    }..=SubjectKeyV1 {
        target_id,
        kind: u8::MAX,
    }
}

/// The subjects of one target from an open table (unknown kinds skipped), so
/// that several tables can be read in one transaction.
pub(super) fn subjects_of(
    table: &impl ReadableTable<SubjectKeyV1, SubjectV1>,
    target_id: u32,
) -> Result<Vec<(SubjectKind, SubjectV1)>, StoreError> {
    let mut out = Vec::new();
    for entry in table.range(subject_range(target_id))? {
        let (key, row) = entry?;
        let kind = SubjectKind::from_code(key.value().kind);
        if !matches!(kind, SubjectKind::Unknown(_)) {
            out.push((kind, row.value()));
        }
    }
    Ok(out)
}

impl Store {
    /// Create a target and return it with its new id. The name must be unique.
    pub async fn create_target(&self, row: TargetV1) -> Result<Target, StoreError> {
        let row = validate(row)?;
        self.run(move |db| {
            let txn = db.begin_write()?;
            let id = {
                let mut targets = txn.open_table(TARGETS_V1)?;
                if name_taken(&targets, &row.name, None)? {
                    return Err(StoreError::NameTaken(row.name));
                }
                let mut meta = txn.open_table(META)?;
                let next = meta
                    .get(NEXT_TARGET_ID_KEY)?
                    .map(|v| v.value())
                    .unwrap_or(1);
                let id = u32::try_from(next).map_err(|_| {
                    StoreError::InvalidTarget("too many targets were ever created".into())
                })?;
                meta.insert(NEXT_TARGET_ID_KEY, next + 1)?;
                targets.insert(id, &row)?;
                id
            };
            txn.commit()?;
            Ok(Target { id, row })
        })
        .await
    }

    pub async fn get_target(&self, id: u32) -> Result<Option<Target>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let targets = txn.open_table(TARGETS_V1)?;
            Ok(targets.get(id)?.map(|v| Target { id, row: v.value() }))
        })
        .await
    }

    /// Look a target up by name (case-insensitive).
    pub async fn get_target_by_name(&self, name: &str) -> Result<Option<Target>, StoreError> {
        let wanted = name.trim().to_lowercase();
        let all = self.list_targets().await?;
        Ok(all
            .into_iter()
            .find(|t| t.row.name.to_lowercase() == wanted))
    }

    /// All targets, ordered by id.
    pub async fn list_targets(&self) -> Result<Vec<Target>, StoreError> {
        self.run(|db| {
            let txn = db.begin_read()?;
            let targets = txn.open_table(TARGETS_V1)?;
            let mut out = Vec::new();
            for entry in targets.iter()? {
                let (id, row) = entry?;
                out.push(Target {
                    id: id.value(),
                    row: row.value(),
                });
            }
            Ok(out)
        })
        .await
    }

    #[allow(dead_code, reason = "used by the target edit form (milestone 6)")]
    /// Replace a target's configuration. `Ok(false)` if there is no such target.
    pub async fn update_target(&self, id: u32, row: TargetV1) -> Result<bool, StoreError> {
        let row = validate(row)?;
        self.run(move |db| {
            let txn = db.begin_write()?;
            {
                let mut targets = txn.open_table(TARGETS_V1)?;
                if targets.get(id)?.is_none() {
                    return Ok(false);
                }
                if name_taken(&targets, &row.name, Some(id))? {
                    return Err(StoreError::NameTaken(row.name));
                }
                targets.insert(id, &row)?;
            }
            txn.commit()?;
            Ok(true)
        })
        .await
    }

    /// Delete a target together with its subjects, checks and probe results, in
    /// one transaction. Events stay (they are a log). `Ok(false)` if there is no
    /// such target.
    pub async fn delete_target(&self, id: u32) -> Result<bool, StoreError> {
        self.run(move |db| {
            let txn = db.begin_write()?;
            let existed = txn.open_table(TARGETS_V1)?.remove(id)?.is_some();
            if existed {
                // Keys start with the target id, so each table's rows for this
                // target form one contiguous range. Collect the keys first
                // (a range borrows the table), then remove them.
                let mut subjects = txn.open_table(SUBJECTS_V1)?;
                let keys = subjects
                    .range(subject_range(id))?
                    .map(|e| e.map(|(k, _)| k.value()))
                    .collect::<Result<Vec<_>, _>>()?;
                for key in keys {
                    subjects.remove(key)?;
                }

                let mut checks = txn.open_table(CHECKS_V1)?;
                let keys = checks
                    .range(super::checks::check_range(id, i64::MIN, i64::MAX))?
                    .map(|e| e.map(|(k, _)| k.value()))
                    .collect::<Result<Vec<_>, _>>()?;
                for key in keys {
                    checks.remove(key)?;
                }

                let mut probes = txn.open_table(PROBE_RESULTS_V1)?;
                let keys = probes
                    .range(super::checks::probe_range(id, i64::MIN, i64::MAX))?
                    .map(|e| e.map(|(k, _)| k.value()))
                    .collect::<Result<Vec<_>, _>>()?;
                for key in keys {
                    probes.remove(key)?;
                }
            }
            txn.commit()?;
            Ok(existed)
        })
        .await
    }

    /// The stored state of every subject of a target (rows with a kind this
    /// binary does not know are skipped).
    pub async fn subjects(
        &self,
        target_id: u32,
    ) -> Result<Vec<(SubjectKind, SubjectV1)>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let subjects = txn.open_table(SUBJECTS_V1)?;
            subjects_of(&subjects, target_id)
        })
        .await
    }
}
