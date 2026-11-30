//! Schema migrations.
//!
//! `meta.schema_version` stores **how many entries of [`MIGRATIONS`] have been
//! applied**. A brand-new database has no row (version 0); an up-to-date one has
//! `MIGRATIONS.len()`. On startup we run `MIGRATIONS[current..]`.
//!
//! The list is **append-only history**: from the first deployment on, an entry is
//! never edited, replaced, reordered or removed (not even `seed`), because databases
//! in the field have already run it and only remember *how many* entries they ran.
//! Until that first deployment no database exists, so `seed` may be edited freely. A schema change is a new function
//! appended at the end.

use std::path::{Path, PathBuf};

use redb::{Database, ReadableDatabase, ReadableTable, TableError, WriteTransaction};

use super::StoreError;
use super::schema::*;

/// One migration step. It runs inside the shared write transaction and must not
/// commit it.
pub type Migration = fn(&WriteTransaction) -> Result<(), StoreError>;

/// All migrations, oldest first. Append only!
pub static MIGRATIONS: &[Migration] = &[seed];

/// Version 1: create every v1 table.
fn seed(txn: &WriteTransaction) -> Result<(), StoreError> {
    // Opening a table in a write transaction creates it if it does not exist.
    txn.open_table(TARGETS_V1)?;
    txn.open_table(SUBJECTS_V1)?;
    txn.open_table(CHECKS_V1)?;
    txn.open_table(PROBE_RESULTS_V1)?;
    txn.open_table(EVENTS_V1)?;
    txn.open_table(NOTIFICATIONS_V1)?;
    txn.open_table(SETTINGS_V1)?;
    Ok(())
}

/// Read the stored schema version; a missing `meta` table or row means 0.
pub(super) fn schema_version(db: &Database) -> Result<u64, StoreError> {
    let txn = db.begin_read()?;
    let table = match txn.open_table(META) {
        Ok(table) => table,
        Err(TableError::TableDoesNotExist(_)) => return Ok(0),
        Err(e) => return Err(e.into()),
    };
    Ok(table
        .get(SCHEMA_VERSION_KEY)?
        .map(|v| v.value())
        .unwrap_or(0))
}

/// Path of the pre-migration backup, e.g. `pingwin.redb.bak-v1`.
pub(super) fn backup_path(db_path: &Path, version: u64) -> PathBuf {
    let mut name = db_path.as_os_str().to_owned();
    name.push(format!(".bak-v{version}"));
    PathBuf::from(name)
}

/// Open (or create) the database at `path` and bring it up to date with `migrations`.
///
/// Takes the migration list as a parameter so tests can inject their own (e.g. one
/// that fails); production code passes [`MIGRATIONS`].
pub(super) fn open_and_migrate(
    path: &Path,
    migrations: &[Migration],
) -> Result<Database, StoreError> {
    // Note whether there was a database before we open it: `Database::create` makes
    // the file if needed, and a brand-new file needs no backup.
    let existed = std::fs::metadata(path)
        .map(|m| m.len() > 0)
        .unwrap_or(false);

    let mut db = Database::create(path)?;
    let current = schema_version(&db)?;
    let latest = migrations.len() as u64;

    if current > latest {
        return Err(StoreError::TooNew {
            found: current,
            supported: latest,
        });
    }
    if current == latest {
        tracing::debug!(version = current, "database schema is up to date");
        return Ok(db);
    }

    if existed && current > 0 {
        // Close the database before copying, so the copy is a consistent file and
        // no file lock gets in the way, then reopen it.
        db.close()?;
        let backup = backup_path(path, current);
        std::fs::copy(path, &backup).map_err(|source| StoreError::Backup {
            path: backup.clone(),
            source,
        })?;
        tracing::info!(backup = %backup.display(), "backed up database before migrating");
        db = Database::create(path)?;
    }

    // All pending migrations and the version bump share ONE write transaction. If any
    // step fails we return early, the transaction is dropped without `commit()`, and
    // redb rolls everything back: the file stays exactly as it was.
    let txn = db.begin_write()?;
    for (index, migration) in migrations.iter().enumerate().skip(current as usize) {
        tracing::info!(step = index + 1, of = latest, "applying database migration");
        migration(&txn)?;
    }
    txn.open_table(META)?.insert(SCHEMA_VERSION_KEY, latest)?;
    txn.commit()?;
    tracing::info!(from = current, to = latest, "database migrated");
    Ok(db)
}
