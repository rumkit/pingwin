//! Embedded storage on redb: the only module that touches the database.
//!
//! redb's API is *blocking* (it does file I/O directly). Calling it straight from an
//! async task would stall a tokio worker thread, so async callers go through
//! [`Store::run`], which moves the work onto tokio's blocking thread pool with
//! `tokio::task::spawn_blocking` and awaits the result.
//!
//! - [`schema`]: table definitions and row/key structs.
//! - [`codes`]: enums stored as `u8` codes.
//! - [`migrations`]: the append-only migration list and its runner.
//! - [`targets`], [`checks`], [`events`], [`overview`], [`settings`]: the operations on those
//!   tables, as methods of [`Store`]. Each method is one read or one write
//!   transaction.
//!
//! Notification rows (`notifications_v1`) are handled elsewhere (milestone 4).

pub mod checks;
pub mod codes;
pub mod events;
pub mod migrations;
pub mod notifications;
pub mod overview;
pub mod paging;
pub mod prune;
pub mod schema;
pub mod settings;
pub mod targets;

pub use checks::ProbeEntry;
pub use settings::Settings;
pub use targets::Target;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use redb::{Database, ReadableDatabase, ReadableTable};

use migrations::MIGRATIONS;
use schema::SETTINGS_V1;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] redb::Error),
    #[error(
        "database schema version {found} is newer than this binary supports ({supported}); \
         it was written by a newer pingwin. Upgrade pingwin or restore a backup"
    )]
    TooNew { found: u64, supported: u64 },
    #[error("could not back up the database to {path}: {source}")]
    Backup {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("database task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
    /// The database file is locked by another process (normally a running `serve`).
    #[error(
        "the database is in use by another pingwin process (is `pingwin serve` running?); \
         stop it first, because the database file can only be opened by one process"
    )]
    AlreadyOpen,
    #[error("a target named \"{0}\" already exists")]
    NameTaken(String),
    #[error("invalid target: {0}")]
    InvalidTarget(String),
    /// The OS random number generator failed (generating the session key).
    #[error("the OS random number generator failed: {0}")]
    Random(String),
    /// Used by migrations that find data they cannot convert.
    #[allow(dead_code)]
    #[error("migration failed: {0}")]
    Migration(String),
}

// redb has one error type per operation (opening, transactions, tables, ...). They
// all convert into `redb::Error`; these impls let `?` do that in one step.
macro_rules! from_redb_error {
    ($($t:ty),+) => {
        $(impl From<$t> for StoreError {
            fn from(e: $t) -> Self {
                StoreError::Db(e.into())
            }
        })+
    };
}
from_redb_error!(
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError
);

impl From<redb::DatabaseError> for StoreError {
    fn from(e: redb::DatabaseError) -> Self {
        match e {
            // redb takes an exclusive file lock; a second process gets this error.
            redb::DatabaseError::DatabaseAlreadyOpen => StoreError::AlreadyOpen,
            other => StoreError::Db(other.into()),
        }
    }
}

/// Cheap-to-clone handle to the database. `Arc` lets many tasks share one
/// `Database`; redb handles the locking between transactions internally.
#[derive(Clone)]
pub struct Store {
    db: Arc<Database>,
    /// Where the file lives (to report its size around a compaction).
    path: PathBuf,
}

impl Store {
    /// Open or create the database file and run pending migrations. Blocking:
    /// call it from `spawn_blocking` (or before the async runtime starts).
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Self::open_with(path, MIGRATIONS)
    }

    fn open_with(path: &Path, migrations: &[migrations::Migration]) -> Result<Self, StoreError> {
        let db = migrations::open_and_migrate(path, migrations)?;
        Ok(Self {
            db: Arc::new(db),
            path: path.to_owned(),
        })
    }

    /// Run blocking database code on tokio's blocking pool and await its result.
    async fn run<T, F>(&self, f: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&Database) -> Result<T, StoreError> + Send + 'static,
    {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || f(&db)).await?
    }

    /// Number of applied migrations.
    pub async fn schema_version(&self) -> Result<u64, StoreError> {
        self.run(migrations::schema_version).await
    }

    #[allow(
        dead_code,
        reason = "used by the settings page (milestone 6) and tests"
    )]
    pub async fn get_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        let key = key.to_owned();
        self.run(move |db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(SETTINGS_V1)?;
            Ok(table.get(key.as_str())?.map(|v| v.value().to_owned()))
        })
        .await
    }

    #[allow(
        dead_code,
        reason = "used by the settings page (milestone 6) and tests"
    )]
    pub async fn set_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        let (key, value) = (key.to_owned(), value.to_owned());
        self.run(move |db| {
            let txn = db.begin_write()?;
            txn.open_table(SETTINGS_V1)?
                .insert(key.as_str(), value.as_str())?;
            txn.commit()?;
            Ok(())
        })
        .await
    }
}

#[cfg(test)]
mod ops_tests;

#[cfg(test)]
mod tests {
    use super::migrations::{Migration, backup_path, schema_version};
    use super::schema::*;
    use super::*;
    use redb::{TableDefinition, WriteTransaction};

    fn db_path(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("pingwin.redb")
    }

    fn version_at(path: &Path) -> u64 {
        let db = Database::create(path).unwrap();
        schema_version(&db).unwrap()
    }

    fn backups(dir: &tempfile::TempDir) -> Vec<String> {
        std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".bak-v"))
            .collect()
    }

    #[test]
    fn fresh_database_migrates_to_latest_without_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir);
        drop(Store::open(&path).unwrap());
        assert_eq!(version_at(&path), MIGRATIONS.len() as u64);
        assert!(backups(&dir).is_empty());

        // Every seeded table exists and has the expected type.
        let db = Database::create(&path).unwrap();
        let txn = db.begin_read().unwrap();
        txn.open_table(TARGETS_V1).unwrap();
        txn.open_table(SUBJECTS_V1).unwrap();
        txn.open_table(CHECKS_V1).unwrap();
        txn.open_table(PROBE_RESULTS_V1).unwrap();
        txn.open_table(EVENTS_V1).unwrap();
        txn.open_table(NOTIFICATIONS_V1).unwrap();
        txn.open_table(SETTINGS_V1).unwrap();
    }

    #[test]
    fn reopening_is_a_no_op() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir);
        drop(Store::open(&path).unwrap());
        drop(Store::open(&path).unwrap());
        assert_eq!(version_at(&path), MIGRATIONS.len() as u64);
        assert!(backups(&dir).is_empty());
    }

    fn create_extra(txn: &WriteTransaction) -> Result<(), StoreError> {
        txn.open_table(EXTRA)?.insert(1, 1)?;
        Ok(())
    }
    const EXTRA: TableDefinition<u32, u32> = TableDefinition::new("extra_test");

    fn failing(_: &WriteTransaction) -> Result<(), StoreError> {
        Err(StoreError::Migration("boom".into()))
    }

    #[test]
    fn pending_migration_on_existing_database_makes_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir);
        let seed_only: &[Migration] = &MIGRATIONS[..1];
        drop(Store::open_with(&path, seed_only).unwrap());

        let two: Vec<Migration> = vec![MIGRATIONS[0], create_extra];
        drop(Store::open_with(&path, &two).unwrap());
        assert_eq!(version_at(&path), 2);
        assert_eq!(backups(&dir), vec!["pingwin.redb.bak-v1".to_string()]);
        // The backup is the database as it was before migrating.
        assert_eq!(version_at(&backup_path(&path, 1)), 1);
    }

    #[test]
    fn newer_database_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir);
        {
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            txn.open_table(META)
                .unwrap()
                .insert(SCHEMA_VERSION_KEY, 99)
                .unwrap();
            txn.commit().unwrap();
        }
        let err = Store::open(&path).err().unwrap();
        assert!(matches!(err, StoreError::TooNew { found: 99, .. }), "{err}");
        assert!(err.to_string().contains("newer"));
        assert_eq!(version_at(&path), 99);
    }

    #[test]
    fn failing_migration_rolls_back_everything() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir);
        drop(Store::open_with(&path, &MIGRATIONS[..1]).unwrap());

        // create_extra succeeds, then failing aborts: neither may stick.
        let list: Vec<Migration> = vec![MIGRATIONS[0], create_extra, failing];
        let err = Store::open_with(&path, &list).err().unwrap();
        assert!(matches!(err, StoreError::Migration(_)), "{err}");

        assert_eq!(version_at(&path), 1);
        let db = Database::create(&path).unwrap();
        let txn = db.begin_read().unwrap();
        assert!(matches!(
            txn.open_table(EXTRA),
            Err(redb::TableError::TableDoesNotExist(_))
        ));
    }

    #[test]
    fn failing_migration_on_fresh_database_leaves_version_zero() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir);
        let list: Vec<Migration> = vec![MIGRATIONS[0], failing];
        assert!(Store::open_with(&path, &list).is_err());
        assert_eq!(version_at(&path), 0);
        assert!(backups(&dir).is_empty());
    }

    #[test]
    fn rows_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir);
        drop(Store::open(&path).unwrap());
        let db = Database::create(&path).unwrap();

        let key = ProbeKeyV1 {
            target_id: 7,
            started_ms: 1_700_000_000_000,
            kind: codes::SubjectKind::Ping.code(),
        };
        let row = ProbeResultV1 {
            outcome: codes::ProbeOutcome::Success.code(),
            failure: None,
            detail: Some("ok".into()),
            rtt_ms: Some(12),
            tls_handshake_ms: None,
            ping_rtts_ms: vec![Some(12), None, Some(15)],
            cert_valid: None,
            http_status: None,
        };
        let txn = db.begin_write().unwrap();
        txn.open_table(PROBE_RESULTS_V1)
            .unwrap()
            .insert(key, &row)
            .unwrap();
        txn.commit().unwrap();

        let txn = db.begin_read().unwrap();
        let table = txn.open_table(PROBE_RESULTS_V1).unwrap();
        assert_eq!(table.get(key).unwrap().unwrap().value(), row);
    }

    #[tokio::test]
    async fn settings_get_set() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(&dir)).unwrap();
        assert_eq!(store.get_setting("retry_count").await.unwrap(), None);
        store.set_setting("retry_count", "2").await.unwrap();
        assert_eq!(
            store.get_setting("retry_count").await.unwrap().as_deref(),
            Some("2")
        );
        assert_eq!(
            store.schema_version().await.unwrap(),
            MIGRATIONS.len() as u64
        );
    }
}
