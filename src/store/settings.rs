//! Typed access to the settings table (`settings_v1`, text values).

use std::collections::HashMap;
use std::time::Duration;

use base64::prelude::*;
use redb::{ReadableDatabase, ReadableTable};

use super::schema::{SETTINGS_V1, TargetV1};
use super::{Store, StoreError};
use crate::config::Secret;
use crate::probe::{MAX_SERVICE_TIMEOUT, ServiceTimeout};
use crate::state::Policy;

pub const RETRY_DELAY_SECS: &str = "retry_delay_secs";
pub const RETRY_COUNT: &str = "retry_count";
pub const SERVICE_TIMEOUT_SECS: &str = "service_timeout_secs";
pub const RETENTION_DAYS: &str = "retention_days";
/// Key of the session signing secret (base64 text). Not a user setting: it is created
/// on first start and never shown anywhere.
pub const SESSION_SECRET: &str = "session_secret";

/// Default and allowed range of `retention_days` (SOW §4.7: default 365).
pub const DEFAULT_RETENTION_DAYS: u32 = 365;
pub const RETENTION_DAYS_RANGE: std::ops::RangeInclusive<u32> = 1..=3650;

/// The global settings the scheduler needs, with defaults for anything unset or
/// unparsable (SOW §4.3, §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Wait between a failure and its re-check. Default 3 minutes.
    pub retry_delay: Duration,
    /// Re-checks after the first failure before going Offline. Default 1.
    pub retry_count: u8,
    /// Timeout of one SSH/HTTPS probe. Default 5 s, at most 60 s.
    pub service_timeout: ServiceTimeout,
    /// History older than this many days is deleted by the daily retention job.
    /// Default 365, valid 1..=3650.
    pub retention_days: u32,
    /// `retention_days` is set but unusable (not a number, or outside 1..=3650), so
    /// the default is in effect. Only the retention job reports this, with a
    /// warning: `load_settings` runs for every check and must stay quiet.
    pub retention_days_ignored: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            retry_delay: Duration::from_secs(3 * 60),
            retry_count: 1,
            service_timeout: ServiceTimeout::default(),
            retention_days: DEFAULT_RETENTION_DAYS,
            retention_days_ignored: false,
        }
    }
}

impl Settings {
    /// The retry policy of a target: its own overrides, else the global values.
    pub fn policy_for(&self, target: &TargetV1) -> Policy {
        Policy {
            retry_delay: target
                .retry_delay_secs
                .map_or(self.retry_delay, |s| Duration::from_secs(u64::from(s))),
            retry_count: target.retry_count.unwrap_or(self.retry_count),
        }
    }

    /// Build from the raw setting texts. A missing or unparsable value falls back
    /// to the default; the timeout is clamped to 1..=60 s.
    fn from_raw(raw: &HashMap<&str, String>) -> Self {
        let defaults = Self::default();
        let parse = |key: &str| -> Option<u64> {
            let text = raw.get(key)?;
            match text.trim().parse() {
                Ok(n) => Some(n),
                Err(_) => {
                    tracing::warn!(key, value = %text, "ignoring unparsable setting");
                    None
                }
            }
        };
        let service_timeout = parse(SERVICE_TIMEOUT_SECS)
            .map(|s| Duration::from_secs(s).clamp(Duration::from_secs(1), MAX_SERVICE_TIMEOUT))
            .and_then(|d| ServiceTimeout::new(d).ok())
            .unwrap_or(defaults.service_timeout);
        // Unlike the timeout, retention is not clamped: a typo such as 0 or 36500
        // would silently delete everything or keep everything, so an out-of-range
        // or non-numeric value (`-5`, `soon`) is ignored and the default applies.
        // No warning here (this runs for every check); the retention job warns.
        let retention_days = raw
            .get(RETENTION_DAYS)
            .and_then(|text| text.trim().parse::<u32>().ok())
            .filter(|n| RETENTION_DAYS_RANGE.contains(n));
        Self {
            retention_days: retention_days.unwrap_or(defaults.retention_days),
            retention_days_ignored: raw.contains_key(RETENTION_DAYS) && retention_days.is_none(),
            retry_delay: parse(RETRY_DELAY_SECS).map_or(defaults.retry_delay, Duration::from_secs),
            retry_count: parse(RETRY_COUNT)
                .map_or(defaults.retry_count, |n| u8::try_from(n).unwrap_or(u8::MAX)),
            service_timeout,
        }
    }
}

impl Store {
    /// The key that signs session cookies: read from the settings table, or, on the
    /// very first start, generated and stored. Read and insert happen in one write
    /// transaction, so two callers can never end up with different keys.
    ///
    /// Why in the database and not in the environment: the operator never has to
    /// invent it, and it survives restarts so sessions stay valid. Why it is fine
    /// next to the data: forging a session needs the database file, and whoever has
    /// it can read the data anyway.
    pub async fn session_secret(&self) -> Result<Secret<String>, StoreError> {
        self.run(|db| {
            let txn = db.begin_write()?;
            let secret = {
                let mut table = txn.open_table(SETTINGS_V1)?;
                let existing = table
                    .get(SESSION_SECRET)?
                    .map(|v| v.value().to_owned())
                    .filter(|v| !v.is_empty());
                match existing {
                    Some(secret) => secret,
                    None => {
                        let secret = new_session_secret()?;
                        table.insert(SESSION_SECRET, secret.as_str())?;
                        secret
                    }
                }
            };
            txn.commit()?;
            Ok(Secret::new(secret))
        })
        .await
    }

    /// Read the typed settings (defaults for anything not set).
    pub async fn load_settings(&self) -> Result<Settings, StoreError> {
        // One read transaction for all keys, so a concurrent settings change can
        // never be seen half applied.
        self.run(|db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(SETTINGS_V1)?;
            let mut raw = HashMap::new();
            for key in [
                RETRY_DELAY_SECS,
                RETRY_COUNT,
                SERVICE_TIMEOUT_SECS,
                RETENTION_DAYS,
            ] {
                if let Some(value) = table.get(key)? {
                    raw.insert(key, value.value().to_owned());
                }
            }
            Ok(Settings::from_raw(&raw))
        })
        .await
    }
}

impl Store {
    /// Save several settings in **one** write transaction, so a failure never
    /// leaves the settings page half saved.
    pub async fn set_settings(&self, pairs: Vec<(&'static str, String)>) -> Result<(), StoreError> {
        self.run(move |db| {
            let txn = db.begin_write()?;
            {
                let mut table = txn.open_table(SETTINGS_V1)?;
                for (key, value) in &pairs {
                    table.insert(*key, value.as_str())?;
                }
            }
            txn.commit()?;
            Ok(())
        })
        .await
    }
}

/// 32 random bytes from the OS random number generator, as base64 text.
fn new_session_secret() -> Result<String, StoreError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| StoreError::Random(e.to_string()))?;
    Ok(BASE64_STANDARD.encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn session_secret_is_generated_once_and_reused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pingwin.redb");
        let first = {
            let store = Store::open(&path).unwrap();
            let first = store.session_secret().await.unwrap();
            // Asking again gives the same value.
            assert_eq!(store.session_secret().await.unwrap(), first);
            first
        };
        // Still the same after a restart (reopening the file).
        let store = Store::open(&path).unwrap();
        assert_eq!(store.session_secret().await.unwrap(), first);
        // Base64 of 32 bytes is 44 characters, and it differs between databases.
        assert_eq!(first.expose().len(), 44);
        let other = Store::open(&dir.path().join("other.redb")).unwrap();
        assert_ne!(other.session_secret().await.unwrap(), first);
    }

    fn settings(pairs: &[(&'static str, &str)]) -> Settings {
        let raw = pairs.iter().map(|(k, v)| (*k, (*v).to_owned())).collect();
        Settings::from_raw(&raw)
    }

    #[test]
    fn defaults() {
        let s = settings(&[]);
        assert_eq!(s.retry_delay, Duration::from_secs(180));
        assert_eq!(s.retry_count, 1);
        assert_eq!(s.service_timeout.get(), Duration::from_secs(5));
    }

    #[test]
    fn values_are_parsed_and_timeout_is_capped() {
        let s = settings(&[
            (RETRY_DELAY_SECS, "60"),
            (RETRY_COUNT, "3"),
            (SERVICE_TIMEOUT_SECS, "600"),
        ]);
        assert_eq!(s.retry_delay, Duration::from_secs(60));
        assert_eq!(s.retry_count, 3);
        assert_eq!(s.service_timeout.get(), Duration::from_secs(60));
    }

    #[test]
    fn retention_days_default_and_validation() {
        assert_eq!(settings(&[]).retention_days, 365);
        assert_eq!(settings(&[(RETENTION_DAYS, "30")]).retention_days, 30);
        assert_eq!(settings(&[(RETENTION_DAYS, "3650")]).retention_days, 3650);
        assert!(!settings(&[(RETENTION_DAYS, "30")]).retention_days_ignored);
        for bad in ["0", "3651", "-5", "soon"] {
            let s = settings(&[(RETENTION_DAYS, bad)]);
            assert_eq!(s.retention_days, 365, "{bad}");
            assert!(s.retention_days_ignored, "{bad}");
        }
    }

    #[tokio::test]
    async fn set_settings_saves_all_keys_and_load_reads_them_back() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("pingwin.redb")).unwrap();
        store
            .set_settings(vec![
                (RETRY_DELAY_SECS, "45".into()),
                (RETRY_COUNT, "2".into()),
                (SERVICE_TIMEOUT_SECS, "9".into()),
                (RETENTION_DAYS, "90".into()),
            ])
            .await
            .unwrap();
        let s = store.load_settings().await.unwrap();
        assert_eq!(s.retry_delay, Duration::from_secs(45));
        assert_eq!(s.retry_count, 2);
        assert_eq!(s.service_timeout.get(), Duration::from_secs(9));
        assert_eq!(s.retention_days, 90);
        // A second call overwrites.
        store
            .set_settings(vec![(RETRY_COUNT, "0".into())])
            .await
            .unwrap();
        assert_eq!(store.load_settings().await.unwrap().retry_count, 0);
    }

    #[test]
    fn garbage_falls_back_to_defaults() {
        assert_eq!(settings(&[(RETRY_COUNT, "many")]), Settings::default());
    }

    #[test]
    fn target_overrides_win() {
        let s = Settings::default();
        let mut t = TargetV1 {
            name: "a".into(),
            host: "h".into(),
            enabled: true,
            interval_secs: 3600,
            ssh_port: None,
            https_port: None,
            https_sni: None,
            https_get: false,
            retry_delay_secs: Some(30),
            retry_count: Some(0),
            created_ms: 0,
        };
        let p = s.policy_for(&t);
        assert_eq!((p.retry_delay, p.retry_count), (Duration::from_secs(30), 0));
        t.retry_delay_secs = None;
        t.retry_count = None;
        let p = s.policy_for(&t);
        assert_eq!(
            (p.retry_delay, p.retry_count),
            (Duration::from_secs(180), 1)
        );
    }
}
