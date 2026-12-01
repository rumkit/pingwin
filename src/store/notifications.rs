//! Storage for the notification queue (`notifications_v1`) and the event-log writes
//! needed by the notifier (`events_v1`).
//!
//! Lifecycle of a notification row (see `notify::dispatch` for the full flow):
//!
//! 1. Created when a message is sent, with a status per channel
//!    ([`ChannelStatus`]): `Delivered`, `Pending` (will be retried), `Failed`
//!    (gave up), `Discarded` (removed from the queue by the owner) or `NotUsed`.
//! 2. A row is **open** (part of the queue) while at least one channel is `Pending`.
//!    The background task retries open rows with backoff.
//! 3. Rows with no pending channel stay for the dashboard's history until the daily
//!    retention job deletes old ones.

use redb::{ReadableDatabase, ReadableTable};

use super::codes::ChannelStatus;
use super::schema::{NOTIFICATIONS_V1, NotificationV1};
use super::{Store, StoreError};

impl NotificationV1 {
    /// True while the message still waits for delivery on some channel.
    pub fn is_open(&self) -> bool {
        self.telegram() == ChannelStatus::Pending || self.email() == ChannelStatus::Pending
    }

    pub fn telegram(&self) -> ChannelStatus {
        ChannelStatus::from_code(self.telegram_status)
    }

    pub fn email(&self) -> ChannelStatus {
        ChannelStatus::from_code(self.email_status)
    }
}

impl Store {
    /// Insert a notification and return its new id (highest id + 1).
    pub async fn insert_notification(&self, row: NotificationV1) -> Result<u64, StoreError> {
        self.run(move |db| {
            let txn = db.begin_write()?;
            let id = {
                let mut table = txn.open_table(NOTIFICATIONS_V1)?;
                let id = match table.last()? {
                    Some((key, _)) => key.value() + 1,
                    None => 1,
                };
                table.insert(id, &row)?;
                id
            };
            txn.commit()?;
            Ok(id)
        })
        .await
    }

    /// Replace an existing notification row. Returns `false` if the id is unknown.
    pub async fn update_notification(
        &self,
        id: u64,
        row: NotificationV1,
    ) -> Result<bool, StoreError> {
        self.run(move |db| {
            let txn = db.begin_write()?;
            let existed = {
                let mut table = txn.open_table(NOTIFICATIONS_V1)?;
                if table.get(id)?.is_none() {
                    false
                } else {
                    table.insert(id, &row)?;
                    true
                }
            };
            txn.commit()?;
            Ok(existed)
        })
        .await
    }

    pub async fn get_notification(&self, id: u64) -> Result<Option<NotificationV1>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(NOTIFICATIONS_V1)?;
            Ok(table.get(id)?.map(|v| v.value()))
        })
        .await
    }

    /// All open notifications (some channel still `Pending`), oldest first.
    pub async fn open_notifications(&self) -> Result<Vec<(u64, NotificationV1)>, StoreError> {
        self.run(|db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(NOTIFICATIONS_V1)?;
            let mut out = Vec::new();
            for entry in table.iter()? {
                let (id, row) = entry?;
                let row = row.value();
                if row.is_open() {
                    out.push((id.value(), row));
                }
            }
            Ok(out)
        })
        .await
    }

    /// The newest `limit` notifications, newest first (for the dashboard list).
    #[cfg(test)]
    pub async fn recent_notifications(
        &self,
        limit: usize,
    ) -> Result<Vec<(u64, NotificationV1)>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(NOTIFICATIONS_V1)?;
            let mut out = Vec::new();
            for entry in table.iter()?.rev().take(limit) {
                let (id, row) = entry?;
                out.push((id.value(), row.value()));
            }
            Ok(out)
        })
        .await
    }

    /// Number of stored notifications (any status). Tests only.
    #[cfg(test)]
    pub async fn notification_count(&self) -> Result<u64, StoreError> {
        use redb::ReadableTableMetadata;
        self.run(|db| {
            let txn = db.begin_read()?;
            Ok(txn.open_table(NOTIFICATIONS_V1)?.len()?)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(tg: ChannelStatus, email: ChannelStatus) -> NotificationV1 {
        NotificationV1 {
            message: "m".into(),
            created_ms: 1,
            telegram_status: tg.code(),
            email_status: email.code(),
            telegram_attempts: 0,
            email_attempts: 0,
            last_error: None,
            delivered_ms: None,
        }
    }

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("pingwin.redb")).unwrap();
        (dir, store)
    }

    #[tokio::test]
    async fn notification_lifecycle() {
        let (_dir, store) = store();
        let a = store
            .insert_notification(row(ChannelStatus::Pending, ChannelStatus::Delivered))
            .await
            .unwrap();
        let b = store
            .insert_notification(row(ChannelStatus::Delivered, ChannelStatus::NotUsed))
            .await
            .unwrap();
        assert_eq!((a, b), (1, 2));

        let open = store.open_notifications().await.unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].0, a);

        let mut updated = open[0].1.clone();
        updated.telegram_status = ChannelStatus::Delivered.code();
        assert!(store.update_notification(a, updated).await.unwrap());
        assert!(store.open_notifications().await.unwrap().is_empty());
        assert!(
            !store
                .update_notification(99, row(ChannelStatus::Pending, ChannelStatus::Pending))
                .await
                .unwrap()
        );

        let recent = store.recent_notifications(10).await.unwrap();
        assert_eq!(recent.iter().map(|r| r.0).collect::<Vec<_>>(), vec![2, 1]);
        assert_eq!(store.notification_count().await.unwrap(), 2);
    }
}
