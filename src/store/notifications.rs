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

use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata};

use super::codes::{ChannelStatus, EventKind};
use super::schema::{EVENTS_V1, EventKeyV1, EventV1, NOTIFICATIONS_V1, NotificationV1};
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

    /// Number of stored notifications (any status).
    pub async fn notification_count(&self) -> Result<u64, StoreError> {
        self.run(|db| {
            let txn = db.begin_read()?;
            Ok(txn.open_table(NOTIFICATIONS_V1)?.len()?)
        })
        .await
    }

    /// Append an entry to the event log.
    ///
    /// The key is `(time_ms, seq)`; `seq` is the next free number for that
    /// millisecond, so two events in the same millisecond do not overwrite each other.
    /// Returns the key that was written.
    pub async fn append_event(
        &self,
        time_ms: i64,
        target_id: Option<u32>,
        kind: EventKind,
        message: &str,
    ) -> Result<EventKeyV1, StoreError> {
        let row = EventV1 {
            target_id,
            kind: kind.code(),
            message: message.to_owned(),
        };
        self.run(move |db| {
            let txn = db.begin_write()?;
            let key = {
                let mut table = txn.open_table(EVENTS_V1)?;
                let first = EventKeyV1 { time_ms, seq: 0 };
                let last = EventKeyV1 {
                    time_ms,
                    seq: u32::MAX,
                };
                let seq = match table.range(first..=last)?.next_back() {
                    Some(entry) => entry?.0.value().seq.saturating_add(1),
                    None => 0,
                };
                let key = EventKeyV1 { time_ms, seq };
                table.insert(key, &row)?;
                key
            };
            txn.commit()?;
            Ok(key)
        })
        .await
    }

    /// Events with `time_ms >= since_ms`, oldest first.
    pub async fn events_since(
        &self,
        since_ms: i64,
    ) -> Result<Vec<(EventKeyV1, EventV1)>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(EVENTS_V1)?;
            let from = EventKeyV1 {
                time_ms: since_ms,
                seq: 0,
            };
            let mut out = Vec::new();
            for entry in table.range(from..)? {
                let (k, v) = entry?;
                out.push((k.value(), v.value()));
            }
            Ok(out)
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

    #[tokio::test]
    async fn events_in_the_same_millisecond_get_increasing_seq() {
        let (_dir, store) = store();
        let a = store
            .append_event(1000, None, EventKind::ChannelDown, "a")
            .await
            .unwrap();
        let b = store
            .append_event(1000, Some(3), EventKind::TestMessage, "b")
            .await
            .unwrap();
        let c = store
            .append_event(1001, None, EventKind::ChannelRestored, "c")
            .await
            .unwrap();
        assert_eq!((a.seq, b.seq, c.seq), (0, 1, 0));
        let events = store.events_since(1000).await.unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[1].1.target_id, Some(3));
        assert_eq!(store.events_since(1001).await.unwrap().len(), 1);
    }
}
