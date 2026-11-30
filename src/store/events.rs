//! The event log (`events_v1`): state changes and, later, notification events.

use redb::{ReadableDatabase, ReadableTable, Table};

use super::codes::EventKind;
use super::schema::*;
use super::{Store, StoreError};

/// An event to append. The store picks the `seq` part of the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEvent {
    pub time_ms: i64,
    pub target_id: Option<u32>,
    pub kind: EventKind,
    pub message: String,
}

/// A stored event.
#[allow(dead_code, reason = "read by the events page (milestone 5)")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventEntry {
    pub time_ms: i64,
    pub seq: u32,
    pub kind: EventKind,
    pub target_id: Option<u32>,
    pub message: String,
}

/// Insert an event into an already open table (so that [`Store::save_run`] can
/// do it inside its own transaction). The key is `(time_ms, seq)`: `seq` is one
/// more than the highest `seq` already stored for that millisecond.
pub(super) fn insert_event(
    table: &mut Table<EventKeyV1, EventV1>,
    event: &NewEvent,
) -> Result<(), StoreError> {
    let same_ms = EventKeyV1 {
        time_ms: event.time_ms,
        seq: 0,
    }..=EventKeyV1 {
        time_ms: event.time_ms,
        seq: u32::MAX,
    };
    let last = table
        .range(same_ms)?
        .next_back()
        .transpose()?
        .map(|(key, _)| key.value().seq);
    let key = EventKeyV1 {
        time_ms: event.time_ms,
        seq: last.map_or(0, |seq| seq.saturating_add(1)),
    };
    let row = EventV1 {
        target_id: event.target_id,
        kind: event.kind.code(),
        message: event.message.clone(),
    };
    table.insert(key, &row)?;
    Ok(())
}

impl Store {
    #[allow(dead_code, reason = "used by notifications (milestone 4)")]
    pub async fn append_event(&self, event: NewEvent) -> Result<(), StoreError> {
        self.run(move |db| {
            let txn = db.begin_write()?;
            insert_event(&mut txn.open_table(EVENTS_V1)?, &event)?;
            txn.commit()?;
            Ok(())
        })
        .await
    }

    #[allow(dead_code, reason = "used by the events page (milestone 5)")]
    /// Events with `from_ms <= time <= to_ms`, newest first, at most `limit`.
    pub async fn events_between(
        &self,
        from_ms: i64,
        to_ms: i64,
        limit: usize,
    ) -> Result<Vec<EventEntry>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(EVENTS_V1)?;
            let range = EventKeyV1 {
                time_ms: from_ms,
                seq: 0,
            }..=EventKeyV1 {
                time_ms: to_ms,
                seq: u32::MAX,
            };
            let mut out = Vec::new();
            for entry in table.range(range)?.rev().take(limit) {
                let (key, row) = entry?;
                let key = key.value();
                let row = row.value();
                out.push(EventEntry {
                    time_ms: key.time_ms,
                    seq: key.seq,
                    kind: EventKind::from_code(row.kind),
                    target_id: row.target_id,
                    message: row.message,
                });
            }
            Ok(out)
        })
        .await
    }
}
