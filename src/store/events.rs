//! The event log (`events_v1`): state changes, notification and target events.
//!
//! State-change events carry both a readable `message` and the structured fields
//! (`subject`, `from_state`, `to_state`, `reason`), so the timeline can filter and
//! colour them without parsing text.

use std::ops::Bound;

use redb::{ReadableDatabase, ReadableTable, Table};

use super::codes::{EventKind, FailureReason, SubjectKind, SubjectState};
use super::schema::*;
use super::{Store, StoreError};

/// An event to append. The store picks the `seq` part of the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEvent {
    pub time_ms: i64,
    pub target_id: Option<u32>,
    pub kind: EventKind,
    /// Human-readable text; always set.
    pub message: String,
    /// The structured part of a state change; all `None` for other events.
    pub subject: Option<SubjectKind>,
    pub from_state: Option<SubjectState>,
    pub to_state: Option<SubjectState>,
    pub reason: Option<FailureReason>,
}

impl NewEvent {
    /// An event with only a message (no structured state-change fields).
    pub fn plain(
        time_ms: i64,
        target_id: Option<u32>,
        kind: EventKind,
        message: impl Into<String>,
    ) -> Self {
        Self {
            time_ms,
            target_id,
            kind,
            message: message.into(),
            subject: None,
            from_state: None,
            to_state: None,
            reason: None,
        }
    }
}

/// A stored event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventEntry {
    pub time_ms: i64,
    pub seq: u32,
    pub kind: EventKind,
    pub target_id: Option<u32>,
    pub message: String,
    pub subject: Option<SubjectKind>,
    pub from_state: Option<SubjectState>,
    pub to_state: Option<SubjectState>,
    pub reason: Option<FailureReason>,
}

pub(super) fn entry(key: EventKeyV1, row: EventV1) -> EventEntry {
    EventEntry {
        time_ms: key.time_ms,
        seq: key.seq,
        kind: EventKind::from_code(row.kind),
        target_id: row.target_id,
        message: row.message,
        subject: row.subject.map(SubjectKind::from_code),
        from_state: row.from_state.map(SubjectState::from_code),
        to_state: row.to_state.map(SubjectState::from_code),
        reason: row.reason.map(FailureReason::from_code),
    }
}

pub(super) fn time_range(from_ms: i64, to_ms: i64) -> std::ops::RangeInclusive<EventKeyV1> {
    EventKeyV1 {
        time_ms: from_ms,
        seq: 0,
    }..=EventKeyV1 {
        time_ms: to_ms,
        seq: u32::MAX,
    }
}

/// Insert an event into an already open table (so that [`Store::save_run`] can
/// do it inside its own transaction). The key is `(time_ms, seq)`: `seq` is one
/// more than the highest `seq` already stored for that millisecond.
pub(super) fn insert_event(
    table: &mut Table<EventKeyV1, EventV1>,
    event: &NewEvent,
) -> Result<(), StoreError> {
    let last = table
        .range(time_range(event.time_ms, event.time_ms))?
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
        subject: event.subject.map(SubjectKind::code),
        from_state: event.from_state.map(SubjectState::code),
        to_state: event.to_state.map(SubjectState::code),
        reason: event.reason.map(FailureReason::code),
    };
    table.insert(key, &row)?;
    Ok(())
}

impl Store {
    pub async fn append_event(&self, event: NewEvent) -> Result<(), StoreError> {
        self.run(move |db| {
            let txn = db.begin_write()?;
            insert_event(&mut txn.open_table(EVENTS_V1)?, &event)?;
            txn.commit()?;
            Ok(())
        })
        .await
    }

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
            let mut out = Vec::new();
            for item in table.range(time_range(from_ms, to_ms))?.rev().take(limit) {
                let (key, row) = item?;
                out.push(entry(key.value(), row.value()));
            }
            Ok(out)
        })
        .await
    }

    /// One page of the event log for the events page: events strictly before the
    /// key `before` (`None` = from the newest), **newest first**, at most `limit`,
    /// optionally only those of one target and/or one kind.
    ///
    /// Like [`Store::events_for_target`] this is a filtered scan of the time-keyed
    /// table: a filter that matches rarely (or not at all) walks the whole log.
    /// That is fine at this scale (a few events per check, pruned by retention).
    pub async fn events_newest_first(
        &self,
        before: Option<(i64, u32)>,
        target_id: Option<u32>,
        kind: Option<EventKind>,
        limit: usize,
    ) -> Result<Vec<EventEntry>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(EVENTS_V1)?;
            let end = match before {
                Some((time_ms, seq)) => Bound::Excluded(EventKeyV1 { time_ms, seq }),
                None => Bound::Unbounded,
            };
            let mut out = Vec::new();
            for item in table.range((Bound::Unbounded, end))?.rev() {
                if out.len() >= limit {
                    break;
                }
                let (key, row) = item?;
                let row = row.value();
                let wanted = target_id.is_none_or(|id| row.target_id == Some(id))
                    && kind.is_none_or(|k| EventKind::from_code(row.kind) == k);
                if wanted {
                    out.push(entry(key.value(), row));
                }
            }
            Ok(out)
        })
        .await
    }

    /// Events of one target with `from_ms <= time <= to_ms`, newest first, at
    /// most `limit`.
    ///
    /// The table is keyed by time, not by target, so this is a **filtered scan**:
    /// it walks the time range from the newest end and skips other targets' rows
    /// until `limit` matches are found. That is fine at this scale (a handful of
    /// targets, a few state changes a day); an index keyed by `(target, time)`
    /// would need a new table and a migration, and is not worth it yet.
    pub async fn events_for_target(
        &self,
        target_id: u32,
        from_ms: i64,
        to_ms: i64,
        limit: usize,
    ) -> Result<Vec<EventEntry>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(EVENTS_V1)?;
            let mut out = Vec::new();
            for item in table.range(time_range(from_ms, to_ms))?.rev() {
                if out.len() >= limit {
                    break;
                }
                let (key, row) = item?;
                let row = row.value();
                if row.target_id == Some(target_id) {
                    out.push(entry(key.value(), row));
                }
            }
            Ok(out)
        })
        .await
    }
}
