//! Cursor-based, oldest-first reads for exports (`pingwin dump`, CSV download).
//!
//! Each call is one short read transaction returning at most `limit` rows, and the
//! caller passes the last row's key back to get the next page. Memory stays bounded
//! however long the range is, and no read transaction is held open between pages
//! (a long-lived read transaction would stop redb from reusing freed pages).

use redb::{ReadableDatabase, ReadableTable};

use super::checks::{RunEntry, check_entry, check_range, probes_of};
use super::events::{EventEntry, entry};
use super::schema::*;
use super::{Store, StoreError};

impl Store {
    /// Runs of a target with `from_ms <= started <= to_ms`, **oldest first**, at
    /// most `limit` runs (a check plus its probe results, in one snapshot). To get
    /// the next page pass `last.started_ms + 1` as `from_ms`.
    pub async fn runs_page(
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

    /// Events with `from_ms <= time <= to_ms`, **oldest first**, at most `limit`.
    /// `after` is the `(time_ms, seq)` of the last event of the previous page
    /// (`None` for the first page); only later events are returned.
    pub async fn events_page(
        &self,
        after: Option<(i64, u32)>,
        from_ms: i64,
        to_ms: i64,
        limit: usize,
    ) -> Result<Vec<EventEntry>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(EVENTS_V1)?;
            // Start at the range start, or just after the cursor if that is later
            // (tuples compare time first, then seq).
            let mut start = (from_ms, 0u32);
            if let Some((time_ms, seq)) = after {
                let next = match seq.checked_add(1) {
                    Some(next_seq) => (time_ms, next_seq),
                    // `seq` was the last possible one of that millisecond.
                    None => (time_ms.saturating_add(1), 0),
                };
                start = start.max(next);
            }
            let (start_time, start_seq) = start;
            let range = EventKeyV1 {
                time_ms: start_time,
                seq: start_seq,
            }..=EventKeyV1 {
                time_ms: to_ms,
                seq: u32::MAX,
            };
            if range.start() > range.end() {
                return Ok(Vec::new());
            }
            let mut out = Vec::new();
            for item in table.range(range)?.take(limit) {
                let (key, row) = item?;
                out.push(entry(key.value(), row.value()));
            }
            Ok(out)
        })
        .await
    }

    /// Notifications with an id greater than `after_id`, **oldest first**, at most
    /// `limit`. Start with `after_id = 0` (ids start at 1).
    pub async fn notifications_page(
        &self,
        after_id: u64,
        limit: usize,
    ) -> Result<Vec<(u64, NotificationV1)>, StoreError> {
        self.run(move |db| {
            let txn = db.begin_read()?;
            let table = txn.open_table(NOTIFICATIONS_V1)?;
            let mut out = Vec::new();
            let Some(start) = after_id.checked_add(1) else {
                return Ok(out);
            };
            for item in table.range(start..)?.take(limit) {
                let (id, row) = item?;
                out.push((id.value(), row.value()));
            }
            Ok(out)
        })
        .await
    }
}
