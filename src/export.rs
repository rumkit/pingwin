//! CSV export of probe results (SOW §4.6 "Export CSV", §4.7 `pingwin dump`).
//!
//! One CSV row per probe result, oldest first, with the fixed header
//! [`RUN_HEADER`]. The format is a contract with whoever analyses the files, so
//! columns are only ever appended.
//!
//! | column | content |
//! |---|---|
//! | `time_utc` | start of the check, RFC 3339 with milliseconds, e.g. `2023-11-14T22:13:20.000Z` |
//! | `time_local` | the same instant in the display time zone, e.g. `2023-11-14T17:13:20.000-05:00` |
//! | `target` | target name |
//! | `trigger` | `scheduled`, `retry` or `manual` |
//! | `subject` | `ping`, `ssh` or `https` |
//! | `outcome` | `success`, `failure` or `skipped` |
//! | `failure_reason` | snake_case reason (`timeout`, `refused`, `handshake_reset`, ...), empty unless failed |
//! | `detail` | free text of the probe, e.g. a TLS error message |
//! | `rtt_ms` | ping: best reply; ssh/https: TCP connect time |
//! | `tls_handshake_ms` | https only |
//! | `ping_rtts` | one value per echo request joined by `;`, `-` for a lost one, e.g. `12;13;-` |
//! | `cert_valid` | `true` / `false` (https only) |
//! | `http_status` | https with GET only |
//!
//! # Spreadsheet formulas
//! A free-text cell that starts with `=`, `+`, `-` or `@` would be run as a formula
//! by Excel and friends (CSV injection; a probe `detail` can contain text from a
//! remote server). The text columns (`target`, `detail`, and in `pingwin dump` the
//! other free-text columns) therefore get a single quote `'` in front of such a
//! value (see [`csv_text`]). Numeric columns are never touched, so `-` in
//! `ping_rtts` stays as it is.
//!
//! Quoting is done by the `csv` crate (pure Rust): fields with commas, quotes or
//! line breaks are quoted and quotes doubled, so `detail` is safe to put anywhere.
//!
//! # Streaming
//! Reading a year of history in one go would hold every run in memory. [`RunsCsv`]
//! instead reads one page of runs at a time (a short read transaction each, with
//! the next page starting after the last run seen) and hands out one chunk of CSV
//! bytes per page, so memory stays bounded by the page size. Wrap it as a streaming
//! HTTP body with [`RunsCsv::next_chunk`], or write it anywhere with
//! [`RunsCsv::write_to`].

use std::io::Write;

use jiff::Timestamp;
use jiff::tz::TimeZone;

use crate::store::checks::RunEntry;
use crate::store::codes::{FailureReason, ProbeOutcome};
use crate::store::{Store, StoreError};

/// The header row of the runs CSV.
pub const RUN_HEADER: [&str; 13] = [
    "time_utc",
    "time_local",
    "target",
    "trigger",
    "subject",
    "outcome",
    "failure_reason",
    "detail",
    "rtt_ms",
    "tls_handshake_ms",
    "ping_rtts",
    "cert_valid",
    "http_status",
];

/// Runs read per page (each run has up to three probe rows).
pub const PAGE_RUNS: usize = 500;

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("could not write the CSV: {0}")]
    Write(#[from] std::io::Error),
    #[error("could not encode the CSV: {0}")]
    Csv(#[from] csv::Error),
}

/// `2023-11-14T22:13:20.000Z`
pub fn format_utc(ms: i64) -> String {
    match Timestamp::from_millisecond(ms) {
        Ok(ts) => ts.strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        Err(_) => ms.to_string(),
    }
}

/// `2023-11-14T17:13:20.000-05:00` in the given zone.
pub fn format_local(ms: i64, tz: &TimeZone) -> String {
    match Timestamp::from_millisecond(ms) {
        Ok(ts) => ts
            .to_zoned_datetime(tz.clone())
            .strftime("%Y-%m-%dT%H:%M:%S%.3f%:z")
            .to_string(),
        Err(_) => ms.to_string(),
    }
}

/// A CSV writer with the settings every file of this program uses (no automatic
/// header: callers write [`RUN_HEADER`] and friends themselves).
pub fn csv_writer<W: Write>(out: W) -> csv::Writer<W> {
    csv::WriterBuilder::new()
        .has_headers(false)
        .from_writer(out)
}

/// A free-text cell made safe for spreadsheets: a value starting with `=`, `+`,
/// `-` or `@` gets a `'` in front, so it is shown as text and never evaluated.
pub fn csv_text(text: &str) -> String {
    if text.starts_with(['=', '+', '-', '@']) {
        format!("'{text}")
    } else {
        text.to_owned()
    }
}

/// The CSV records of one run: one per probe result, in subject order.
pub fn run_records(target_name: &str, run: &RunEntry, tz: &TimeZone) -> Vec<[String; 13]> {
    let (check, probes) = run;
    let utc = format_utc(check.started_ms);
    let local = format_local(check.started_ms, tz);
    probes
        .iter()
        .map(|probe| {
            let row = &probe.row;
            let rtts = row
                .ping_rtts_ms
                .iter()
                .map(|r| r.map_or_else(|| "-".to_owned(), |ms| ms.to_string()))
                .collect::<Vec<_>>()
                .join(";");
            [
                utc.clone(),
                local.clone(),
                csv_text(target_name),
                check.trigger.label().to_owned(),
                probe.kind.label().to_owned(),
                ProbeOutcome::from_code(row.outcome).label().to_owned(),
                row.failure
                    .map(|code| FailureReason::from_code(code).label().to_owned())
                    .unwrap_or_default(),
                csv_text(row.detail.as_deref().unwrap_or_default()),
                opt(row.rtt_ms),
                opt(row.tls_handshake_ms),
                rtts,
                row.cert_valid.map(|v| v.to_string()).unwrap_or_default(),
                opt(row.http_status),
            ]
        })
        .collect()
}

fn opt<T: ToString>(value: Option<T>) -> String {
    value.map(|v| v.to_string()).unwrap_or_default()
}

/// The runs of one target in a time range as CSV, produced one page at a time.
///
/// ```ignore
/// let mut csv = RunsCsv::new(store, target.id, target.row.name, from_ms, to_ms, tz);
/// while let Some(chunk) = csv.next_chunk().await? {
///     // send `chunk` (a Vec<u8>) to the client
/// }
/// ```
pub struct RunsCsv {
    store: Store,
    target_id: u32,
    target_name: String,
    tz: TimeZone,
    /// Start of the next page (inclusive).
    next_from_ms: i64,
    to_ms: i64,
    page_runs: usize,
    header_pending: bool,
    rows: u64,
    done: bool,
}

impl RunsCsv {
    /// Runs with `from_ms <= started <= to_ms` (Unix milliseconds, both inclusive).
    /// The header row is included; the time zone only affects `time_local`.
    pub fn new(
        store: Store,
        target_id: u32,
        target_name: String,
        from_ms: i64,
        to_ms: i64,
        tz: TimeZone,
    ) -> Self {
        Self {
            store,
            target_id,
            target_name,
            tz,
            next_from_ms: from_ms,
            to_ms,
            page_runs: PAGE_RUNS,
            header_pending: true,
            rows: 0,
            done: false,
        }
    }

    /// Leave out the header row (for appending a second target to the same file).
    pub fn without_header(mut self) -> Self {
        self.header_pending = false;
        self
    }

    /// Data rows (probe results) produced so far, without the header.
    pub fn rows(&self) -> u64 {
        self.rows
    }

    /// Runs per page (default [`PAGE_RUNS`]).
    pub fn with_page_runs(mut self, runs: usize) -> Self {
        self.page_runs = runs.max(1);
        self
    }

    /// The next chunk of CSV bytes (header first, then one chunk per page of runs),
    /// or `None` when everything was produced. A target without runs in the range
    /// yields just the header.
    ///
    /// # For the web layer
    /// An error can come at any chunk, and once the response headers are sent the
    /// status code can no longer change. So the handler must
    /// 1. **fetch the first chunk before sending the response headers**: a
    ///    database error at the start then becomes a proper 500 response, and
    /// 2. turn any **later error into a stream error** (an `Err` item in the body
    ///    stream) so the connection is aborted. Never end the body cleanly after
    ///    an error: the client would take a truncated file for a complete one.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, ExportError> {
        while !self.done {
            let page = self
                .store
                .runs_page(
                    self.target_id,
                    self.next_from_ms,
                    self.to_ms,
                    self.page_runs,
                )
                .await?;
            match page.last() {
                Some((last, _)) if page.len() >= self.page_runs => {
                    // Continue after the last run of this page.
                    match last.started_ms.checked_add(1) {
                        Some(next) => self.next_from_ms = next,
                        None => self.done = true,
                    }
                }
                _ => self.done = true,
            }

            let mut writer = csv_writer(Vec::new());
            if self.header_pending {
                writer.write_record(RUN_HEADER)?;
                self.header_pending = false;
            }
            for run in &page {
                for record in run_records(&self.target_name, run, &self.tz) {
                    self.rows += 1;
                    writer.write_record(&record)?;
                }
            }
            let bytes = writer.into_inner().map_err(|e| e.into_error())?;
            if !bytes.is_empty() {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    /// Write everything to `out`.
    pub async fn write_to(mut self, out: &mut impl Write) -> Result<(), ExportError> {
        while let Some(chunk) = self.next_chunk().await? {
            out.write_all(&chunk)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::checks::RunRecord;
    use crate::store::codes::{SubjectKind, Trigger};
    use crate::store::schema::ProbeResultV1;
    use crate::test_seed::*;

    async fn export(
        store: &Store,
        id: u32,
        from: i64,
        to: i64,
        tz: TimeZone,
        page: usize,
    ) -> String {
        let mut out = Vec::new();
        RunsCsv::new(store.clone(), id, "web".into(), from, to, tz)
            .with_page_runs(page)
            .write_to(&mut out)
            .await
            .unwrap();
        String::from_utf8(out).unwrap()
    }

    fn parse(text: &str) -> Vec<Vec<String>> {
        csv::ReaderBuilder::new()
            .has_headers(false)
            .from_reader(text.as_bytes())
            .records()
            .map(|r| r.unwrap().iter().map(str::to_owned).collect())
            .collect()
    }

    #[tokio::test]
    async fn header_is_stable_and_empty_range_gives_only_the_header() {
        let (_dir, store) = open();
        let t = target(&store, "web").await;
        let text = export(&store, t.id, 0, i64::MAX, TimeZone::UTC, 10).await;
        assert_eq!(
            text,
            "time_utc,time_local,target,trigger,subject,outcome,failure_reason,detail,\
             rtt_ms,tls_handshake_ms,ping_rtts,cert_valid,http_status\n"
        );
        assert_eq!(RUN_HEADER.len(), 13);
    }

    #[tokio::test]
    async fn rows_have_the_documented_format() {
        let (_dir, store) = open();
        let t = target(&store, "web").await;
        let ping = ProbeResultV1 {
            outcome: ProbeOutcome::Success.code(),
            failure: None,
            detail: None,
            rtt_ms: Some(12),
            tls_handshake_ms: None,
            ping_rtts_ms: vec![Some(12), Some(13), None],
            cert_valid: None,
            http_status: None,
        };
        let https = ProbeResultV1 {
            outcome: ProbeOutcome::Failure.code(),
            failure: Some(FailureReason::HandshakeReset.code()),
            detail: Some("connection reset".into()),
            rtt_ms: Some(20),
            tls_handshake_ms: Some(31),
            ping_rtts_ms: vec![],
            cert_valid: Some(false),
            http_status: Some(503),
        };
        store
            .save_run(RunRecord {
                target_id: t.id,
                started_ms: NOW_MS,
                finished_ms: NOW_MS + 5,
                trigger: Trigger::Retry,
                probes: vec![(SubjectKind::Ping, ping), (SubjectKind::Https, https)],
                subjects: vec![],
                remove_subjects: vec![],
                events: vec![],
            })
            .await
            .unwrap();
        let text = export(&store, t.id, 0, i64::MAX, TimeZone::UTC, 10).await;
        let rows = parse(&text);
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows[1],
            [
                "2023-11-14T22:13:20.000Z",
                "2023-11-14T22:13:20.000+00:00",
                "web",
                "retry",
                "ping",
                "success",
                "",
                "",
                "12",
                "",
                "12;13;-",
                "",
                ""
            ]
        );
        assert_eq!(
            rows[2][3..],
            [
                "retry",
                "https",
                "failure",
                "handshake_reset",
                "connection reset",
                "20",
                "31",
                "",
                "false",
                "503"
            ][..]
        );
    }

    #[tokio::test]
    async fn commas_quotes_and_newlines_in_detail_are_escaped() {
        let (_dir, store) = open();
        let t = target(&store, "web").await;
        let nasty = "a,b \"quoted\"\nsecond line";
        seed_run_with(&store, t.id, NOW_MS, Some(nasty)).await;
        let text = export(&store, t.id, 0, i64::MAX, TimeZone::UTC, 10).await;
        assert!(
            text.contains("\"a,b \"\"quoted\"\"\nsecond line\""),
            "{text}"
        );
        // A real CSV parser gets the original text back, and every row has the
        // same number of fields.
        let rows = parse(&text);
        assert_eq!(rows[1][7], nasty);
        assert!(rows.iter().all(|r| r.len() == RUN_HEADER.len()));
    }

    #[test]
    fn formula_prefixes_are_neutralised() {
        for bad in ["=1+1", "+1", "-1", "@SUM(A1)"] {
            assert_eq!(csv_text(bad), format!("'{bad}"));
        }
        for fine in ["", "web", "a=b", "'=x", " =x"] {
            assert_eq!(csv_text(fine), fine);
        }
    }

    #[tokio::test]
    async fn formulas_in_target_and_detail_are_quoted_but_numbers_are_not() {
        let (_dir, store) = open();
        let t = target(&store, "-web").await;
        seed_run_with(&store, t.id, NOW_MS, Some("=HYPERLINK(\"x\")")).await;
        let mut out = Vec::new();
        RunsCsv::new(
            store.clone(),
            t.id,
            t.row.name.clone(),
            0,
            i64::MAX,
            TimeZone::UTC,
        )
        .write_to(&mut out)
        .await
        .unwrap();
        let rows = parse(&String::from_utf8(out).unwrap());
        assert_eq!(rows[1][2], "'-web");
        assert_eq!(rows[1][7], "'=HYPERLINK(\"x\")");
        // Numeric columns and the `-` of a lost echo stay as they are.
        assert_eq!(rows[1][8], "5");
        assert_eq!(rows[1][10], "5");
    }

    #[tokio::test]
    async fn display_time_zone_only_changes_time_local() {
        let (_dir, store) = open();
        let t = target(&store, "web").await;
        seed_run(&store, t.id, NOW_MS).await;
        let tz = TimeZone::get("America/New_York").unwrap();
        let rows = parse(&export(&store, t.id, 0, i64::MAX, tz, 10).await);
        assert_eq!(rows[1][0], "2023-11-14T22:13:20.000Z");
        assert_eq!(rows[1][1], "2023-11-14T17:13:20.000-05:00");
    }

    #[tokio::test]
    async fn pages_cover_the_range_once_in_order_and_respect_the_bounds() {
        let (_dir, store) = open();
        let t = target(&store, "web").await;
        let other = target(&store, "other").await;
        for i in 0..7 {
            seed_run(&store, t.id, 1_000 + i).await;
        }
        seed_run(&store, other.id, 1_003).await;

        // 5 runs in the range, 2 per page: three chunks (header + 2 runs, 2 runs, 1 run).
        let mut csv = RunsCsv::new(
            store.clone(),
            t.id,
            "web".into(),
            1_001,
            1_005,
            TimeZone::UTC,
        )
        .with_page_runs(2);
        let mut chunks = Vec::new();
        while let Some(chunk) = csv.next_chunk().await.unwrap() {
            chunks.push(String::from_utf8(chunk).unwrap());
        }
        assert_eq!(chunks.len(), 3);
        let all = chunks.concat();
        let rows = parse(&all);
        assert_eq!(rows.len(), 1 + 5 * 2);
        let times: Vec<_> = rows[1..].iter().step_by(2).map(|r| r[0].clone()).collect();
        assert_eq!(times, (1_001..=1_005).map(format_utc).collect::<Vec<_>>());
        // Same result regardless of page size.
        assert_eq!(
            export(&store, t.id, 1_001, 1_005, TimeZone::UTC, 1000).await,
            all
        );
    }

    #[tokio::test]
    async fn without_header_appends() {
        let (_dir, store) = open();
        let t = target(&store, "web").await;
        seed_run(&store, t.id, NOW_MS).await;
        let mut out = Vec::new();
        RunsCsv::new(
            store.clone(),
            t.id,
            "web".into(),
            0,
            i64::MAX,
            TimeZone::UTC,
        )
        .without_header()
        .write_to(&mut out)
        .await
        .unwrap();
        assert!(!String::from_utf8(out).unwrap().contains("time_utc"));
    }
}
