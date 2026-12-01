//! `pingwin dump`: write everything to CSV files for offline analysis.
//!
//! The redb file cannot be opened by other tools, and not at all while `serve` runs
//! (redb locks it), so this opens the database directly like the other admin
//! commands: **`serve` must be stopped**. Opening goes through
//! [`admin::open_existing_store_in`], which turns a locked file into the "database in use,
//! stop `serve` first" message.
//!
//! Files written into the output directory (created if missing). **Existing files
//! of the same names are replaced.** Each file is written as `<name>.tmp` and the
//! four are renamed into place only after everything was written, so an error in
//! the middle never leaves a mix of old and new files (the `.tmp` files are
//! removed then). The database must already exist: a missing file is an error,
//! no empty one is created.
//!
//! Free-text cells starting with `=`, `+`, `-` or `@` get a `'` in front, like in
//! the runs export (see [`crate::export`]).
//!
//!
//! - `targets.csv`: the targets and their configuration.
//! - `runs.csv`: every probe result, same columns as the dashboard's CSV export
//!   (see [`crate::export`]); all targets in one file, oldest first per target.
//! - `events.csv`: the event log (state changes, notification events, ...).
//! - `notifications.csv`: delivery metadata (time, per-channel status, attempts,
//!   last error) and the message text. Secrets are never part of these rows: the
//!   notifier scrubs the bot token and passwords from error texts before storing
//!   them, and settings (which hold the encrypted credentials) are not dumped.
//!
//! `--from` / `--to` limit runs, events and notifications by time. `--target`
//! limits targets, runs and events to one target; notifications are not tied to a
//! target, so they are always dumped (within the time range).

use std::fs::File;
use std::io::BufWriter;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use clap::Args;
use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;

use crate::admin;
use crate::export::{self, RunsCsv, csv_text, csv_writer, format_local, format_utc};
use crate::notify::config::load_display_tz;
use crate::store::{Store, Target};

/// Rows read from the store per page.
const PAGE: usize = 1000;

#[derive(Debug, Args)]
pub struct DumpArgs {
    /// Directory to write the CSV files into (created if missing).
    #[arg(long, value_name = "DIR", default_value = "pingwin-dump")]
    out: PathBuf,
    /// Only data from this time on: `2026-01-31` (start of that day, UTC) or an
    /// RFC 3339 timestamp such as `2026-01-31T12:00:00Z`.
    #[arg(long, value_name = "TIME", value_parser = parse_from)]
    from: Option<i64>,
    /// Only data up to this time: `2026-01-31` (including that whole day, UTC) or
    /// an RFC 3339 timestamp.
    #[arg(long, value_name = "TIME", value_parser = parse_to)]
    to: Option<i64>,
    /// Only this target (by name). Notifications are not tied to a target and are
    /// always included.
    #[arg(long, value_name = "NAME")]
    target: Option<String>,
}

fn parse_from(text: &str) -> Result<i64, String> {
    parse_time(text, false)
}

fn parse_to(text: &str) -> Result<i64, String> {
    parse_time(text, true)
}

/// A date (`YYYY-MM-DD`, UTC) or an RFC 3339 timestamp, as Unix milliseconds. For
/// `end_of_day`, a bare date means the last millisecond of that day.
fn parse_time(text: &str, end_of_day: bool) -> Result<i64, String> {
    let text = text.trim();
    if let Ok(date) = text.parse::<Date>() {
        let start_ms = date
            .to_zoned_datetime(TimeZone::UTC)
            .map_err(|e| format!("bad date `{text}`: {e}"))?
            .timestamp()
            .as_millisecond();
        return Ok(if end_of_day {
            start_ms + 86_400_000 - 1
        } else {
            start_ms
        });
    }
    text.parse::<Timestamp>()
        .map(|ts| ts.as_millisecond())
        .map_err(|_| {
            format!("expected a date like 2026-01-31 or an RFC 3339 time like 2026-01-31T12:00:00Z, got `{text}`")
        })
}

/// What was written, for the summary line.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub targets: u64,
    pub runs: u64,
    pub events: u64,
    pub notifications: u64,
}

/// `pingwin dump`
pub async fn run(args: DumpArgs) -> anyhow::Result<()> {
    run_in(args, admin::data_dir()).await
}

/// [`run`] for the database in `data_dir`.
async fn run_in(args: DumpArgs, data_dir: PathBuf) -> anyhow::Result<()> {
    let store = admin::open_existing_store_in(data_dir).await?;
    let tz = load_display_tz(&store).await;
    let from = args.from.unwrap_or(i64::MIN);
    let to = args.to.unwrap_or(i64::MAX);
    if from > to {
        bail!("--from is after --to");
    }
    let summary = dump_to(&store, &args.out, from, to, args.target.as_deref(), &tz).await?;
    println!(
        "wrote {} targets, {} probe results, {} events and {} notifications to {}",
        summary.targets,
        summary.runs,
        summary.events,
        summary.notifications,
        args.out.display()
    );
    Ok(())
}

const FILES: [&str; 4] = ["targets.csv", "runs.csv", "events.csv", "notifications.csv"];

fn tmp_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.tmp"))
}

/// Write the four files into `dir`. Times are Unix milliseconds, both bounds
/// inclusive. Files are written under a `.tmp` name and renamed at the end; on an
/// error the `.tmp` files are removed and existing dump files stay as they were.
pub async fn dump_to(
    store: &Store,
    dir: &Path,
    from_ms: i64,
    to_ms: i64,
    only_target: Option<&str>,
    tz: &TimeZone,
) -> anyhow::Result<Summary> {
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let result = write_files(store, dir, from_ms, to_ms, only_target, tz).await;
    if result.is_err() {
        for name in FILES {
            // Best effort: the file may not exist yet.
            let _ = std::fs::remove_file(tmp_path(dir, name));
        }
        return result;
    }
    for name in FILES {
        let from = tmp_path(dir, name);
        let to = dir.join(name);
        std::fs::rename(&from, &to).with_context(|| format!("cannot write {}", to.display()))?;
    }
    result
}

async fn write_files(
    store: &Store,
    dir: &Path,
    from_ms: i64,
    to_ms: i64,
    only_target: Option<&str>,
    tz: &TimeZone,
) -> anyhow::Result<Summary> {
    let all_targets = store.list_targets().await?;
    // Looked up like target names are made unique (trimmed, case-insensitive).
    let targets: Vec<Target> = match only_target {
        Some(name) => match store.get_target_by_name(name).await? {
            Some(target) => vec![target],
            None => bail!("no target named \"{name}\""),
        },
        None => all_targets.clone(),
    };
    let name_of = |id: Option<u32>| -> String {
        match id {
            None => String::new(),
            Some(id) => all_targets
                .iter()
                .find(|t| t.id == id)
                .map_or_else(|| format!("#{id}"), |t| t.row.name.clone()),
        }
    };

    let mut summary = Summary::default();
    let create = |name: &str| -> anyhow::Result<BufWriter<File>> {
        let path = tmp_path(dir, name);
        let file =
            File::create(&path).with_context(|| format!("cannot write {}", path.display()))?;
        Ok(BufWriter::new(file))
    };

    // targets.csv
    {
        let mut w = csv_writer(create("targets.csv")?);
        w.write_record([
            "id",
            "name",
            "host",
            "enabled",
            "interval_secs",
            "ssh_port",
            "https_port",
            "https_sni",
            "https_get",
            "retry_delay_secs",
            "retry_count",
            "created_utc",
            "created_local",
        ])?;
        for t in &targets {
            let r = &t.row;
            w.write_record([
                t.id.to_string(),
                csv_text(&r.name),
                csv_text(&r.host),
                r.enabled.to_string(),
                r.interval_secs.to_string(),
                opt(r.ssh_port),
                opt(r.https_port),
                csv_text(r.https_sni.as_deref().unwrap_or_default()),
                r.https_get.to_string(),
                opt(r.retry_delay_secs),
                opt(r.retry_count),
                format_utc(r.created_ms),
                format_local(r.created_ms, tz),
            ])?;
            summary.targets += 1;
        }
        w.flush()?;
    }

    // runs.csv: one file for all targets, the header only once.
    {
        use std::io::Write;
        let mut out = create("runs.csv")?;
        let mut header = true;
        for t in &targets {
            let mut csv = RunsCsv::new(
                store.clone(),
                t.id,
                t.row.name.clone(),
                from_ms,
                to_ms,
                tz.clone(),
            );
            if !header {
                csv = csv.without_header();
            }
            header = false;
            while let Some(chunk) = csv.next_chunk().await? {
                out.write_all(&chunk)?;
            }
            summary.runs += csv.rows();
        }
        if header {
            // No targets at all: still write the header so the file is valid.
            let mut w = csv_writer(&mut out);
            w.write_record(export::RUN_HEADER)?;
            w.flush()?;
        }
        out.flush()?;
    }

    // events.csv
    {
        let mut w = csv_writer(create("events.csv")?);
        w.write_record([
            "time_utc",
            "time_local",
            "target",
            "kind",
            "subject",
            "from_state",
            "to_state",
            "reason",
            "message",
        ])?;
        let only_id = only_target.and_then(|_| targets.first().map(|t| t.id));
        let mut after = None;
        loop {
            let page = store.events_page(after, from_ms, to_ms, PAGE).await?;
            let Some(last) = page.last() else { break };
            after = Some((last.time_ms, last.seq));
            for e in &page {
                if only_id.is_some_and(|id| e.target_id != Some(id)) {
                    continue;
                }
                w.write_record([
                    format_utc(e.time_ms),
                    format_local(e.time_ms, tz),
                    csv_text(&name_of(e.target_id)),
                    e.kind.label().to_owned(),
                    e.subject.map(|s| s.label().to_owned()).unwrap_or_default(),
                    e.from_state
                        .map(|s| s.label().to_owned())
                        .unwrap_or_default(),
                    e.to_state.map(|s| s.label().to_owned()).unwrap_or_default(),
                    e.reason.map(|r| r.label().to_owned()).unwrap_or_default(),
                    csv_text(&e.message),
                ])?;
                summary.events += 1;
            }
        }
        w.flush()?;
    }

    // notifications.csv
    {
        let mut w = csv_writer(create("notifications.csv")?);
        w.write_record([
            "id",
            "created_utc",
            "created_local",
            "telegram_status",
            "email_status",
            "telegram_attempts",
            "email_attempts",
            "delivered_utc",
            "last_error",
            "message",
        ])?;
        let mut after_id = 0;
        loop {
            let page = store.notifications_page(after_id, PAGE).await?;
            let Some((last_id, _)) = page.last() else {
                break;
            };
            after_id = *last_id;
            for (id, n) in &page {
                if n.created_ms < from_ms || n.created_ms > to_ms {
                    continue;
                }
                w.write_record([
                    id.to_string(),
                    format_utc(n.created_ms),
                    format_local(n.created_ms, tz),
                    n.telegram().label().to_owned(),
                    n.email().label().to_owned(),
                    n.telegram_attempts.to_string(),
                    n.email_attempts.to_string(),
                    n.delivered_ms.map(format_utc).unwrap_or_default(),
                    csv_text(n.last_error.as_deref().unwrap_or_default()),
                    csv_text(&n.message),
                ])?;
                summary.notifications += 1;
            }
        }
        w.flush()?;
    }

    Ok(summary)
}

fn opt<T: ToString>(value: Option<T>) -> String {
    value.map(|v| v.to_string()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::codes::{ChannelStatus, SubjectKind};
    use crate::test_seed::*;

    fn read(dir: &Path, name: &str) -> Vec<Vec<String>> {
        csv::ReaderBuilder::new()
            .has_headers(false)
            .from_path(dir.join(name))
            .unwrap()
            .records()
            .map(|r| r.unwrap().iter().map(str::to_owned).collect())
            .collect()
    }

    async fn seeded() -> (tempfile::TempDir, Store) {
        let (dir, store) = open();
        let a = target(&store, "web").await;
        let b = target(&store, "db").await;
        seed_run(&store, a.id, NOW_MS - 2 * DAY_MS).await;
        seed_run_with(&store, a.id, NOW_MS, Some("x,\"y\"")).await;
        seed_run(&store, b.id, NOW_MS - DAY_MS).await;
        state_event(&store, NOW_MS - DAY_MS, a.id, SubjectKind::Ping).await;
        state_event(&store, NOW_MS, b.id, SubjectKind::Ssh).await;
        notification(
            &store,
            NOW_MS,
            ChannelStatus::Delivered,
            ChannelStatus::NotUsed,
        )
        .await;
        (dir, store)
    }

    #[tokio::test]
    async fn writes_all_four_files() {
        let (_dir, store) = seeded().await;
        let out = tempfile::tempdir().unwrap();
        let dest = out.path().join("nested").join("dump");
        let summary = dump_to(&store, &dest, i64::MIN, i64::MAX, None, &TimeZone::UTC)
            .await
            .unwrap();
        assert_eq!(
            summary,
            Summary {
                targets: 2,
                runs: 6,
                events: 2,
                notifications: 1
            }
        );

        let targets = read(&dest, "targets.csv");
        assert_eq!(targets.len(), 3);
        assert_eq!(targets[0][..3], ["id", "name", "host"]);
        assert_eq!(targets[1][..4], ["1", "web", "192.0.2.1", "true"]);

        let runs = read(&dest, "runs.csv");
        assert_eq!(runs.len(), 7);
        assert_eq!(runs[0], export::RUN_HEADER);
        // Header exactly once; web's two runs first (oldest first), then db's.
        assert_eq!(runs.iter().filter(|r| r[0] == "time_utc").count(), 1);
        let targets_col: Vec<_> = runs[1..].iter().map(|r| r[2].as_str()).collect();
        assert_eq!(targets_col, ["web", "web", "web", "web", "db", "db"]);
        assert_eq!(runs[3][7], "x,\"y\"");

        let events = read(&dest, "events.csv");
        assert_eq!(events.len(), 3);
        assert_eq!(
            events[1][2..8],
            ["web", "state_change", "ping", "online", "offline", ""]
        );
        assert_eq!(events[2][2], "db");

        let notes = read(&dest, "notifications.csv");
        assert_eq!(notes.len(), 2);
        assert_eq!(notes[1][0], "1");
        assert_eq!(notes[1][3..5], ["delivered", "not_used"]);
        assert!(notes[1][9].starts_with("message at"));
    }

    #[tokio::test]
    async fn target_and_time_filters() {
        let (_dir, store) = seeded().await;
        let out = tempfile::tempdir().unwrap();
        let summary = dump_to(
            &store,
            out.path(),
            NOW_MS - DAY_MS - 1,
            NOW_MS - 1,
            Some("WEB"),
            &TimeZone::UTC,
        )
        .await
        .unwrap();
        // web's runs: only the one at -2d is out, the one at +0 too; none in range.
        assert_eq!(summary.targets, 1);
        assert_eq!(summary.runs, 0);
        // The event of web at -1d is in range; db's event at 0 is not.
        assert_eq!(summary.events, 1);
        // The notification is at NOW_MS: outside.
        assert_eq!(summary.notifications, 0);
        assert_eq!(read(out.path(), "runs.csv").len(), 1);

        let err = dump_to(
            &store,
            out.path(),
            i64::MIN,
            i64::MAX,
            Some("nope"),
            &TimeZone::UTC,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("no target named"), "{err}");
    }

    #[test]
    fn time_arguments() {
        assert_eq!(parse_from("2023-11-14"), Ok(1_699_920_000_000));
        assert_eq!(parse_to("2023-11-14"), Ok(1_700_006_399_999));
        assert_eq!(parse_to("2023-11-14T22:13:20Z"), Ok(NOW_MS));
        assert!(parse_from("yesterday").is_err());
    }

    fn args(out: PathBuf) -> DumpArgs {
        DumpArgs {
            out,
            from: None,
            to: None,
            target: None,
        }
    }

    /// Through the real entry point, with a `serve`-like process holding the file.
    #[tokio::test]
    async fn locked_database_gives_the_clear_message() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pingwin.redb");
        let _serving = Store::open(&path).unwrap();
        let out = tempfile::tempdir().unwrap();
        let err = run_in(args(out.path().join("d")), dir.path().to_owned())
            .await
            .unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("in use") && text.contains("serve"), "{text}");
        assert!(!out.path().join("d").join("targets.csv").exists());
    }

    #[tokio::test]
    async fn a_missing_database_is_an_error_and_not_created() {
        let dir = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        let err = run_in(args(out.path().to_owned()), dir.path().to_owned())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no database"), "{err}");
        assert!(!dir.path().join("pingwin.redb").exists());
    }

    #[tokio::test]
    async fn the_entry_point_dumps_an_existing_database() {
        let (dir, store) = seeded().await;
        drop(store);
        let out = tempfile::tempdir().unwrap();
        run_in(args(out.path().to_owned()), dir.path().to_owned())
            .await
            .unwrap();
        assert_eq!(read(out.path(), "targets.csv").len(), 3);
    }

    #[tokio::test]
    async fn target_name_is_looked_up_like_uniqueness() {
        let (_dir, store) = seeded().await;
        let out = tempfile::tempdir().unwrap();
        // Trimmed and case-insensitive.
        let summary = dump_to(
            &store,
            out.path(),
            i64::MIN,
            i64::MAX,
            Some("  Web "),
            &TimeZone::UTC,
        )
        .await
        .unwrap();
        assert_eq!(summary.targets, 1);
    }

    #[tokio::test]
    async fn files_are_replaced_and_no_tmp_files_remain() {
        let (_dir, store) = seeded().await;
        let out = tempfile::tempdir().unwrap();
        for name in FILES {
            std::fs::write(out.path().join(name), "old").unwrap();
        }
        dump_to(&store, out.path(), i64::MIN, i64::MAX, None, &TimeZone::UTC)
            .await
            .unwrap();
        assert_eq!(read(out.path(), "targets.csv")[0][0], "id");
        let mut names: Vec<_> = std::fs::read_dir(out.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names,
            ["events.csv", "notifications.csv", "runs.csv", "targets.csv"]
        );
    }

    #[tokio::test]
    async fn a_failed_dump_leaves_existing_files_alone() {
        let (_dir, store) = seeded().await;
        let out = tempfile::tempdir().unwrap();
        for name in FILES {
            std::fs::write(out.path().join(name), "old").unwrap();
        }
        // Unknown target: fails before anything is written.
        let err = dump_to(
            &store,
            out.path(),
            i64::MIN,
            i64::MAX,
            Some("nope"),
            &TimeZone::UTC,
        )
        .await;
        assert!(err.is_err());
        // Make a later file impossible to create: a directory in the way of the tmp
        // name of events.csv fails the dump after targets and runs were written.
        std::fs::create_dir(out.path().join("events.csv.tmp")).unwrap();
        let err = dump_to(&store, out.path(), i64::MIN, i64::MAX, None, &TimeZone::UTC).await;
        assert!(err.is_err());
        for name in FILES {
            assert_eq!(
                std::fs::read_to_string(out.path().join(name)).unwrap(),
                "old"
            );
        }
        assert!(!out.path().join("targets.csv.tmp").exists());
        assert!(!out.path().join("runs.csv.tmp").exists());
    }

    #[tokio::test]
    async fn formulas_in_free_text_are_quoted() {
        let (_dir, store) = open();
        target(&store, "=evil").await;
        let out = tempfile::tempdir().unwrap();
        dump_to(&store, out.path(), i64::MIN, i64::MAX, None, &TimeZone::UTC)
            .await
            .unwrap();
        assert_eq!(read(out.path(), "targets.csv")[1][1], "'=evil");
    }
}
