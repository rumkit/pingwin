//! Temporary command-line management of targets: `pingwin target add|list|rm` and
//! `pingwin history`. They exist until the dashboard (milestone 6) can do this.
//!
//! They open the database file directly. redb takes an exclusive lock on the file,
//! so they only work while `pingwin serve` is **stopped**; otherwise opening fails
//! with a message saying so ([`StoreError::AlreadyOpen`]). A target added here is
//! picked up by `serve` when it starts.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Args, Subcommand};

use crate::config;
use crate::scheduler::{Clock, SystemClock};
use crate::state::Status;
use crate::store::codes::{ProbeOutcome, SubjectKind};
use crate::store::schema::TargetV1;
use crate::store::{ProbeEntry, Store, Target};

#[derive(Debug, Subcommand)]
pub enum TargetCommand {
    /// Add a target. Needs `serve` to be stopped.
    Add(AddArgs),
    /// List targets and their current states.
    List,
    /// Remove a target and its history.
    Rm {
        /// Name of the target.
        name: String,
    },
}

#[derive(Debug, Args)]
pub struct AddArgs {
    /// Unique display name.
    #[arg(long)]
    name: String,
    /// IP address (v4 or v6) or host name.
    #[arg(long)]
    host: String,
    /// Time between checks, e.g. `5m`, `1h`, `1d` (5 minutes to 7 days).
    #[arg(long, default_value = "1h", value_parser = parse_interval)]
    interval: Duration,
    /// Also probe SSH, on PORT (default 22).
    #[arg(long, value_name = "PORT", num_args = 0..=1, default_missing_value = "22")]
    ssh: Option<u16>,
    /// Also probe HTTPS, on PORT (default 443).
    #[arg(long, value_name = "PORT", num_args = 0..=1, default_missing_value = "443")]
    https: Option<u16>,
    /// TLS server name (SNI) and Host header for HTTPS; default: the host.
    #[arg(long, value_name = "NAME", requires = "https")]
    sni: Option<String>,
    /// With --https: also send `GET /` and record the status code.
    #[arg(long, requires = "https")]
    get: bool,
}

#[derive(Debug, Args)]
pub struct HistoryArgs {
    /// Name of the target.
    name: String,
    /// Number of checks to show, newest first.
    #[arg(long, default_value_t = 20)]
    limit: usize,
}

/// Parse `90s`, `5m`, `1h`, `7d`. A bare number means seconds. The allowed range
/// is checked when the target is stored.
fn parse_interval(text: &str) -> Result<Duration, String> {
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (digits, unit) = text.split_at(split);
    let n: u64 = digits
        .parse()
        .map_err(|_| format!("expected a number with a unit like 5m, 1h or 1d, got `{text}`"))?;
    let unit_secs = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(format!("unknown unit `{unit}`: use s, m, h or d")),
    };
    Ok(Duration::from_secs(n.saturating_mul(unit_secs)))
}

/// Open the database in `PINGWIN_DATA_DIR` (default `/data`). Shared with the
/// `notify-config` / `notify-test` commands. A locked file gives
/// [`StoreError::AlreadyOpen`], whose message says to stop `serve`.
pub async fn open_store(create_dir: bool) -> anyhow::Result<Store> {
    let dir = data_dir();
    if create_dir {
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("cannot create {}", dir.display()))?;
    }
    let path = dir.join("pingwin.redb");
    tokio::task::spawn_blocking(move || Store::open(&path))
        .await?
        .with_context(|| format!("cannot open the database in {}", dir.display()))
}

/// `PINGWIN_DATA_DIR` (default `/data`).
pub fn data_dir() -> PathBuf {
    config::data_dir_from_lookup(|name| std::env::var(name).ok())
}

/// Like [`open_store`] for a database that must already exist in `dir`: a missing
/// file is an error, instead of `Store::open` creating an empty database. For
/// read-only commands such as `dump`, where a typo in `PINGWIN_DATA_DIR` should be
/// reported, not answered with an empty result.
pub async fn open_existing_store_in(dir: PathBuf) -> anyhow::Result<Store> {
    let path = dir.join("pingwin.redb");
    if !path.is_file() {
        bail!(
            "there is no database at {} (is PINGWIN_DATA_DIR set correctly?)",
            path.display()
        );
    }
    tokio::task::spawn_blocking(move || Store::open(&path))
        .await?
        .with_context(|| format!("cannot open the database in {}", dir.display()))
}

/// `pingwin reset-secrets`: delete the encrypted values (bot token, SMTP password, proxy
/// URL) from the database, keeping every other channel setting.
///
/// This never decrypts anything, so it works without a valid key file; that is the
/// whole point, it is the way out when the key is lost. It is a command and not an
/// environment flag on purpose: a flag would stay set and wipe the secrets again on
/// every later start. The key file is not touched.
pub async fn reset_secrets() -> anyhow::Result<()> {
    let store = open_existing_store_in(data_dir()).await?;
    let cleared = crate::notify::config::clear_secrets(&store).await?;
    if cleared.is_empty() {
        println!("No encrypted values were stored; nothing to reset.");
    } else {
        println!("Cleared the encrypted values of:");
        for name in cleared {
            println!("  {name}");
        }
        println!(
            "Other settings were kept. Start pingwin again (a new key file is created if              the old one is missing) and enter the secrets again."
        );
    }
    Ok(())
}

/// `pingwin target ...`
pub async fn target(command: TargetCommand) -> anyhow::Result<()> {
    match command {
        TargetCommand::Add(args) => add(args).await,
        TargetCommand::List => list().await,
        TargetCommand::Rm { name } => remove(&name).await,
    }
}

async fn add(args: AddArgs) -> anyhow::Result<()> {
    let store = open_store(true).await?;
    let interval_secs = u32::try_from(args.interval.as_secs()).unwrap_or(u32::MAX);
    let row = TargetV1 {
        name: args.name,
        host: args.host,
        enabled: true,
        interval_secs,
        ssh_port: args.ssh,
        https_port: args.https,
        https_sni: args.sni,
        https_get: args.get,
        retry_delay_secs: None,
        retry_count: None,
        created_ms: SystemClock.now_ms(),
    };
    let target = store.create_target(row).await?;
    println!(
        "added target {} (id {}); it is checked when `pingwin serve` starts",
        target.row.name, target.id
    );
    Ok(())
}

async fn list() -> anyhow::Result<()> {
    let store = open_store(false).await?;
    let targets = store.list_targets().await?;
    if targets.is_empty() {
        println!("no targets; add one with `pingwin target add --name N --host H`");
    }
    for target in targets {
        let subjects = store.subjects(target.id).await?;
        let last = store.last_check(target.id).await?;
        println!(
            "{}",
            format_target(&target, &subjects, last.map(|c| c.started_ms))
        );
    }
    Ok(())
}

fn format_target(
    target: &Target,
    subjects: &[(SubjectKind, crate::store::schema::SubjectV1)],
    last_check_ms: Option<i64>,
) -> String {
    let row = &target.row;
    let mut services = String::new();
    if let Some(port) = row.ssh_port {
        services.push_str(&format!(" ssh:{port}"));
    }
    if let Some(port) = row.https_port {
        services.push_str(&format!(" https:{port}"));
    }
    let states: Vec<String> = subjects
        .iter()
        .map(|(kind, s)| format!("{}={:?}", kind.label(), Status::from_row(s).state).to_lowercase())
        .collect();
    let states = if states.is_empty() {
        "not checked yet".to_owned()
    } else {
        states.join(" ")
    };
    format!(
        "{:>3}  {}  {}{}  every {}s{}  [{}]  last check: {}",
        target.id,
        row.name,
        row.host,
        services,
        row.interval_secs,
        if row.enabled { "" } else { "  (disabled)" },
        states,
        last_check_ms.map_or_else(|| "never".to_owned(), format_utc),
    )
}

async fn remove(name: &str) -> anyhow::Result<()> {
    let store = open_store(false).await?;
    let Some(target) = store.get_target_by_name(name).await? else {
        bail!("no target named \"{name}\"");
    };
    store.delete_target(target.id).await?;
    println!("removed target {} and its history", target.row.name);
    Ok(())
}

/// `pingwin history <name>`
pub async fn history(args: HistoryArgs) -> anyhow::Result<()> {
    let store = open_store(false).await?;
    let Some(target) = store.get_target_by_name(&args.name).await? else {
        bail!("no target named \"{}\"", args.name);
    };
    // Runs come with their probe results from one read transaction; `limit` counts
    // runs, newest first.
    let runs = store
        .runs_between(target.id, i64::MIN, i64::MAX, args.limit)
        .await?;
    if runs.is_empty() {
        println!("{}: no checks yet", target.row.name);
        return Ok(());
    }
    println!("{} ({})", target.row.name, target.row.host);
    for (check, probes) in runs {
        println!(
            "{}  {}",
            format_utc(check.started_ms),
            check.trigger.label()
        );
        for probe in probes {
            println!("  {}", format_probe(&probe));
        }
    }
    Ok(())
}

/// One probe on one line: `ssh    failure  refused             12 ms`.
fn format_probe(probe: &ProbeEntry) -> String {
    let row = &probe.row;
    let reason = row
        .failure
        .map(|code| crate::store::codes::FailureReason::from_code(code).label())
        .unwrap_or("");
    let mut timing = row.rtt_ms.map_or_else(String::new, |ms| format!("{ms} ms"));
    if let Some(ms) = row.tls_handshake_ms {
        timing.push_str(&format!(" + {ms} ms tls"));
    }
    if let Some(status) = row.http_status {
        timing.push_str(&format!(", HTTP {status}"));
    }
    format!(
        "{:<6} {:<8} {:<19} {}",
        probe.kind.label(),
        ProbeOutcome::from_code(row.outcome).label(),
        reason,
        timing
    )
    .trim_end()
    .to_owned()
}

/// `2026-11-30 12:00:03 UTC` from Unix milliseconds.
pub fn format_utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let time = secs.rem_euclid(86_400);
    // Days since 1970-01-01 to a calendar date (Howard Hinnant's civil_from_days).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        time / 3600,
        time % 3600 / 60,
        time % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::schema::ProbeResultV1;
    use clap::Parser;

    #[test]
    fn intervals_parse() {
        assert_eq!(parse_interval("5m"), Ok(Duration::from_secs(300)));
        assert_eq!(parse_interval("1h"), Ok(Duration::from_secs(3600)));
        assert_eq!(parse_interval("2d"), Ok(Duration::from_secs(172_800)));
        assert_eq!(parse_interval("90"), Ok(Duration::from_secs(90)));
        assert!(parse_interval("h").is_err());
        assert!(parse_interval("5x").is_err());
        assert!(parse_interval("").is_err());
    }

    #[test]
    fn utc_formatting() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc(1_700_000_000_000), "2023-11-14 22:13:20 UTC");
        assert_eq!(format_utc(951_782_400_000), "2000-02-29 00:00:00 UTC");
        assert_eq!(format_utc(-1000), "1969-12-31 23:59:59 UTC");
    }

    #[test]
    fn probe_lines() {
        let row = ProbeResultV1 {
            outcome: ProbeOutcome::Failure.code(),
            failure: Some(crate::store::codes::FailureReason::Refused.code()),
            detail: None,
            rtt_ms: None,
            tls_handshake_ms: None,
            ping_rtts_ms: vec![],
            cert_valid: None,
            http_status: None,
        };
        let probe = ProbeEntry {
            started_ms: 0,
            kind: SubjectKind::Ssh,
            row: row.clone(),
        };
        assert_eq!(format_probe(&probe), "ssh    failure  refused");
        let https = ProbeEntry {
            started_ms: 0,
            kind: SubjectKind::Https,
            row: ProbeResultV1 {
                outcome: ProbeOutcome::Success.code(),
                failure: None,
                rtt_ms: Some(12),
                tls_handshake_ms: Some(18),
                http_status: Some(301),
                ..row
            },
        };
        assert_eq!(
            format_probe(&https),
            "https  success                      12 ms + 18 ms tls, HTTP 301"
        );
    }

    #[test]
    fn add_arguments() {
        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            args: AddArgs,
        }
        let a = Cli::try_parse_from([
            "x", "--name", "n", "--host", "h", "--ssh", "--https", "8443",
        ])
        .unwrap()
        .args;
        assert_eq!(
            (a.interval, a.ssh, a.https),
            (Duration::from_secs(3600), Some(22), Some(8443))
        );
        assert!(Cli::try_parse_from(["x", "--name", "n", "--host", "h", "--get"]).is_err());
    }
}
