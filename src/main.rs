//! pingwin: a small self-hosted reachability monitor.
//!
//! `main` parses the command line and dispatches to a subcommand. Only `serve`
//! loads the full configuration (with secrets); the helper subcommands do not need it.

mod admin;
mod commands;
mod config;
mod crypto;
mod dump;
#[allow(dead_code, reason = "the web route wraps it in the web milestone")]
mod export;
mod keyfile;
mod logging;
// The wired parts are used by `serve`; the rest of the notifier API (queue view, test
// sends, settings forms) is for the dashboard (milestone 6).
#[allow(dead_code, reason = "notifier API for the dashboard (milestone 6)")]
mod notify;
mod probe;
mod retention;
mod scheduler;
mod state;
mod store;
#[cfg(test)]
mod test_seed;
mod web;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::{Parser, Subcommand};

use config::{Config, LogFormat};
use notify::Notifier;
use notify::wiring::{NotifySink, StoreSummary};
use store::Store;

/// How long `serve` waits at shutdown for alerts that are still being sent. An alert
/// being sent is already in the persistent queue, so a timeout does not lose it.
const NOTIFY_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Parser)]
#[command(name = "pingwin", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the monitor and web dashboard (default).
    Serve,
    /// Exit 0 if the local web server responds (used by Docker HEALTHCHECK).
    Healthcheck,
    /// Probe a host once (ping, optionally SSH/HTTPS) and print a report.
    ///
    /// Exits 0 if every probe succeeded, 1 otherwise. Needs no configuration.
    Probe(commands::ProbeArgs),
    /// Configure the Telegram / email channels (temporary until the dashboard forms).
    ///
    /// Opens the database directly, so `serve` must be stopped.
    NotifyConfig(notify::cli::ConfigArgs),
    /// Send a test message through one channel using the saved settings.
    NotifyTest(notify::cli::TestArgs),
    /// Add, list or remove targets (temporary, until the dashboard can).
    ///
    /// Opens the database directly, so `serve` must be stopped.
    #[command(subcommand)]
    Target(admin::TargetCommand),
    /// Delete the stored Telegram token, SMTP password and proxy URL.
    ///
    /// Use it when the encryption key file is lost: `serve` refuses to start until the
    /// key is restored or the secrets are reset. Other settings are kept. Needs no key.
    /// Opens the database directly, so `serve` must be stopped.
    ResetSecrets,
    /// Show the recent checks of a target (temporary; `serve` must be stopped).
    History(admin::HistoryArgs),
    /// Write targets, probe results, events and notifications to CSV files.
    ///
    /// Opens the database directly, so `serve` must be stopped.
    Dump(dump::DumpArgs),
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => serve().await,
        Command::Healthcheck => {
            let listen = config::listen_from_lookup(|name| std::env::var(name).ok())?;
            let result = commands::healthcheck(config::local_connect_addr(listen)).await;
            if let Err(e) = result {
                // One short line for `docker inspect`; `{:#}` joins the error chain.
                eprintln!("healthcheck failed: {e:#}");
                std::process::exit(1);
            }
            Ok(())
        }
        Command::Target(command) => admin::target(command).await,
        Command::History(args) => admin::history(args).await,
        Command::ResetSecrets => admin::reset_secrets().await,
        Command::Dump(args) => dump::run(args).await,
        Command::Probe(args) => {
            if !commands::probe(args).await? {
                std::process::exit(1);
            }
            Ok(())
        }
        Command::NotifyConfig(args) => notify::cli::run_config(args).await,
        Command::NotifyTest(args) => {
            if !notify::cli::run_test(args).await? {
                std::process::exit(1);
            }
            Ok(())
        }
    }
}

async fn serve() -> anyhow::Result<()> {
    // Logging first, so everything after it (including config errors) is logged in
    // the chosen format. Only an invalid PINGWIN_LOG_FORMAT itself is reported as
    // plain text, because there is no logger yet at that point.
    logging::init(LogFormat::from_lookup(|name| std::env::var(name).ok())?);

    // Report fatal errors through the logger rather than returning them to `main`,
    // which would print them as plain text (not JSON) to stderr.
    if let Err(e) = run_server().await {
        // `{:#}` joins the error chain into one line.
        tracing::error!(error = %format_args!("{e:#}"), "fatal error, exiting");
        std::process::exit(1);
    }
    Ok(())
}

/// Everything `serve` does after the logger is installed.
async fn run_server() -> anyhow::Result<()> {
    let mut config = Config::from_env()?;
    // Hash the password now and drop the plain text: from here on only the hash
    // exists. argon2 is CPU heavy, so it runs on the blocking pool.
    let password = config.take_password();
    let password_hash =
        tokio::task::spawn_blocking(move || web::hash_password(password.expose())).await??;
    // Only non-secret fields are logged here; secrets are `Secret<_>` anyway.
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        listen = %config.listen,
        data_dir = %config.data_dir.display(),
        allow_http = config.allow_http,
        "starting pingwin"
    );

    let db_path = config.db_path();
    // Opening runs the migrations, which is blocking file I/O: keep it off the
    // async worker threads.
    // At this point the store is the only handle to the database, which is what
    // redb's compaction needs (see `retention`): compact now if the last retention
    // run asked for it.
    let (store, compacted) = tokio::task::spawn_blocking(move || {
        let mut store = Store::open(&db_path)?;
        // A failing compaction must not stop the service (with `restart:
        // unless-stopped` that would be a crash loop): the store is still fine,
        // so keep it, and let the store count the failed attempts and give up.
        let compacted = store.compact_if_requested();
        Ok::<_, store::StoreError>((store, compacted))
    })
    .await?
    .with_context(|| format!("cannot open database in {}", config.data_dir.display()))?;
    match compacted {
        Ok(Some((before, after))) => tracing::info!(before, after, "database file compacted"),
        Ok(None) => {}
        Err(e) => tracing::warn!(error = %e, "database compaction failed, starting anyway"),
    }
    tracing::info!(
        schema_version = store.schema_version().await?,
        "database ready"
    );

    // The two keys that are not configuration: the session signing secret (in the
    // database, created on first start) and the encryption key (in the key file).
    // Opening the key file refuses to continue if stored secrets cannot be decrypted.
    let session_secret = store.session_secret().await?;
    let encryption_key = keyfile::load_or_create(&store, &config.key_file).await?;
    let auth = web::AuthSecrets {
        password_hash,
        session_secret,
    };

    // Notifications: the notifier, its background task (queue retries and the daily
    // heartbeat) and the sink that feeds it from the scheduler (see `notify::wiring`).
    let notifier = Notifier::new(store.clone(), encryption_key);
    let web_notifier = notifier.clone();
    let background = notifier.spawn_background(StoreSummary(store.clone()));
    let (sink, consumer) = NotifySink::start(notifier);

    // The scheduler runs checks in the background. Its handle is how the web layer
    // will add targets and press "check now" (milestone 6); for now it only supplies
    // the next-check times shown on the overview.
    let scheduler = scheduler::start(scheduler::Deps {
        sink: Arc::new(sink),
        ..scheduler::Deps::production(store.clone())
    })
    .await?;
    let scheduler_handle = scheduler.handle();
    // Daily deletion of history older than `retention_days`.
    let retention = retention::spawn(
        store.clone(),
        Arc::new(scheduler::SystemClock),
        retention::FIRST_RUN_DELAY,
        retention::RUN_PERIOD,
        retention::Options::default(),
    );

    let served = web::serve(
        &config,
        auth,
        store,
        scheduler_handle,
        web_notifier,
        shutdown_signal(),
    )
    .await;
    // Shut down in dependency order: first the scheduler (no new alerts; its sink is
    // dropped with it), then let the consumer finish the alerts already handed over,
    // then stop the background task.
    scheduler.shutdown().await;
    retention.shutdown().await;
    consumer.drain(NOTIFY_DRAIN_TIMEOUT).await;
    background.abort();
    served?;
    tracing::info!("shut down");
    Ok(())
}

/// Resolves on Ctrl-C or, on Unix, SIGTERM.
///
/// `docker stop` sends SIGTERM. In a `FROM scratch` image pingwin is PID 1, and the
/// kernel does not apply the default "terminate" action to PID 1, so without this
/// handler `docker stop` would hang until its timeout and then SIGKILL us.
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %e, "cannot listen for Ctrl-C");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(e) => {
                tracing::error!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    // Windows (development only) has no SIGTERM.
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutdown signal received");
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn no_subcommand_means_serve() {
        let cli = Cli::try_parse_from(["pingwin"]).unwrap();
        assert!(cli.command.is_none());
    }
}
