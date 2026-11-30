//! Temporary command line for configuring and testing the channels until the
//! dashboard forms exist (milestone 7):
//!
//! ```text
//! pingwin notify-config telegram --token - --chat-id 123456789 [--proxy socks5h://host:1080] --enable
//! pingwin notify-config smtp --host smtp.example.org --port 587 --tls starttls \
//!         --user me --password - --from alerts@example.org --to me@example.org --enable
//! pingwin notify-config show
//! pingwin notify-test telegram|email
//! ```
//!
//! # Secrets
//!
//! Anything given as a command line argument is visible in `ps` output and ends up in
//! the shell history. So `--token` and `--password` accept the value `-`, which reads
//! the secret instead: from a hidden prompt when stdin is a terminal, otherwise from
//! the first line of stdin (`echo "$TOKEN" | pingwin notify-config telegram --token -`).
//! A literal value still works for throwaway test credentials.
//!
//! # The database lock
//!
//! redb allows one process at a time. These commands open the database directly, so
//! they only work while `pingwin serve` is stopped; otherwise they say so and exit.
//! Settings written here are picked up the next time `serve` starts.

use std::io::{BufRead, IsTerminal};

use anyhow::{Context, bail};
use clap::{Args, Subcommand, ValueEnum};

use super::config::{
    self, SmtpConfig, TelegramConfig, TlsMode, load_smtp, load_telegram, save_smtp, save_telegram,
};
use super::dispatch::{Notifier, TestChannel};
use crate::config::{Secret, decode_key};
use crate::store::{Store, StoreError};

#[derive(Debug, Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub command: ConfigCommand,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Set the Telegram channel. Options you leave out keep their saved value.
    Telegram(TelegramArgs),
    /// Set the SMTP (email) channel. Options you leave out keep their saved value.
    Smtp(SmtpArgs),
    /// Print both channels' settings and status (secrets show only as set / not set).
    Show,
}

/// `Debug` is written by hand: `--token` and `--proxy` may hold literal secrets.
#[derive(Args)]
pub struct TelegramArgs {
    /// Bot token from @BotFather. Use `-` to read it from a prompt or stdin instead
    /// (command line arguments end up in shell history).
    #[arg(long)]
    pub token: Option<String>,
    /// Numeric chat id, or @channelname.
    #[arg(long, allow_hyphen_values = true)]
    pub chat_id: Option<String>,
    /// Proxy URL: socks5://, socks5h://, http:// or https://.
    #[arg(long)]
    pub proxy: Option<String>,
    /// Remove the saved proxy.
    #[arg(long, conflicts_with = "proxy")]
    pub no_proxy: bool,
    #[arg(long, conflicts_with = "disable")]
    pub enable: bool,
    #[arg(long)]
    pub disable: bool,
}

/// `Debug` is written by hand: `--password` may hold a literal secret.
#[derive(Args)]
pub struct SmtpArgs {
    #[arg(long)]
    pub host: Option<String>,
    /// Usually 465 (implicit TLS) or 587 (STARTTLS). Defaults to the TLS mode's port.
    #[arg(long)]
    pub port: Option<u16>,
    /// `implicit` (port 465), `starttls` (port 587) or `none` (no encryption: tests
    /// and trusted LAN relays only).
    #[arg(long)]
    pub tls: Option<TlsMode>,
    /// SMTP username (empty string = no authentication).
    #[arg(long = "user")]
    pub username: Option<String>,
    /// SMTP password. Use `-` to read it from a prompt or stdin instead.
    #[arg(long)]
    pub password: Option<String>,
    #[arg(long)]
    pub from: Option<String>,
    #[arg(long)]
    pub to: Option<String>,
    #[arg(long, conflicts_with = "disable")]
    pub enable: bool,
    #[arg(long)]
    pub disable: bool,
}

/// Show whether a secret argument was given, never its value.
fn presence<T>(value: &Option<T>) -> &'static str {
    if value.is_some() { "<given>" } else { "<none>" }
}

impl std::fmt::Debug for TelegramArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramArgs")
            .field("token", &presence(&self.token))
            .field("chat_id", &self.chat_id)
            .field(
                "proxy",
                &self.proxy.as_deref().map(config::redact_url_credentials),
            )
            .field("no_proxy", &self.no_proxy)
            .field("enable", &self.enable)
            .field("disable", &self.disable)
            .finish()
    }
}

impl std::fmt::Debug for SmtpArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpArgs")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("username", &self.username)
            .field("password", &presence(&self.password))
            .field("from", &self.from)
            .field("to", &self.to)
            .field("enable", &self.enable)
            .field("disable", &self.disable)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum TestKind {
    Telegram,
    Email,
}

#[derive(Debug, Args)]
pub struct TestArgs {
    /// Which channel to send a test message through.
    #[arg(value_enum)]
    pub channel: TestKind,
}

/// `pingwin notify-config ...`
pub async fn run_config(args: ConfigArgs) -> anyhow::Result<()> {
    let (store, key) = open().await?;
    match args.command {
        ConfigCommand::Telegram(a) => {
            let mut cfg = load_telegram(&store, &key).await?;
            apply_telegram(&mut cfg, a)?;
            fail_on_errors(cfg.validate())?;
            save_telegram(&store, &key, &cfg).await?;
            println!("Telegram settings saved.");
            print_telegram(&cfg);
        }
        ConfigCommand::Smtp(a) => {
            let mut cfg = load_smtp(&store, &key).await?;
            apply_smtp(&mut cfg, a)?;
            fail_on_errors(cfg.validate())?;
            save_smtp(&store, &key, &cfg).await?;
            println!("SMTP settings saved.");
            print_smtp(&cfg);
        }
        ConfigCommand::Show => {
            print_telegram(&load_telegram(&store, &key).await?);
            print_smtp(&load_smtp(&store, &key).await?);
            print_status(&Notifier::new(store, key)).await?;
        }
    }
    Ok(())
}

/// `pingwin notify-test telegram|email`: returns whether the test succeeded.
pub async fn run_test(args: TestArgs) -> anyhow::Result<bool> {
    let (store, key) = open().await?;
    let channel = match args.channel {
        TestKind::Telegram => TestChannel::Telegram(load_telegram(&store, &key).await?),
        TestKind::Email => TestChannel::Email(load_smtp(&store, &key).await?),
    };
    let outcome = Notifier::new(store, key).send_test(channel).await;
    let ms = outcome.elapsed.as_millis();
    match outcome.error {
        None => {
            println!("OK: test message sent in {ms} ms");
            Ok(true)
        }
        Some(error) => {
            println!("FAILED after {ms} ms: {error}");
            Ok(false)
        }
    }
}

fn apply_telegram(cfg: &mut TelegramConfig, a: TelegramArgs) -> anyhow::Result<()> {
    if let Some(token) = a.token {
        cfg.bot_token = Some(Secret::new(resolve_secret(token, "Bot token: ")?));
    }
    if let Some(chat_id) = a.chat_id {
        cfg.chat_id = chat_id;
    }
    if let Some(proxy) = a.proxy {
        cfg.proxy_url = Some(proxy);
    }
    if a.no_proxy {
        cfg.proxy_url = None;
    }
    if a.enable {
        cfg.enabled = true;
    }
    if a.disable {
        cfg.enabled = false;
    }
    Ok(())
}

fn apply_smtp(cfg: &mut SmtpConfig, a: SmtpArgs) -> anyhow::Result<()> {
    if let Some(tls) = a.tls {
        // Moving to another mode also moves the port, unless one is given.
        if a.port.is_none() && cfg.port == cfg.tls.default_port() {
            cfg.port = tls.default_port();
        }
        cfg.tls = tls;
    }
    if let Some(host) = a.host {
        cfg.host = host;
    }
    if let Some(port) = a.port {
        cfg.port = port;
    }
    if let Some(username) = a.username {
        cfg.username = username;
    }
    if let Some(password) = a.password {
        cfg.password = Some(Secret::new(resolve_secret(password, "SMTP password: ")?));
    }
    if let Some(from) = a.from {
        cfg.from = from;
    }
    if let Some(to) = a.to {
        cfg.to = to;
    }
    if a.enable {
        cfg.enabled = true;
    }
    if a.disable {
        cfg.enabled = false;
    }
    Ok(())
}

fn fail_on_errors(errors: Vec<config::FieldError>) -> anyhow::Result<()> {
    if errors.is_empty() {
        return Ok(());
    }
    for e in &errors {
        eprintln!("invalid {}: {}", e.field, e.message);
    }
    bail!("settings not saved");
}

/// `-` means "ask me / read stdin"; anything else is the literal value.
fn resolve_secret(arg: String, prompt: &str) -> anyhow::Result<String> {
    if arg != "-" {
        return Ok(arg);
    }
    let value = if std::io::stdin().is_terminal() {
        rpassword::prompt_password(prompt)?
    } else {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        line.trim_end_matches(['\r', '\n']).to_owned()
    };
    if value.is_empty() {
        bail!("empty secret");
    }
    Ok(value)
}

fn set(secret: &Option<Secret<String>>) -> &'static str {
    if secret.is_some() { "set" } else { "not set" }
}

fn print_telegram(cfg: &TelegramConfig) {
    println!(
        "Telegram: {}",
        if cfg.enabled { "enabled" } else { "disabled" }
    );
    println!("  bot token: {}", set(&cfg.bot_token));
    println!("  chat id:   {}", or_dash(&cfg.chat_id));
    println!(
        "  proxy:     {}",
        cfg.proxy_url.as_deref().map_or("-", |p| redact_proxy(p))
    );
}

fn print_smtp(cfg: &SmtpConfig) {
    println!("SMTP: {}", if cfg.enabled { "enabled" } else { "disabled" });
    println!(
        "  server:   {}:{} (tls: {})",
        or_dash(&cfg.host),
        cfg.port,
        cfg.tls.as_str()
    );
    if cfg.tls == TlsMode::None {
        println!("  WARNING:  tls mode `none` sends credentials and mail unencrypted");
    }
    println!("  user:     {}", or_dash(&cfg.username));
    println!("  password: {}", set(&cfg.password));
    println!("  from:     {}", or_dash(&cfg.from));
    println!("  to:       {}", or_dash(&cfg.to));
}

fn or_dash(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

/// Proxy URLs may carry `user:password@`; show only scheme and host.
fn redact_proxy(url: &str) -> &str {
    match url.rsplit_once('@') {
        Some((_, host)) => host,
        None => url,
    }
}

async fn print_status(notifier: &Notifier) -> anyhow::Result<()> {
    let status = notifier.status().await?;
    for (name, v) in [("Telegram", &status.telegram), ("Email", &status.email)] {
        let health = match (v.enabled, v.unreachable_since_ms) {
            (false, _) => "disabled".to_owned(),
            (true, None) => "healthy".to_owned(),
            (true, Some(ms)) => format!("unreachable since {}", iso(ms)),
        };
        println!("{name} status: {health}, {} queued", v.queued);
        if let Some(e) = &v.config_error {
            println!("  SETTINGS UNREADABLE: {e}");
        }
        if let Some(e) = &v.last_error {
            println!("  last error: {e}");
        }
    }
    if status.both_failing {
        println!("WARNING: both channels are failing; alerts are being queued");
    }
    Ok(())
}

fn iso(ms: i64) -> String {
    jiff::Timestamp::from_millisecond(ms).map_or_else(|_| ms.to_string(), |t| t.to_string())
}

/// Open the database in `PINGWIN_DATA_DIR` and read `PINGWIN_ENCRYPTION_KEY`.
/// Only these two variables are needed, not the password hash or session secret.
async fn open() -> anyhow::Result<(Store, Secret<[u8; 32]>)> {
    let key = std::env::var(crate::config::ENCRYPTION_KEY)
        .with_context(|| format!("{} is required but not set", crate::config::ENCRYPTION_KEY))?;
    let key = Secret::new(decode_key(&key)?);
    let dir = std::env::var(crate::config::DATA_DIR).unwrap_or_else(|_| "/data".to_owned());
    let path = std::path::Path::new(&dir).join("pingwin.redb");
    let store = tokio::task::spawn_blocking(move || Store::open(&path))
        .await?
        .map_err(|e| explain_open_error(e, &dir))?;
    Ok((store, key))
}

/// A locked database file gets a plain explanation instead of a redb error.
fn explain_open_error(e: StoreError, dir: &str) -> anyhow::Error {
    match e {
        StoreError::Db(redb::Error::DatabaseAlreadyOpen) => anyhow::anyhow!(
            "the database is in use by a running `pingwin serve`. redb allows one process \
             at a time: stop the server first, then run this command again"
        ),
        other => anyhow::Error::new(other).context(format!("cannot open database in {dir}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct Wrapper {
        #[command(subcommand)]
        cmd: ConfigCommand,
    }

    #[test]
    fn smtp_tls_change_moves_default_port() {
        let w = Wrapper::try_parse_from([
            "x", "smtp", "--tls", "starttls", "--host", "h", "--from", "a@b.org", "--to", "c@d.org",
        ])
        .unwrap();
        let ConfigCommand::Smtp(args) = w.cmd else {
            panic!("expected smtp")
        };
        let mut cfg = SmtpConfig::default();
        assert_eq!(cfg.port, 465);
        apply_smtp(&mut cfg, args).unwrap();
        assert_eq!((cfg.tls, cfg.port), (TlsMode::StartTls, 587));
        assert_eq!(cfg.host, "h");
    }

    #[test]
    fn telegram_flags() {
        let w = Wrapper::try_parse_from([
            "x",
            "telegram",
            "--token",
            "1:abc",
            "--chat-id",
            "-100",
            "--enable",
        ])
        .unwrap();
        let ConfigCommand::Telegram(args) = w.cmd else {
            panic!("expected telegram")
        };
        let mut cfg = TelegramConfig::default();
        apply_telegram(&mut cfg, args).unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.chat_id, "-100");
        assert!(cfg.bot_token.is_some());
        assert!(Wrapper::try_parse_from(["x", "telegram", "--enable", "--disable"]).is_err());
    }

    #[test]
    fn locked_database_gets_a_clear_message() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pingwin.redb");
        let _held = Store::open(&path).unwrap();
        let err = Store::open(&path).err().unwrap();
        let text = explain_open_error(err, "x").to_string();
        assert!(text.contains("stop the server first"), "{text}");
    }

    #[test]
    fn debug_of_arguments_hides_secrets() {
        let w = Wrapper::try_parse_from([
            "x",
            "telegram",
            "--token",
            "1:literal-token",
            "--proxy",
            "socks5h://u:proxy-pw@host:1080",
        ])
        .unwrap();
        let text = format!("{w:?}");
        assert!(!text.contains("literal-token"), "{text}");
        assert!(!text.contains("proxy-pw"), "{text}");
        let w = Wrapper::try_parse_from(["x", "smtp", "--password", "smtp-literal-pw"]).unwrap();
        assert!(!format!("{w:?}").contains("smtp-literal-pw"));
    }

    #[test]
    fn proxy_credentials_are_not_printed() {
        assert_eq!(redact_proxy("socks5h://u:p@host:1080"), "host:1080");
        assert_eq!(redact_proxy("socks5h://host:1080"), "socks5h://host:1080");
    }
}
