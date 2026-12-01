//! Configuration loaded from environment variables (secrets and bootstrap settings).
//!
//! Everything else (targets, schedules, notification channels) lives in the database
//! and is edited in the dashboard.
//!
//! Parsing takes a *lookup function* (`Fn(&str) -> Option<String>`) instead of reading
//! `std::env` directly. In production the lookup is `std::env::var`; in tests it is a
//! closure over a `HashMap`, so tests never touch (or race on) the process environment.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

pub const LISTEN: &str = "PINGWIN_LISTEN";
pub const DATA_DIR: &str = "PINGWIN_DATA_DIR";
pub const PASSWORD: &str = "PINGWIN_PASSWORD";
pub const ALLOW_HTTP: &str = "PINGWIN_ALLOW_HTTP";
pub const SESSION_DAYS: &str = "PINGWIN_SESSION_DAYS";
pub const KEY_FILE: &str = "PINGWIN_KEY_FILE";
pub const LOG_FORMAT: &str = "PINGWIN_LOG_FORMAT";

const DEFAULT_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080);
const DEFAULT_DATA_DIR: &str = "/data";
const DEFAULT_SESSION_DAYS: u32 = 7;
const MAX_SESSION_DAYS: u32 = 365;
/// File name of the encryption key inside the data directory (the default of
/// `PINGWIN_KEY_FILE`).
const DEFAULT_KEY_FILE_NAME: &str = "encryption.key";

/// A value that must never appear in logs or HTML.
///
/// The wrapper exists so that the compiler helps us: `Debug` and `Display` print
/// `[redacted]`, so `tracing::info!(?config)` or a stray `{}` cannot leak the value.
/// Code that really needs the value has to call [`Secret::expose`], which is easy to
/// spot in review.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Secret<T>(T);

impl<T> Secret<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// Access the secret value. Never log or render the result.
    #[allow(dead_code, reason = "first used by the dashboard (milestone 5)")]
    pub fn expose(&self) -> &T {
        &self.0
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl<T> fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

impl LogFormat {
    /// Read `PINGWIN_LOG_FORMAT` (default `text`).
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        match non_empty(&lookup, LOG_FORMAT) {
            None => Ok(Self::default()),
            Some(v) => match v.to_ascii_lowercase().as_str() {
                "text" => Ok(Self::Text),
                "json" => Ok(Self::Json),
                _ => Err(ConfigError::invalid(
                    LOG_FORMAT,
                    format!("expected `text` or `json`, got `{v}`"),
                )),
            },
        }
    }
}

/// Errors name the variable but never echo the value of a secret.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0} is required but not set")]
    Missing(&'static str),
    #[error("{var} is invalid: {reason}")]
    Invalid { var: &'static str, reason: String },
}

impl ConfigError {
    fn invalid(var: &'static str, reason: impl Into<String>) -> Self {
        Self::Invalid {
            var,
            reason: reason.into(),
        }
    }
}

/// Full configuration for `pingwin serve`.
///
/// Only the dashboard password is a real secret here. The session signing key lives in
/// the database and the encryption key in a key file (see `keyfile.rs`), both created
/// on first start.
#[derive(Debug)]
pub struct Config {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    /// The plain dashboard password. `main` hashes it once and then removes it with
    /// [`Config::take_password`], so it does not stay in memory longer than needed.
    pub password: Secret<String>,
    /// `PINGWIN_ALLOW_HTTP=true`: serve the dashboard over plain HTTP, so the session
    /// cookie must not carry the `Secure` flag (browsers would drop it).
    pub allow_http: bool,
    /// Dashboard session lifetime in days (1..=365).
    pub session_days: u32,
    /// Where the encryption key is read from (and created on first start).
    pub key_file: PathBuf,
    #[allow(
        dead_code,
        reason = "logging is set up from the environment before Config exists"
    )]
    pub log_format: LogFormat,
}

impl Config {
    /// Load from the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Load from any lookup function; see the module docs.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let listen = listen_from_lookup(&lookup)?;
        let data_dir = data_dir_from_lookup(&lookup);

        // Not trimmed: spaces may be part of a password. `required` only rejects a
        // value that is empty or all whitespace.
        let password = required(&lookup, PASSWORD)?;

        let allow_http = match non_empty(&lookup, ALLOW_HTTP) {
            None => false,
            Some(v) => parse_bool(&v).ok_or_else(|| {
                ConfigError::invalid(ALLOW_HTTP, format!("expected `true` or `false`, got `{v}`"))
            })?,
        };

        let session_days = match non_empty(&lookup, SESSION_DAYS) {
            None => DEFAULT_SESSION_DAYS,
            Some(v) => v
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|d| (1..=MAX_SESSION_DAYS).contains(d))
                .ok_or_else(|| {
                    ConfigError::invalid(
                        SESSION_DAYS,
                        format!("expected a whole number of days from 1 to {MAX_SESSION_DAYS}, got `{v}`"),
                    )
                })?,
        };

        let key_file = key_file_from_lookup(&lookup);
        let log_format = LogFormat::from_lookup(&lookup)?;

        Ok(Self {
            listen,
            data_dir,
            password: Secret::new(password),
            allow_http,
            session_days,
            key_file,
            log_format,
        })
    }

    /// Hand out the plain password and leave an empty one behind.
    pub fn take_password(&mut self) -> Secret<String> {
        std::mem::take(&mut self.password)
    }

    /// Path of the database file inside the data directory.
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("pingwin.redb")
    }
}

/// Read only `PINGWIN_DATA_DIR` (default `/data`). Used by the `target` and
/// `history` subcommands, which need the database but none of the secrets.
pub fn data_dir_from_lookup(lookup: impl Fn(&str) -> Option<String>) -> PathBuf {
    non_empty(&lookup, DATA_DIR)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR))
}

/// `PINGWIN_KEY_FILE`, default `<PINGWIN_DATA_DIR>/encryption.key`. Used by `serve` and
/// by the subcommands that read or write encrypted settings.
pub fn key_file_from_lookup(lookup: impl Fn(&str) -> Option<String>) -> PathBuf {
    non_empty(&lookup, KEY_FILE).map_or_else(
        || data_dir_from_lookup(&lookup).join(DEFAULT_KEY_FILE_NAME),
        PathBuf::from,
    )
}

/// Read only `PINGWIN_LISTEN` (default `0.0.0.0:8080`). Used by `healthcheck`,
/// which must work without any of the secrets.
pub fn listen_from_lookup(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<SocketAddr, ConfigError> {
    match non_empty(&lookup, LISTEN) {
        None => Ok(DEFAULT_LISTEN),
        Some(v) => v.parse().map_err(|_| {
            ConfigError::invalid(
                LISTEN,
                format!("expected `IP:port`, e.g. `0.0.0.0:8080`, got `{v}`"),
            )
        }),
    }
}

/// The address a local client should connect to for a given listen address.
/// A server bound to the wildcard address `0.0.0.0` (or `::`) accepts connections on
/// loopback, but you cannot *connect* to `0.0.0.0` portably, so use loopback instead.
pub fn local_connect_addr(listen: SocketAddr) -> SocketAddr {
    let ip = match listen.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, listen.port())
}

/// An unset or empty variable counts as absent.
fn non_empty(lookup: &impl Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    lookup(name).filter(|v| !v.trim().is_empty())
}

fn required(
    lookup: &impl Fn(&str) -> Option<String>,
    name: &'static str,
) -> Result<String, ConfigError> {
    non_empty(lookup, name).ok_or(ConfigError::Missing(name))
}

fn parse_bool(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const PASSWORD_VALUE: &str = "correct horse battery";

    fn base() -> HashMap<&'static str, String> {
        HashMap::from([(PASSWORD, PASSWORD_VALUE.to_string())])
    }

    fn load(env: &HashMap<&'static str, String>) -> Result<Config, ConfigError> {
        Config::from_lookup(|name| env.get(name).cloned())
    }

    #[test]
    fn password_alone_is_enough_and_defaults_apply() {
        let c = load(&base()).unwrap();
        assert_eq!(c.listen, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(c.data_dir, PathBuf::from("/data"));
        assert_eq!(c.password.expose(), PASSWORD_VALUE);
        assert!(!c.allow_http, "cookies are Secure unless ALLOW_HTTP is set");
        assert_eq!(c.session_days, 7);
        assert_eq!(c.log_format, LogFormat::Text);
        assert_eq!(c.key_file, PathBuf::from("/data/encryption.key"));
    }

    #[test]
    fn overrides_apply() {
        let mut env = base();
        env.insert(LISTEN, "127.0.0.1:9000".into());
        env.insert(DATA_DIR, "/tmp/x".into());
        env.insert(ALLOW_HTTP, "true".into());
        env.insert(LOG_FORMAT, "JSON".into());
        env.insert(SESSION_DAYS, "30".into());
        let c = load(&env).unwrap();
        assert_eq!(c.session_days, 30);
        assert_eq!(c.listen, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(c.data_dir, PathBuf::from("/tmp/x"));
        assert!(c.allow_http);
        assert_eq!(c.log_format, LogFormat::Json);
        // The key file follows the data dir unless set explicitly.
        assert_eq!(c.key_file, PathBuf::from("/tmp/x/encryption.key"));
        env.insert(KEY_FILE, "/keys/encryption.key".into());
        assert_eq!(
            load(&env).unwrap().key_file,
            PathBuf::from("/keys/encryption.key")
        );
    }

    #[test]
    fn allow_http_parsing() {
        for (text, expected) in [
            ("true", true),
            ("1", true),
            ("false", false),
            ("off", false),
        ] {
            let mut env = base();
            env.insert(ALLOW_HTTP, text.into());
            assert_eq!(load(&env).unwrap().allow_http, expected, "{text}");
        }
        // Empty counts as unset: the secure default.
        let mut env = base();
        env.insert(ALLOW_HTTP, String::new());
        assert!(!load(&env).unwrap().allow_http);
    }

    #[test]
    fn missing_or_empty_password_fails_naming_the_variable() {
        let mut env = base();
        env.remove(PASSWORD);
        let err = load(&env).unwrap_err().to_string();
        assert!(err.contains(PASSWORD), "{err}");
        for empty in ["", "   "] {
            env.insert(PASSWORD, empty.into());
            assert!(matches!(load(&env), Err(ConfigError::Missing(v)) if v == PASSWORD));
        }
    }

    #[test]
    fn password_keeps_its_spaces() {
        let mut env = base();
        env.insert(PASSWORD, " two  spaces ".into());
        assert_eq!(load(&env).unwrap().password.expose(), " two  spaces ");
    }

    #[test]
    fn invalid_non_secrets_are_rejected() {
        for (var, value) in [
            (LISTEN, "localhost"),
            (ALLOW_HTTP, "maybe"),
            (SESSION_DAYS, "0"),
            (SESSION_DAYS, "366"),
            (SESSION_DAYS, "-1"),
            (SESSION_DAYS, "a week"),
            (LOG_FORMAT, "xml"),
        ] {
            let mut env = base();
            env.insert(var, value.into());
            let err = load(&env).unwrap_err().to_string();
            assert!(err.contains(var), "{err}");
        }
    }

    #[test]
    fn debug_output_redacts_the_password() {
        let c = load(&base()).unwrap();
        let dbg = format!("{c:?}");
        assert!(!dbg.contains(PASSWORD_VALUE));
        assert!(dbg.contains("[redacted]"));
        assert_eq!(Secret::new("x").to_string(), "[redacted]");
    }

    #[test]
    fn take_password_leaves_nothing_behind() {
        let mut c = load(&base()).unwrap();
        assert_eq!(c.take_password().expose(), PASSWORD_VALUE);
        assert_eq!(c.password.expose(), "");
    }

    #[test]
    fn listen_needs_no_secrets() {
        let empty: HashMap<&str, String> = HashMap::new();
        assert_eq!(
            listen_from_lookup(|n| empty.get(n).cloned()).unwrap(),
            DEFAULT_LISTEN
        );
    }

    #[test]
    fn wildcard_listen_connects_to_loopback() {
        let p = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert_eq!(local_connect_addr(p("0.0.0.0:8080")), p("127.0.0.1:8080"));
        assert_eq!(local_connect_addr(p("[::]:8080")), p("[::1]:8080"));
        assert_eq!(local_connect_addr(p("10.0.0.5:81")), p("10.0.0.5:81"));
    }
}
