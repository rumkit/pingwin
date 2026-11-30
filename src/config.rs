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

use base64::prelude::*;

pub const LISTEN: &str = "PINGWIN_LISTEN";
pub const DATA_DIR: &str = "PINGWIN_DATA_DIR";
pub const PASSWORD_HASH: &str = "PINGWIN_PASSWORD_HASH";
pub const SESSION_SECRET: &str = "PINGWIN_SESSION_SECRET";
pub const COOKIE_SECURE: &str = "PINGWIN_COOKIE_SECURE";
pub const SESSION_DAYS: &str = "PINGWIN_SESSION_DAYS";
pub const ENCRYPTION_KEY: &str = "PINGWIN_ENCRYPTION_KEY";
pub const LOG_FORMAT: &str = "PINGWIN_LOG_FORMAT";

const DEFAULT_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080);
const DEFAULT_DATA_DIR: &str = "/data";
const DEFAULT_SESSION_DAYS: u32 = 7;
const MAX_SESSION_DAYS: u32 = 365;
/// Minimum length of the session secret. `pingwin gen-key` output (44 chars) qualifies.
const MIN_SESSION_SECRET_LEN: usize = 32;

/// A value that must never appear in logs or HTML.
///
/// The wrapper exists so that the compiler helps us: `Debug` and `Display` print
/// `[redacted]`, so `tracing::info!(?config)` or a stray `{}` cannot leak the value.
/// Code that really needs the value has to call [`Secret::expose`], which is easy to
/// spot in review.
#[derive(Clone, PartialEq, Eq)]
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
#[derive(Debug)]
#[allow(
    dead_code,
    reason = "secrets are first used by the dashboard (milestone 5)"
)]
pub struct Config {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    /// argon2 PHC string, already checked to parse.
    pub password_hash: Secret<String>,
    pub session_secret: Secret<String>,
    pub cookie_secure: bool,
    /// Dashboard session lifetime in days (1..=365).
    pub session_days: u32,
    pub encryption_key: Secret<[u8; 32]>,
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

        let password_hash = required(&lookup, PASSWORD_HASH)?;
        validate_password_hash(&password_hash)?;

        let session_secret = required(&lookup, SESSION_SECRET)?;
        if session_secret.len() < MIN_SESSION_SECRET_LEN {
            return Err(ConfigError::invalid(
                SESSION_SECRET,
                format!(
                    "must be at least {MIN_SESSION_SECRET_LEN} characters (e.g. the output of `pingwin gen-key`)"
                ),
            ));
        }

        let cookie_secure = match non_empty(&lookup, COOKIE_SECURE) {
            None => true,
            Some(v) => parse_bool(&v).ok_or_else(|| {
                ConfigError::invalid(
                    COOKIE_SECURE,
                    format!("expected `true` or `false`, got `{v}`"),
                )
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

        let encryption_key = decode_key(&required(&lookup, ENCRYPTION_KEY)?)?;
        let log_format = LogFormat::from_lookup(&lookup)?;

        Ok(Self {
            listen,
            data_dir,
            password_hash: Secret::new(password_hash),
            session_secret: Secret::new(session_secret),
            cookie_secure,
            session_days,
            encryption_key: Secret::new(encryption_key),
            log_format,
        })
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

/// Check that the hash is a PHC string (`$argon2id$v=19$m=...$salt$hash`) for an argon2
/// variant, so a typo is caught at startup instead of at the first login.
fn validate_password_hash(hash: &str) -> Result<(), ConfigError> {
    let parsed = argon2::password_hash::phc::PasswordHash::new(hash).map_err(|_| {
        ConfigError::invalid(
            PASSWORD_HASH,
            "not a valid PHC hash string; generate one with `pingwin hash-password` \
             (in docker-compose env, write each `$` as `$$`)",
        )
    })?;
    if !matches!(
        parsed.algorithm.as_str(),
        "argon2id" | "argon2i" | "argon2d"
    ) {
        return Err(ConfigError::invalid(PASSWORD_HASH, "not an argon2 hash"));
    }
    if parsed.hash.is_none() {
        return Err(ConfigError::invalid(
            PASSWORD_HASH,
            "hash output is missing",
        ));
    }
    Ok(())
}

pub fn decode_key(v: &str) -> Result<[u8; 32], ConfigError> {
    let bytes = BASE64_STANDARD.decode(v.trim()).map_err(|_| {
        ConfigError::invalid(
            ENCRYPTION_KEY,
            "not valid base64; generate one with `pingwin gen-key`",
        )
    })?;
    let len = bytes.len();
    bytes.try_into().map_err(|_| {
        ConfigError::invalid(
            ENCRYPTION_KEY,
            format!(
                "must decode to exactly 32 bytes, got {len}; generate one with `pingwin gen-key`"
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    // Real output of `echo secret | pingwin hash-password`.
    const HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$DgZen2rhL2jlJj9qbaRPOg$TuskFiS+NDzd66uPfrj07jPkEgdTlvUpiYdu7bdJgBY";
    const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const SESSION: &str = "0123456789abcdef0123456789abcdef";

    fn base() -> HashMap<&'static str, String> {
        HashMap::from([
            (PASSWORD_HASH, HASH.to_string()),
            (SESSION_SECRET, SESSION.to_string()),
            (ENCRYPTION_KEY, KEY.to_string()),
        ])
    }

    fn load(env: &HashMap<&'static str, String>) -> Result<Config, ConfigError> {
        Config::from_lookup(|name| env.get(name).cloned())
    }

    #[test]
    fn defaults_apply() {
        let c = load(&base()).unwrap();
        assert_eq!(c.listen, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(c.data_dir, PathBuf::from("/data"));
        assert!(c.cookie_secure);
        assert_eq!(c.session_days, 7);
        assert_eq!(c.log_format, LogFormat::Text);
        assert_eq!(c.encryption_key.expose()[31], 31);
    }

    #[test]
    fn overrides_apply() {
        let mut env = base();
        env.insert(LISTEN, "127.0.0.1:9000".into());
        env.insert(DATA_DIR, "/tmp/x".into());
        env.insert(COOKIE_SECURE, "false".into());
        env.insert(LOG_FORMAT, "JSON".into());
        env.insert(SESSION_DAYS, "30".into());
        let c = load(&env).unwrap();
        assert_eq!(c.session_days, 30);
        assert_eq!(c.listen, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(c.data_dir, PathBuf::from("/tmp/x"));
        assert!(!c.cookie_secure);
        assert_eq!(c.log_format, LogFormat::Json);
    }

    #[test]
    fn missing_required_names_the_variable() {
        for var in [PASSWORD_HASH, SESSION_SECRET, ENCRYPTION_KEY] {
            let mut env = base();
            env.remove(var);
            let err = load(&env).unwrap_err().to_string();
            assert!(err.contains(var), "{err}");
            // Empty counts as missing.
            env.insert(var, String::new());
            assert!(matches!(load(&env), Err(ConfigError::Missing(v)) if v == var));
        }
    }

    #[test]
    fn invalid_values_are_rejected_without_echoing_secrets() {
        let cases = [
            (PASSWORD_HASH, "hunter2-not-a-hash"),
            (PASSWORD_HASH, "$pbkdf2-sha256$i=1000$c2FsdA$aGFzaA"),
            (SESSION_SECRET, "short-secret"),
            (ENCRYPTION_KEY, "!!!not-base64!!!"),
            (ENCRYPTION_KEY, "c2hvcnRrZXk="),
        ];
        for (var, value) in cases {
            let mut env = base();
            env.insert(var, value.into());
            let err = load(&env).unwrap_err().to_string();
            assert!(err.contains(var), "{err}");
            assert!(!err.contains(value), "secret echoed: {err}");
        }
    }

    #[test]
    fn invalid_non_secrets_are_rejected() {
        for (var, value) in [
            (LISTEN, "localhost"),
            (COOKIE_SECURE, "maybe"),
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
    fn debug_output_redacts_secrets() {
        let c = load(&base()).unwrap();
        let dbg = format!("{c:?}");
        assert!(!dbg.contains(HASH));
        assert!(!dbg.contains(SESSION));
        assert!(dbg.contains("[redacted]"));
        assert_eq!(Secret::new("x").to_string(), "[redacted]");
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
