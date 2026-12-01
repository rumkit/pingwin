//! Channel configuration: types, validation and storage in the settings table.
//!
//! # Where things are stored
//!
//! Everything lives in `settings_v1` as text, under these keys:
//!
//! | key | value |
//! |---|---|
//! | `notify.telegram.enabled` | `true` / `false` |
//! | `notify.telegram.bot_token` | **encrypted** (see [`crate::crypto`]) |
//! | `notify.telegram.chat_id` | text |
//! | `notify.telegram.proxy_url` | **encrypted** (it may hold `user:password@`), empty = none |
//! | `notify.smtp.enabled`, `.host`, `.port`, `.tls`, `.username`, `.from`, `.to` | text |
//! | `notify.smtp.password` | **encrypted** |
//! | `notify.heartbeat.enabled`, `notify.heartbeat.time` | `true`/`false`, `HH:MM` |
//! | `display_tz` | IANA zone name such as `Europe/Dublin`; default `UTC` |
//!
//! Secrets are *write-only* towards the UI: the forms only learn whether a secret
//! is set ([`TelegramConfig::bot_token`] is `Some`), never its value.
//!
//! # Validation
//!
//! The `validate_*` functions are plain functions from text to `Result`, so the
//! settings forms (milestone 7) can call the very same checks for inline
//! validation as the CLI and the notifier use.

use jiff::tz::TimeZone;

use crate::config::Secret;
use crate::crypto::{self, CryptoError};
use crate::store::{Store, StoreError};

/// Settings keys. Public so the dashboard can show or reset them.
pub mod keys {
    pub const TELEGRAM_ENABLED: &str = "notify.telegram.enabled";
    pub const TELEGRAM_TOKEN: &str = "notify.telegram.bot_token";
    pub const TELEGRAM_CHAT_ID: &str = "notify.telegram.chat_id";
    pub const TELEGRAM_PROXY: &str = "notify.telegram.proxy_url";
    pub const SMTP_ENABLED: &str = "notify.smtp.enabled";
    pub const SMTP_HOST: &str = "notify.smtp.host";
    pub const SMTP_PORT: &str = "notify.smtp.port";
    pub const SMTP_TLS: &str = "notify.smtp.tls";
    pub const SMTP_USERNAME: &str = "notify.smtp.username";
    pub const SMTP_PASSWORD: &str = "notify.smtp.password";
    pub const SMTP_FROM: &str = "notify.smtp.from";
    pub const SMTP_TO: &str = "notify.smtp.to";
    pub const HEARTBEAT_ENABLED: &str = "notify.heartbeat.enabled";
    pub const HEARTBEAT_TIME: &str = "notify.heartbeat.time";
    pub const DISPLAY_TZ: &str = "display_tz";
}

/// One problem with one form field, ready to show next to the field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    /// Field name as used in the forms: `bot_token`, `chat_id`, `proxy_url`, `host`, ...
    pub field: &'static str,
    pub message: String,
}

impl FieldError {
    fn new(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            field,
            message: message.into(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigStoreError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

// ------------------------------------------------------------------ Telegram

/// Telegram channel settings.
///
/// `Debug` is written by hand below because the proxy URL may contain `user:pass@`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct TelegramConfig {
    pub enabled: bool,
    /// `None` = not set. The `Secret` wrapper keeps the token out of logs.
    pub bot_token: Option<Secret<String>>,
    /// Numeric chat id (may be negative for groups) or `@channelusername`.
    pub chat_id: String,
    /// `socks5://`, `socks5h://`, `http://` or `https://` URL; `None` = direct.
    /// Environment variables such as `HTTPS_PROXY` are **not** consulted: a proxy is
    /// used only if it is set here.
    pub proxy_url: Option<String>,
}

impl std::fmt::Debug for TelegramConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramConfig")
            .field("enabled", &self.enabled)
            .field("bot_token", &self.bot_token)
            .field("chat_id", &self.chat_id)
            .field(
                "proxy_url",
                &self.proxy_url.as_deref().map(redact_url_credentials),
            )
            .finish()
    }
}

/// The URL with `user:password@` replaced by `***@`. Text that does not parse as a
/// URL is replaced entirely, so nothing sensitive can slip through.
pub fn redact_url_credentials(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(mut parsed) => {
            if !parsed.username().is_empty() || parsed.password().is_some() {
                let _ = parsed.set_username("***");
                let _ = parsed.set_password(None);
            }
            parsed.to_string()
        }
        Err(_) => "<invalid url>".to_owned(),
    }
}

/// Credentials shorter than this are not scrubbed from texts: replacing a 1-2
/// character string would mangle unrelated words. The proxy URL itself is never put
/// into an error text, so a short credential cannot leak through it anyway.
const MIN_SCRUB_LEN: usize = 4;

/// User name and password of a proxy URL, in the forms that could show up in an error
/// text: as written in the URL (percent-encoded) and decoded. Strings shorter than
/// [`MIN_SCRUB_LEN`] are left out.
pub fn proxy_credentials(url: &str) -> Vec<String> {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for written in [Some(parsed.username()), parsed.password()]
        .into_iter()
        .flatten()
    {
        for form in [written.to_owned(), percent_decode(written)] {
            if form.chars().count() >= MIN_SCRUB_LEN && !out.contains(&form) {
                out.push(form);
            }
        }
    }
    out
}

/// Undo `%XX` escapes (invalid escapes stay as they are).
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| char::from(b).to_digit(16);
        if bytes[i] == b'%'
            && let (Some(hi), Some(lo)) = (
                bytes.get(i + 1).and_then(|&b| hex(b)),
                bytes.get(i + 2).and_then(|&b| hex(b)),
            )
        {
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What to show about a saved proxy: `set (with credentials)`, `set` or `not set`.
/// Never the URL itself.
pub fn proxy_state(proxy_url: Option<&str>) -> &'static str {
    match proxy_url {
        None => "not set",
        Some(url) => match reqwest::Url::parse(url) {
            Ok(u) if !u.username().is_empty() || u.password().is_some() => "set (with credentials)",
            _ => "set",
        },
    }
}

impl TelegramConfig {
    /// All problems with this configuration. Required fields are only required when
    /// the channel is enabled; formats are always checked when a value is present.
    pub fn validate(&self) -> Vec<FieldError> {
        let mut errors = Vec::new();
        if self.enabled && self.bot_token.is_none() {
            errors.push(FieldError::new("bot_token", "required"));
        }
        if let Some(token) = &self.bot_token
            && let Err(e) = validate_bot_token(token.expose())
        {
            errors.push(FieldError::new("bot_token", e));
        }
        if (self.enabled || !self.chat_id.is_empty())
            && let Err(e) = validate_chat_id(&self.chat_id)
        {
            errors.push(FieldError::new("chat_id", e));
        }
        if let Some(proxy) = &self.proxy_url
            && let Err(e) = validate_proxy_url(proxy)
        {
            errors.push(FieldError::new("proxy_url", e));
        }
        errors
    }

    /// Can a message be sent with this configuration (token and chat id present)?
    pub fn is_complete(&self) -> bool {
        self.bot_token.is_some() && !self.chat_id.is_empty()
    }
}

/// Bot tokens look like `123456789:AA...`. We only reject the obviously wrong.
pub fn validate_bot_token(token: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err("required".into());
    }
    if token.chars().any(char::is_whitespace) {
        return Err("must not contain spaces".into());
    }
    if !token.contains(':') {
        return Err("expected the form 123456789:ABC... as given by @BotFather".into());
    }
    Ok(())
}

/// A Telegram chat id: an integer (negative for groups) or `@channelname`.
pub fn validate_chat_id(chat_id: &str) -> Result<(), String> {
    if chat_id.is_empty() {
        return Err("required".into());
    }
    let numeric = chat_id.parse::<i64>().is_ok();
    let channel = chat_id.strip_prefix('@').is_some_and(|name| {
        name.len() >= 2 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    });
    if numeric || channel {
        Ok(())
    } else {
        Err(
            "expected a number such as 123456789 (or -100123... for groups), or @channelname"
                .into(),
        )
    }
}

/// Proxy URL schemes we accept. `socks5h` resolves DNS through the proxy, which is
/// what you want when `api.telegram.org` cannot be resolved locally.
pub const PROXY_SCHEMES: &[&str] = &["socks5", "socks5h", "http", "https"];

pub fn validate_proxy_url(url: &str) -> Result<(), String> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|_| "not a valid URL, expected e.g. socks5h://host:1080".to_string())?;
    if !PROXY_SCHEMES.contains(&parsed.scheme()) {
        return Err(format!(
            "unsupported scheme `{}`; use one of: {}",
            parsed.scheme(),
            PROXY_SCHEMES.join(", ")
        ));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err("the proxy URL has no host".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------- SMTP

/// How the connection to the SMTP server is secured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsMode {
    /// TLS from the first byte (SMTPS), usually port 465.
    #[default]
    Implicit,
    /// Plain connection upgraded with the STARTTLS command, usually port 587.
    /// If the server does not offer STARTTLS the send fails; it never falls back to
    /// plain text.
    StartTls,
    /// **No encryption at all**, credentials and mail travel in clear text. Only for
    /// tests and for a trusted LAN relay. Never use it across the internet.
    None,
}

impl TlsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            TlsMode::Implicit => "implicit",
            TlsMode::StartTls => "starttls",
            TlsMode::None => "none",
        }
    }

    /// The usual port for this mode (25 for `none`).
    pub fn default_port(self) -> u16 {
        match self {
            TlsMode::Implicit => 465,
            TlsMode::StartTls => 587,
            TlsMode::None => 25,
        }
    }
}

impl std::str::FromStr for TlsMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "implicit" => Ok(TlsMode::Implicit),
            "starttls" => Ok(TlsMode::StartTls),
            "none" => Ok(TlsMode::None),
            _ => Err(format!(
                "unknown TLS mode `{s}`; use implicit, starttls or none"
            )),
        }
    }
}

/// SMTP (email) channel settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtpConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub tls: TlsMode,
    /// Empty = no authentication.
    pub username: String,
    pub password: Option<Secret<String>>,
    pub from: String,
    pub to: String,
}

impl Default for SmtpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            port: TlsMode::default().default_port(),
            tls: TlsMode::default(),
            username: String::new(),
            password: None,
            from: String::new(),
            to: String::new(),
        }
    }
}

impl SmtpConfig {
    pub fn validate(&self) -> Vec<FieldError> {
        let mut errors = Vec::new();
        if (self.enabled || !self.host.is_empty())
            && let Err(e) = validate_host(&self.host)
        {
            errors.push(FieldError::new("host", e));
        }
        if self.port == 0 {
            errors.push(FieldError::new("port", "must be between 1 and 65535"));
        }
        if (self.enabled || !self.from.is_empty())
            && let Err(e) = validate_email(&self.from)
        {
            errors.push(FieldError::new("from", e));
        }
        if (self.enabled || !self.to.is_empty())
            && let Err(e) = validate_email(&self.to)
        {
            errors.push(FieldError::new("to", e));
        }
        if !self.username.is_empty() && self.password.is_none() {
            errors.push(FieldError::new(
                "password",
                "required when a username is set",
            ));
        }
        errors
    }

    pub fn is_complete(&self) -> bool {
        !self.host.is_empty() && !self.from.is_empty() && !self.to.is_empty()
    }
}

/// Parse a port from form text: 1 to 65535.
pub fn validate_port(text: &str) -> Result<u16, String> {
    match text.trim().parse::<u32>() {
        Ok(p) if (1..=65535).contains(&p) => Ok(p as u16),
        _ => Err("must be a number between 1 and 65535".into()),
    }
}

/// A host name or IP address, without scheme or port.
pub fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("required".into());
    }
    if host.contains("://") || host.contains('/') || host.chars().any(char::is_whitespace) {
        return Err("enter only the host name, without scheme, path or spaces".into());
    }
    Ok(())
}

/// A single email address such as `alerts@example.org`. A display name
/// (`Name <a@b>`) is not accepted.
pub fn validate_email(address: &str) -> Result<(), String> {
    if address.is_empty() {
        return Err("required".into());
    }
    address
        .parse::<lettre::Address>()
        .map(|_| ())
        .map_err(|_| "not a valid email address".to_string())
}

// ------------------------------------------------------------------- storage

fn parse_bool(v: Option<String>) -> bool {
    v.is_some_and(|v| v == "true")
}

async fn text(store: &Store, key: &str) -> Result<String, StoreError> {
    Ok(store.get_setting(key).await?.unwrap_or_default())
}

/// Read and decrypt a secret setting. Empty or missing = not set.
async fn secret(
    store: &Store,
    enc_key: &Secret<[u8; 32]>,
    name: &str,
) -> Result<Option<Secret<String>>, ConfigStoreError> {
    match store.get_setting(name).await? {
        Some(stored) if !stored.is_empty() => Ok(Some(crypto::decrypt(enc_key, name, &stored)?)),
        _ => Ok(None),
    }
}

/// The settings that hold encrypted values. Everything that must know "does the
/// database hold secrets?" (key file handling, `reset-secrets`) goes through this list,
/// so a new encrypted setting only has to be added here.
pub const ENCRYPTED_KEYS: [&str; 3] = [
    keys::TELEGRAM_TOKEN,
    keys::TELEGRAM_PROXY,
    keys::SMTP_PASSWORD,
];

/// Every encrypted value that is actually stored (empty = "not set" is skipped), as
/// `(settings key, stored text)`. Nothing is decrypted here.
pub async fn stored_secrets(store: &Store) -> Result<Vec<(&'static str, String)>, StoreError> {
    let mut found = Vec::new();
    for name in ENCRYPTED_KEYS {
        if let Some(stored) = store.get_setting(name).await?
            && !stored.is_empty()
        {
            found.push((name, stored));
        }
    }
    Ok(found)
}

/// Delete the encrypted values and nothing else (chat id, SMTP host, enabled flags
/// stay). Returns the settings keys that were cleared. Needs no key: it never decrypts.
pub async fn clear_secrets(store: &Store) -> Result<Vec<&'static str>, StoreError> {
    let mut cleared = Vec::new();
    for (name, _) in stored_secrets(store).await? {
        // Empty text is how "not set" is stored (see `put_secret`).
        store.set_setting(name, "").await?;
        cleared.push(name);
    }
    Ok(cleared)
}

pub async fn load_telegram(
    store: &Store,
    enc_key: &Secret<[u8; 32]>,
) -> Result<TelegramConfig, ConfigStoreError> {
    let proxy = secret(store, enc_key, keys::TELEGRAM_PROXY).await?;
    Ok(TelegramConfig {
        enabled: parse_bool(store.get_setting(keys::TELEGRAM_ENABLED).await?),
        bot_token: secret(store, enc_key, keys::TELEGRAM_TOKEN).await?,
        chat_id: text(store, keys::TELEGRAM_CHAT_ID).await?,
        proxy_url: proxy.map(|p| p.expose().clone()).filter(|p| !p.is_empty()),
    })
}

/// The encryption step of a save: `(settings key, plaintext)` to stored text. Passed in
/// so a test can make it fail.
type Encrypt<'a> = &'a (dyn Fn(&str, &str) -> Result<String, CryptoError> + Sync);

/// Encrypt an optional secret for its key; `None` is stored as the empty string.
fn secret_pair(
    encrypt: Encrypt<'_>,
    name: &'static str,
    value: Option<&str>,
) -> Result<(&'static str, String), CryptoError> {
    let stored = match value {
        Some(v) => encrypt(name, v)?,
        None => String::new(),
    };
    Ok((name, stored))
}

/// Save the Telegram settings. Everything is encrypted first and then all keys are
/// written in **one** transaction, so a failure leaves the old settings untouched and a
/// reader never sees a half-saved configuration.
pub async fn save_telegram(
    store: &Store,
    enc_key: &Secret<[u8; 32]>,
    cfg: &TelegramConfig,
) -> Result<(), ConfigStoreError> {
    save_telegram_with(store, &|n, v| crypto::encrypt(enc_key, n, v), cfg).await
}

async fn save_telegram_with(
    store: &Store,
    encrypt: Encrypt<'_>,
    cfg: &TelegramConfig,
) -> Result<(), ConfigStoreError> {
    let pairs = vec![
        (keys::TELEGRAM_ENABLED, cfg.enabled.to_string()),
        secret_pair(
            encrypt,
            keys::TELEGRAM_TOKEN,
            cfg.bot_token.as_ref().map(|t| t.expose().as_str()),
        )?,
        (keys::TELEGRAM_CHAT_ID, cfg.chat_id.clone()),
        // Always encrypted: the URL may carry `user:password@`.
        secret_pair(encrypt, keys::TELEGRAM_PROXY, cfg.proxy_url.as_deref())?,
    ];
    store.set_settings(pairs).await?;
    Ok(())
}

pub async fn load_smtp(
    store: &Store,
    enc_key: &Secret<[u8; 32]>,
) -> Result<SmtpConfig, ConfigStoreError> {
    let defaults = SmtpConfig::default();
    let tls = text(store, keys::SMTP_TLS)
        .await?
        .parse()
        .unwrap_or(defaults.tls);
    let port = text(store, keys::SMTP_PORT)
        .await?
        .parse()
        .unwrap_or(tls.default_port());
    Ok(SmtpConfig {
        enabled: parse_bool(store.get_setting(keys::SMTP_ENABLED).await?),
        host: text(store, keys::SMTP_HOST).await?,
        port,
        tls,
        username: text(store, keys::SMTP_USERNAME).await?,
        password: secret(store, enc_key, keys::SMTP_PASSWORD).await?,
        from: text(store, keys::SMTP_FROM).await?,
        to: text(store, keys::SMTP_TO).await?,
    })
}

/// Save the email settings, all or nothing (see [`save_telegram`]).
pub async fn save_smtp(
    store: &Store,
    enc_key: &Secret<[u8; 32]>,
    cfg: &SmtpConfig,
) -> Result<(), ConfigStoreError> {
    let pairs = vec![
        (keys::SMTP_ENABLED, cfg.enabled.to_string()),
        (keys::SMTP_HOST, cfg.host.clone()),
        (keys::SMTP_PORT, cfg.port.to_string()),
        (keys::SMTP_TLS, cfg.tls.as_str().to_owned()),
        (keys::SMTP_USERNAME, cfg.username.clone()),
        secret_pair(
            &|n, v| crypto::encrypt(enc_key, n, v),
            keys::SMTP_PASSWORD,
            cfg.password.as_ref().map(|p| p.expose().as_str()),
        )?,
        (keys::SMTP_FROM, cfg.from.clone()),
        (keys::SMTP_TO, cfg.to.clone()),
    ];
    store.set_settings(pairs).await?;
    Ok(())
}

/// The display time zone from the `display_tz` setting. A missing, empty or unknown
/// name falls back to UTC (with a warning for an unknown name), so a typo in the
/// settings never stops alerts from being sent.
pub async fn load_display_tz(store: &Store) -> TimeZone {
    let name = match store.get_setting(keys::DISPLAY_TZ).await {
        Ok(Some(name)) if !name.trim().is_empty() => name,
        _ => return TimeZone::UTC,
    };
    parse_tz(name.trim())
}

/// Look a zone up in the bundled tz database (works without system zoneinfo).
pub fn parse_tz(name: &str) -> TimeZone {
    match TimeZone::get(name) {
        Ok(tz) => tz,
        Err(_) => {
            tracing::warn!(tz = name, "unknown display_tz, using UTC");
            TimeZone::UTC
        }
    }
}

/// Check a time-zone name for the settings form.
pub fn validate_tz(name: &str) -> Result<(), String> {
    TimeZone::get(name)
        .map(|_| ())
        .map_err(|_| format!("unknown time zone `{name}`; use an IANA name such as Europe/Dublin"))
}

/// Parse `HH:MM` (24 h) for the heartbeat time.
pub fn validate_hhmm(text: &str) -> Result<(u8, u8), String> {
    let bad = || "expected HH:MM, e.g. 08:30".to_string();
    let (h, m) = text.split_once(':').ok_or_else(bad)?;
    let (h, m): (u8, u8) = (h.parse().map_err(|_| bad())?, m.parse().map_err(|_| bad())?);
    if h < 24 && m < 60 {
        Ok((h, m))
    } else {
        Err(bad())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> Secret<[u8; 32]> {
        Secret::new([b; 32])
    }

    #[test]
    fn proxy_schemes() {
        for ok in [
            "socks5://127.0.0.1:1080",
            "socks5h://proxy.example:1080",
            "http://proxy:3128",
            "https://proxy:443",
            "socks5h://user:pw@proxy:1080",
        ] {
            assert_eq!(validate_proxy_url(ok), Ok(()), "{ok}");
        }
        for bad in ["ftp://x:1", "socks4://x:1", "proxy:1080", "", "http://"] {
            assert!(validate_proxy_url(bad).is_err(), "{bad}");
        }
        let e = validate_proxy_url("ftp://x:1").unwrap_err();
        assert!(e.contains("socks5h"), "{e}");
    }

    #[test]
    fn ports() {
        assert_eq!(validate_port("465"), Ok(465));
        assert_eq!(validate_port(" 587 "), Ok(587));
        assert_eq!(validate_port("65535"), Ok(65535));
        for bad in ["0", "65536", "-1", "abc", ""] {
            assert!(validate_port(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn emails() {
        assert!(validate_email("alerts@example.org").is_ok());
        for bad in ["", "alerts", "a@", "@b.org", "Name <a@b.org>", "a b@c.org"] {
            assert!(validate_email(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn chat_ids() {
        for ok in ["123456789", "-100123456789", "@my_channel"] {
            assert!(validate_chat_id(ok).is_ok(), "{ok}");
        }
        for bad in ["", "abc", "@", "12 34"] {
            assert!(validate_chat_id(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn telegram_validation_is_per_field() {
        let mut cfg = TelegramConfig {
            enabled: true,
            ..Default::default()
        };
        let fields: Vec<_> = cfg.validate().iter().map(|e| e.field).collect();
        assert_eq!(fields, vec!["bot_token", "chat_id"]);

        cfg.bot_token = Some(Secret::new("123:abc".into()));
        cfg.chat_id = "42".into();
        cfg.proxy_url = Some("ftp://x".into());
        let fields: Vec<_> = cfg.validate().iter().map(|e| e.field).collect();
        assert_eq!(fields, vec!["proxy_url"]);

        // A disabled, empty channel is valid: nothing is required.
        assert!(TelegramConfig::default().validate().is_empty());
    }

    #[test]
    fn smtp_validation() {
        let mut cfg = SmtpConfig {
            enabled: true,
            ..Default::default()
        };
        let fields: Vec<_> = cfg.validate().iter().map(|e| e.field).collect();
        assert_eq!(fields, vec!["host", "from", "to"]);
        cfg.host = "smtp.example.org".into();
        cfg.from = "a@example.org".into();
        cfg.to = "b@example.org".into();
        cfg.username = "user".into();
        assert_eq!(cfg.validate()[0].field, "password");
        cfg.password = Some(Secret::new("pw".into()));
        assert!(cfg.validate().is_empty());
        cfg.port = 0;
        assert_eq!(cfg.validate()[0].field, "port");
    }

    #[test]
    fn tls_mode_parsing() {
        assert_eq!("StartTLS".parse::<TlsMode>(), Ok(TlsMode::StartTls));
        assert_eq!("implicit".parse::<TlsMode>(), Ok(TlsMode::Implicit));
        assert_eq!("none".parse::<TlsMode>(), Ok(TlsMode::None));
        assert!("ssl".parse::<TlsMode>().is_err());
        assert_eq!(TlsMode::Implicit.default_port(), 465);
        assert_eq!(TlsMode::StartTls.default_port(), 587);
    }

    #[test]
    fn hhmm() {
        assert_eq!(validate_hhmm("08:30"), Ok((8, 30)));
        assert_eq!(validate_hhmm("23:59"), Ok((23, 59)));
        for bad in ["24:00", "8", "08:60", "ab:cd", ""] {
            assert!(validate_hhmm(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn time_zones_come_from_the_bundled_database() {
        assert!(validate_tz("Europe/Dublin").is_ok());
        assert!(validate_tz("Mars/Olympus").is_err());
        assert_eq!(parse_tz("Mars/Olympus"), TimeZone::UTC);
    }

    #[tokio::test]
    async fn config_round_trips_and_secrets_are_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("pingwin.redb")).unwrap();

        // Defaults when nothing is stored.
        let empty = load_telegram(&store, &key(1)).await.unwrap();
        assert_eq!(empty, TelegramConfig::default());
        assert_eq!(
            load_smtp(&store, &key(1)).await.unwrap(),
            SmtpConfig::default()
        );

        let tg = TelegramConfig {
            enabled: true,
            bot_token: Some(Secret::new("123:SECRETTOKEN".into())),
            chat_id: "42".into(),
            proxy_url: Some("socks5h://127.0.0.1:1080".into()),
        };
        save_telegram(&store, &key(1), &tg).await.unwrap();
        assert_eq!(load_telegram(&store, &key(1)).await.unwrap(), tg);
        let raw = store
            .get_setting(keys::TELEGRAM_TOKEN)
            .await
            .unwrap()
            .unwrap();
        assert!(!raw.contains("SECRETTOKEN"));
        let raw_proxy = store
            .get_setting(keys::TELEGRAM_PROXY)
            .await
            .unwrap()
            .unwrap();
        assert!(raw_proxy.starts_with("v1:") && !raw_proxy.contains("127.0.0.1"));

        // Wrong key: a clear error, not garbage.
        let err = load_telegram(&store, &key(2)).await.unwrap_err();
        assert!(err.to_string().contains("encryption key"), "{err}");

        let smtp = SmtpConfig {
            enabled: true,
            host: "smtp.example.org".into(),
            port: 587,
            tls: TlsMode::StartTls,
            username: "u".into(),
            password: Some(Secret::new("pw".into())),
            from: "a@example.org".into(),
            to: "b@example.org".into(),
        };
        save_smtp(&store, &key(1), &smtp).await.unwrap();
        assert_eq!(load_smtp(&store, &key(1)).await.unwrap(), smtp);
    }

    #[tokio::test]
    async fn display_tz_defaults_to_utc() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("pingwin.redb")).unwrap();
        assert_eq!(load_display_tz(&store).await, TimeZone::UTC);
        store
            .set_setting(keys::DISPLAY_TZ, "Europe/Dublin")
            .await
            .unwrap();
        assert_ne!(load_display_tz(&store).await, TimeZone::UTC);
    }

    #[test]
    fn proxy_credentials_cover_raw_and_encoded_forms_and_skip_short_ones() {
        let creds = proxy_credentials("socks5h://us%40er12:p%2Fss%3Aword@host:1080");
        for expected in ["us%40er12", "us@er12", "p%2Fss%3Aword", "p/ss:word"] {
            assert!(creds.contains(&expected.to_owned()), "{creds:?}");
        }
        // Too short to scrub safely: nothing is returned.
        assert!(proxy_credentials("socks5h://ab:xyz@host:1080").is_empty());
        assert!(proxy_credentials("not a url").is_empty());
    }

    #[test]
    fn proxy_state_never_shows_the_url() {
        assert_eq!(proxy_state(None), "not set");
        assert_eq!(proxy_state(Some("socks5h://host:1080")), "set");
        assert_eq!(
            proxy_state(Some("socks5h://u:secret@host:1080")),
            "set (with credentials)"
        );
    }

    #[tokio::test]
    async fn a_failing_save_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("pingwin.redb")).unwrap();
        let old = TelegramConfig {
            enabled: true,
            bot_token: Some(Secret::new("1:OLD".to_owned())),
            chat_id: "1".to_owned(),
            proxy_url: None,
        };
        save_telegram(&store, &key(1), &old).await.unwrap();

        let new = TelegramConfig {
            enabled: false,
            bot_token: Some(Secret::new("2:NEW".to_owned())),
            chat_id: "2".to_owned(),
            proxy_url: Some("socks5h://proxy:1".to_owned()),
        };
        let k = key(1);
        // The token encrypts fine, the proxy fails: nothing may be written.
        let failing = |name: &str, v: &str| {
            if name == keys::TELEGRAM_PROXY {
                Err(CryptoError::Encrypt)
            } else {
                crypto::encrypt(&k, name, v)
            }
        };
        assert!(save_telegram_with(&store, &failing, &new).await.is_err());
        assert_eq!(load_telegram(&store, &k).await.unwrap(), old);
    }
}
