//! Telegram Bot API client: `sendMessage` and `getUpdates`.
//!
//! # TLS
//!
//! `reqwest` is built with `rustls-no-provider` and given a ready-made rustls
//! configuration (ring crypto provider, Mozilla root certificates from
//! `webpki-roots`), the same recipe as the HTTPS probe. That keeps the binary free of
//! OpenSSL and aws-lc, and independent of a system certificate store, which a
//! `FROM scratch` image does not have.
//!
//! # Errors the owner can act on
//!
//! [`TelegramError`] has short, exact messages meant to be shown in the dashboard:
//! `401 Unauthorized` (wrong token), `chat not found` (wrong chat id),
//! `connection timed out`, `proxy error: ...`.
//!
//! # The token never leaves this module
//!
//! The Bot API puts the token in the URL path (`/bot<token>/sendMessage`), and
//! `reqwest` errors like to print the URL. Two defences:
//!
//! 1. The token is stored as a [`Secret`], so `Debug` of the client is `[redacted]`.
//! 2. Every error string built here goes through [`redact`], which removes the token
//!    and, as a second net, anything that looks like `/bot<...>` in a path. Errors
//!    are also built from the error *chain* with the URL stripped
//!    (`reqwest::Error::without_url`).
//!
//! No log statement in this module prints a URL.
//!
//! # Proxy
//!
//! A proxy is used **only** when one is configured explicitly. The client is built with
//! `no_proxy()`, so the `HTTPS_PROXY` / `ALL_PROXY` environment variables are ignored:
//! a stray variable in the container must not silently reroute (or break) alerts. The
//! proxy credentials (`user:pass@`) are scrubbed from every error text and from `Debug`.
//!
//! # Rate limiting (HTTP 429)
//!
//! Telegram answers `429 Too Many Requests` with `parameters.retry_after` (seconds).
//! That is **not** an outage: [`TelegramError::RateLimited`] carries the wait. A short
//! wait (up to [`MAX_INLINE_WAIT`]) is honoured here and the request is tried once
//! more; a longer one is returned to the caller, which schedules the next attempt.

use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConfig, RootCertStore};

use super::config::TelegramConfig;
use crate::config::Secret;

pub const DEFAULT_BASE_URL: &str = "https://api.telegram.org";

/// Per-request timeout (connect + request + response).
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Pause before the single retry.
pub const RETRY_DELAY: Duration = Duration::from_secs(1);
/// Telegram rejects messages longer than 4096 characters; we stay below with margin.
pub const MAX_TEXT_CHARS: usize = 4000;
/// A `retry_after` up to this long is waited out inside [`TelegramClient::send_message`].
pub const MAX_INLINE_WAIT: Duration = Duration::from_secs(30);
/// Used when a 429 carries no `retry_after`.
const DEFAULT_RETRY_AFTER: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TelegramError {
    #[error("Telegram is not configured (bot token or chat id missing)")]
    NotConfigured,
    #[error("connection timed out")]
    Timeout,
    #[error("proxy error: {0}")]
    Proxy(String),
    #[error("connection failed: {0}")]
    Connect(String),
    /// The API answered with `ok: false`.
    #[error("{}", api_message(*code, description))]
    Api { code: u16, description: String },
    /// HTTP 429: too many requests. The service works; we must slow down.
    #[error("Telegram rate limit hit (retry after {} s)", retry_after.as_secs())]
    RateLimited { retry_after: Duration },
    #[error("unexpected response from Telegram (HTTP {0})")]
    BadResponse(u16),
    #[error("invalid proxy URL: {0}")]
    InvalidProxy(String),
}

/// `401 Unauthorized`, `chat not found`, or the API's own words.
fn api_message(code: u16, description: &str) -> String {
    // Telegram prefixes many descriptions with "Bad Request: " or "Forbidden: ".
    let short = description
        .strip_prefix("Bad Request: ")
        .unwrap_or(description);
    match code {
        401 => "401 Unauthorized (check the bot token)".to_string(),
        400 if short.contains("chat not found") => "chat not found".to_string(),
        _ => format!("Telegram error {code}: {short}"),
    }
}

impl TelegramError {
    /// Worth one more try? Wrong credentials are not: asking again gives the same answer.
    fn is_transient(&self) -> bool {
        match self {
            TelegramError::Timeout | TelegramError::Proxy(_) | TelegramError::Connect(_) => true,
            TelegramError::Api { code, .. } => *code >= 500,
            // Handled separately in `call_with_retry`: Telegram dictates the wait.
            TelegramError::RateLimited { .. } => false,
            TelegramError::BadResponse(status) => *status >= 500,
            TelegramError::NotConfigured | TelegramError::InvalidProxy(_) => false,
        }
    }
}

/// A chat that recently talked to the bot (for the "Detect chat ID" helper).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatInfo {
    pub id: i64,
    /// Group title, `@username`, or the person's name.
    pub title: String,
    /// `private`, `group`, `supergroup` or `channel`.
    pub kind: String,
}

pub struct TelegramClient {
    http: reqwest::Client,
    base_url: String,
    token: Secret<String>,
    chat_id: String,
    has_proxy: bool,
    /// Proxy user name and password, scrubbed from error texts.
    proxy_secrets: Vec<String>,
    retry_delay: Duration,
    /// Longest `retry_after` that is waited out inside a request.
    max_inline_wait: Duration,
}

impl std::fmt::Debug for TelegramClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramClient")
            .field("token", &self.token)
            .field("chat_id", &self.chat_id)
            .finish_non_exhaustive()
    }
}

impl TelegramClient {
    /// Build a client from a (possibly unsaved) configuration. `base_url` is
    /// [`DEFAULT_BASE_URL`] in production; tests point it at a mock server.
    pub fn new(cfg: &TelegramConfig, base_url: &str) -> Result<Self, TelegramError> {
        let token = cfg.bot_token.clone().ok_or(TelegramError::NotConfigured)?;
        let mut builder = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(REQUEST_TIMEOUT)
            .tls_backend_preconfigured(tls_config()?)
            // Never pick up HTTPS_PROXY / ALL_PROXY from the environment.
            .no_proxy();
        let mut proxy_secrets = Vec::new();
        if let Some(proxy) = &cfg.proxy_url {
            proxy_secrets = super::config::proxy_credentials(proxy);
            let proxy = reqwest::Proxy::all(proxy)
                .map_err(|_| TelegramError::InvalidProxy("not a valid proxy URL".into()))?;
            builder = builder.proxy(proxy);
        }
        let http = builder.build().map_err(|e| {
            TelegramError::Connect(scrub(&chain(&e), token.expose(), &proxy_secrets))
        })?;
        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_owned(),
            token,
            chat_id: cfg.chat_id.clone(),
            has_proxy: cfg.proxy_url.is_some(),
            proxy_secrets,
            retry_delay: RETRY_DELAY,
            max_inline_wait: MAX_INLINE_WAIT,
        })
    }

    /// Change the pause before the retry (tests use zero).
    pub fn with_retry_delay(mut self, delay: Duration) -> Self {
        self.retry_delay = delay;
        self
    }

    /// Change how long a 429 `retry_after` may be waited out inside a request. The
    /// notifier passes zero: it never sleeps while holding its lock, it schedules the
    /// retry instead.
    pub fn with_max_inline_wait(mut self, wait: Duration) -> Self {
        self.max_inline_wait = wait;
        self
    }

    /// Send a plain-text message to the configured chat: one try plus one retry for
    /// transient failures (timeouts, connection problems, 5xx, rate limiting).
    pub async fn send_message(&self, text: &str) -> Result<(), TelegramError> {
        if self.chat_id.is_empty() {
            return Err(TelegramError::NotConfigured);
        }
        let text: String = text.chars().take(MAX_TEXT_CHARS).collect();
        let body = serde_json::json!({
            "chat_id": self.chat_id,
            "text": text,
            "disable_web_page_preview": true,
        });
        self.call_with_retry("sendMessage", &body).await.map(|_| ())
    }

    /// Recent chats that messaged the bot, newest first, without duplicates.
    pub async fn recent_chats(&self) -> Result<Vec<ChatInfo>, TelegramError> {
        let body = serde_json::json!({
            "limit": 100,
            "timeout": 0,
            "allowed_updates": ["message", "edited_message", "channel_post", "my_chat_member"],
        });
        let result = self.call_with_retry("getUpdates", &body).await?;
        Ok(chats_from_updates(&result))
    }

    async fn call_with_retry(
        &self,
        method: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, TelegramError> {
        match self.call(method, body).await {
            Err(TelegramError::RateLimited { retry_after })
                if retry_after <= self.max_inline_wait =>
            {
                tracing::warn!(?retry_after, method, "Telegram rate limit, waiting");
                tokio::time::sleep(retry_after).await;
                self.call(method, body).await
            }
            Err(e) if e.is_transient() => {
                tracing::warn!(error = %e, method, "Telegram request failed, retrying once");
                tokio::time::sleep(self.retry_delay).await;
                self.call(method, body).await
            }
            other => other,
        }
    }

    /// One HTTP call. Returns the `result` field of a successful response.
    async fn call(
        &self,
        method: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, TelegramError> {
        // The token is part of the URL by Telegram's design; this URL is never logged.
        let url = format!("{}/bot{}/{}", self.base_url, self.token.expose(), method);
        let response = self
            .http
            .post(url)
            .json(body)
            .send()
            .await
            .map_err(|e| self.classify(&e))?;
        let status = response.status().as_u16();
        let text = response.text().await.map_err(|e| self.classify(&e))?;
        let json: serde_json::Value =
            serde_json::from_str(&text).map_err(|_| TelegramError::BadResponse(status))?;
        if json["ok"].as_bool() == Some(true) {
            return Ok(json["result"].clone());
        }
        let code = json["error_code"]
            .as_u64()
            .and_then(|c| u16::try_from(c).ok())
            .unwrap_or(status);
        if code == 429 {
            let retry_after = json["parameters"]["retry_after"]
                .as_u64()
                .map_or(DEFAULT_RETRY_AFTER, Duration::from_secs);
            return Err(TelegramError::RateLimited { retry_after });
        }
        let description = json["description"].as_str().unwrap_or("").to_owned();
        Err(TelegramError::Api {
            code,
            description: redact(&description, self.token.expose()),
        })
    }

    fn classify(&self, e: &reqwest::Error) -> TelegramError {
        let detail = scrub(&chain(e), self.token.expose(), &self.proxy_secrets);
        if e.is_timeout() {
            TelegramError::Timeout
        } else if e.is_connect() && self.has_proxy {
            TelegramError::Proxy(detail)
        } else {
            TelegramError::Connect(detail)
        }
    }
}

/// Pull the distinct chats out of a `getUpdates` result array.
fn chats_from_updates(result: &serde_json::Value) -> Vec<ChatInfo> {
    let mut chats: Vec<ChatInfo> = Vec::new();
    let updates = result.as_array().map(Vec::as_slice).unwrap_or_default();
    for update in updates.iter().rev() {
        for field in [
            "message",
            "edited_message",
            "channel_post",
            "my_chat_member",
        ] {
            let chat = &update[field]["chat"];
            let Some(id) = chat["id"].as_i64() else {
                continue;
            };
            if chats.iter().any(|c| c.id == id) {
                continue;
            }
            let title = chat["title"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| chat["username"].as_str().map(|u| format!("@{u}")))
                .unwrap_or_else(|| {
                    let first = chat["first_name"].as_str().unwrap_or("");
                    let last = chat["last_name"].as_str().unwrap_or("");
                    format!("{first} {last}").trim().to_owned()
                });
            chats.push(ChatInfo {
                id,
                title,
                kind: chat["type"].as_str().unwrap_or("unknown").to_owned(),
            });
        }
    }
    chats
}

/// The error and its causes, joined, without the request URL.
fn chain(e: &reqwest::Error) -> String {
    use std::error::Error;
    let mut parts = vec![e.to_string()];
    let mut source = e.source();
    while let Some(s) = source {
        parts.push(s.to_string());
        source = s.source();
    }
    // `without_url` would only strip the top-level URL; scrubbing the joined text
    // in `redact` also covers causes. Dropping the generic first line keeps it short.
    if parts.len() > 1 {
        parts.remove(0);
    }
    parts.join(": ")
}

/// Remove the bot token from `text`, and, as a second net, anything shaped like
/// `/bot<token>` (up to the next `/`, quote or whitespace).
pub fn redact(text: &str, token: &str) -> String {
    let mut out = if token.is_empty() {
        text.to_owned()
    } else {
        text.replace(token, "<token>")
    };
    let mut search_from = 0;
    while let Some(pos) = out[search_from..].find("/bot") {
        let start = search_from + pos + 4;
        let end = out[start..]
            .find(|c: char| c == '/' || c == '"' || c == '\'' || c == ')' || c.is_whitespace())
            .map_or(out.len(), |i| start + i);
        if end > start && out[start..end] != *"<token>" {
            out.replace_range(start..end, "<token>");
        }
        search_from = start;
    }
    out
}

/// [`redact`] plus removal of the proxy credentials.
fn scrub(text: &str, token: &str, proxy_secrets: &[String]) -> String {
    let mut out = redact(text, token);
    for secret in proxy_secrets {
        out = out.replace(secret.as_str(), "<proxy-credential>");
    }
    out
}

/// rustls configuration: ring provider, Mozilla roots, no system store needed.
fn tls_config() -> Result<ClientConfig, TelegramError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TelegramError::Connect(format!("TLS setup failed: {e}")))?;
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const TOKEN: &str = "123456:SECRET-token_xyz";

    fn cfg(proxy: Option<&str>) -> TelegramConfig {
        TelegramConfig {
            enabled: true,
            bot_token: Some(Secret::new(TOKEN.into())),
            chat_id: "42".into(),
            proxy_url: proxy.map(str::to_owned),
        }
    }

    fn client(server: &MockServer) -> TelegramClient {
        TelegramClient::new(&cfg(None), &server.uri())
            .unwrap()
            .with_retry_delay(Duration::ZERO)
    }

    fn ok_body() -> serde_json::Value {
        serde_json::json!({"ok": true, "result": {"message_id": 1}})
    }

    #[tokio::test]
    async fn sends_message_to_the_bot_api() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/bot{TOKEN}/sendMessage")))
            .respond_with(ResponseTemplate::new(200).set_body_json(ok_body()))
            .expect(1)
            .mount(&server)
            .await;
        client(&server).send_message("hello").await.unwrap();

        let requests = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["chat_id"], "42");
        assert_eq!(body["text"], "hello");
    }

    #[tokio::test]
    async fn unauthorized_is_reported_exactly_and_not_retried() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!(
                {"ok": false, "error_code": 401, "description": "Unauthorized"}
            )))
            .expect(1)
            .mount(&server)
            .await;
        let err = client(&server).send_message("x").await.unwrap_err();
        assert!(err.to_string().starts_with("401 Unauthorized"), "{err}");
        assert!(!err.to_string().contains(TOKEN));
    }

    #[tokio::test]
    async fn chat_not_found() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!(
                {"ok": false, "error_code": 400, "description": "Bad Request: chat not found"}
            )))
            .mount(&server)
            .await;
        let err = client(&server).send_message("x").await.unwrap_err();
        assert_eq!(err.to_string(), "chat not found");
    }

    #[tokio::test]
    async fn server_error_is_retried_once() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(502).set_body_string("bad gateway"))
            .expect(2)
            .mount(&server)
            .await;
        let err = client(&server).send_message("x").await.unwrap_err();
        assert_eq!(err, TelegramError::BadResponse(502));
    }

    #[tokio::test]
    async fn retry_can_succeed() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500).set_body_string("oops"))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ok_body()))
            .mount(&server)
            .await;
        client(&server).send_message("x").await.unwrap();
    }

    #[tokio::test]
    async fn refused_connection_error_has_no_token() {
        // Port 1 on loopback: nothing listens there.
        let c = TelegramClient::new(&cfg(None), "http://127.0.0.1:1")
            .unwrap()
            .with_retry_delay(Duration::ZERO);
        let err = c.send_message("x").await.unwrap_err();
        let text = format!("{err} / {err:?}");
        assert!(matches!(err, TelegramError::Connect(_)), "{text}");
        assert!(!text.contains(TOKEN), "{text}");
        assert!(!text.contains("SECRET"), "{text}");
    }

    #[tokio::test]
    async fn dead_proxy_is_a_proxy_error() {
        let c = TelegramClient::new(
            &cfg(Some("socks5h://127.0.0.1:1")),
            "http://example.invalid",
        )
        .unwrap()
        .with_retry_delay(Duration::ZERO);
        let err = c.send_message("x").await.unwrap_err();
        assert!(matches!(err, TelegramError::Proxy(_)), "{err}");
        assert!(err.to_string().starts_with("proxy error:"));
        assert!(!err.to_string().contains("SECRET"));
    }

    #[tokio::test]
    async fn timeout_message() {
        // A server that accepts but never answers.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = listener.accept().await {
                held.push(s);
            }
        });
        let mut c = TelegramClient::new(&cfg(None), &format!("http://{addr}"))
            .unwrap()
            .with_retry_delay(Duration::ZERO);
        c.http = reqwest::Client::builder()
            .timeout(Duration::from_millis(200))
            .tls_backend_preconfigured(tls_config().unwrap())
            .build()
            .unwrap();
        let err = c.send_message("x").await.unwrap_err();
        assert_eq!(err, TelegramError::Timeout);
        assert_eq!(err.to_string(), "connection timed out");
    }

    #[tokio::test]
    async fn detects_recent_chats() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/bot{TOKEN}/getUpdates")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": [
                    {"update_id": 1, "message": {"chat": {"id": 7, "type": "private", "first_name": "Ann", "last_name": "B"}}},
                    {"update_id": 2, "message": {"chat": {"id": -100, "type": "supergroup", "title": "Ops"}}},
                    {"update_id": 3, "message": {"chat": {"id": 7, "type": "private", "first_name": "Ann"}}},
                    {"update_id": 4, "channel_post": {"chat": {"id": -200, "type": "channel", "username": "news"}}}
                ]
            })))
            .mount(&server)
            .await;
        let chats = client(&server).recent_chats().await.unwrap();
        assert_eq!(
            chats,
            vec![
                ChatInfo {
                    id: -200,
                    title: "@news".into(),
                    kind: "channel".into()
                },
                ChatInfo {
                    id: 7,
                    title: "Ann".into(),
                    kind: "private".into()
                },
                ChatInfo {
                    id: -100,
                    title: "Ops".into(),
                    kind: "supergroup".into()
                },
            ]
        );
    }

    #[test]
    fn redact_removes_token_and_bot_paths() {
        assert_eq!(redact("a 123:abc b", "123:abc"), "a <token> b");
        assert_eq!(
            redact(
                "error for url (https://api.telegram.org/bot999:zzz/sendMessage)",
                "123:abc"
            ),
            "error for url (https://api.telegram.org/bot<token>/sendMessage)"
        );
        assert_eq!(redact("nothing here", ""), "nothing here");
    }

    #[tokio::test]
    async fn rate_limit_waits_retry_after_and_retries() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!(
                {"ok": false, "error_code": 429, "description": "Too Many Requests: retry after 1",
                 "parameters": {"retry_after": 1}}
            )))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ok_body()))
            .mount(&server)
            .await;
        let started = std::time::Instant::now();
        client(&server).send_message("x").await.unwrap();
        assert!(started.elapsed() >= Duration::from_millis(900));
    }

    #[tokio::test]
    async fn long_rate_limit_is_returned_not_waited() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!(
                {"ok": false, "error_code": 429, "description": "Too Many Requests",
                 "parameters": {"retry_after": 3600}}
            )))
            .expect(1)
            .mount(&server)
            .await;
        let err = client(&server).send_message("x").await.unwrap_err();
        assert_eq!(
            err,
            TelegramError::RateLimited {
                retry_after: Duration::from_secs(3600)
            }
        );
    }

    #[tokio::test]
    async fn proxy_credentials_never_appear_in_errors_or_debug() {
        let proxy = "socks5h://proxyuser:proxy-pw-99@127.0.0.1:1";
        let c = TelegramClient::new(&cfg(Some(proxy)), "http://example.invalid")
            .unwrap()
            .with_retry_delay(Duration::ZERO);
        let err = c.send_message("x").await.unwrap_err();
        let text = format!("{err} {err:?} {c:?} {:?}", cfg(Some(proxy)));
        assert!(!text.contains("proxy-pw-99"), "{text}");
        assert!(!text.contains("proxyuser"), "{text}");
    }

    #[tokio::test]
    async fn percent_encoded_proxy_credentials_are_scrubbed_too() {
        // Raw and encoded forms of the password; the 2-character user name is too
        // short to scrub (and is never part of an error text anyway).
        let proxy = "socks5h://ab:p%40ss%2Fw0rd@127.0.0.1:1";
        let c = TelegramClient::new(&cfg(Some(proxy)), "http://example.invalid")
            .unwrap()
            .with_retry_delay(Duration::ZERO);
        let err = c.send_message("x").await.unwrap_err();
        let text = format!("{err} {err:?} {c:?}");
        assert!(
            !text.contains("p%40ss%2Fw0rd") && !text.contains("p@ss/w0rd"),
            "{text}"
        );
        assert_eq!(
            scrub(
                "boom p@ss/w0rd and p%40ss%2Fw0rd",
                "t",
                &super::super::config::proxy_credentials(proxy)
            ),
            "boom <proxy-credential> and <proxy-credential>"
        );
    }

    #[test]
    fn debug_output_hides_token() {
        let c = TelegramClient::new(&cfg(None), DEFAULT_BASE_URL).unwrap();
        assert!(!format!("{c:?}").contains("SECRET"));
    }

    #[test]
    fn missing_token_is_not_configured() {
        let mut c = cfg(None);
        c.bot_token = None;
        assert_eq!(
            TelegramClient::new(&c, DEFAULT_BASE_URL).unwrap_err(),
            TelegramError::NotConfigured
        );
    }
}
