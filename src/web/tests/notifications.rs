//! Tests of the Notifications page: saving the channel forms, write-only secrets,
//! the test buttons (with unsaved values) against a mock Telegram server and a mock
//! SMTP server, the chat-id helper, "Test failover" and the queue.

use super::write::{htmx_post, location, post};
use super::*;
use crate::notify::Notifier;
use crate::notify::config::{TelegramConfig, TlsMode, load_smtp, load_telegram};
use crate::notify::test_support::{Behavior, FakeSmtp};
use crate::store::codes::ChannelStatus;
use crate::store::schema::NotificationV1;
use wiremock::matchers::{method, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn key() -> Secret<[u8; 32]> {
    Secret::new([9; 32])
}

/// Strings that must never show up in any page.
const SAVED_TOKEN: &str = "111111:SAVED-bot-token-value";
const TYPED_TOKEN: &str = "222222:TYPED-bot-token-value";
const PROXY: &str = "socks5h://proxyuser:proxy-pass-value@127.0.0.1:1";
const SMTP_PASSWORD: &str = "smtp-password-value";
const SECRETS: [&str; 5] = [
    SAVED_TOKEN,
    TYPED_TOKEN,
    "proxy-pass-value",
    SMTP_PASSWORD,
    "proxyuser",
];

struct Fx {
    h: Harness,
    cookie: String,
    token: String,
    tg: MockServer,
    smtp: FakeSmtp,
}

async fn fixture() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("pingwin.redb")).unwrap();
    let tg = MockServer::start().await;
    let smtp = FakeSmtp::start(Behavior::Accept).await;
    let notifier = Notifier::new(store.clone(), key())
        .with_telegram_base_url(&tg.uri(), Duration::ZERO)
        .with_flush_pace(Duration::ZERO);
    let n = notifier.clone();
    let h = harness_over(dir, store, false, None, super::super::ARGON2_SLOTS, |s| {
        s.notifier = Some(n);
    });
    let (cookie, token) = session_for(&h);
    Fx {
        h,
        cookie,
        token,
        tg,
        smtp,
    }
}

impl Fx {
    async fn get(&self, uri: &str) -> Response<Body> {
        send(&self.h.app, get_with_cookie(uri, &self.cookie)).await
    }

    async fn post(&self, uri: &str, fields: &[(&str, &str)]) -> Response<Body> {
        send(&self.h.app, post(&self.cookie, &self.token, uri, fields)).await
    }

    async fn htmx(&self, uri: &str, fields: &[(&str, &str)]) -> Response<Body> {
        let mut req = htmx_post(&self.cookie, &self.token, uri);
        // htmx sends the form fields in the body; `htmx_post` has none, so rebuild.
        let mut all = fields.to_vec();
        all.push(("csrf_token", &self.token));
        *req.body_mut() = Body::from(serde_urlencoded::to_string(all).unwrap());
        send(&self.h.app, req).await
    }

    /// Body of a response, checked for leaked secrets.
    async fn text(&self, resp: Response<Body>) -> String {
        let text = body_text(resp).await;
        for secret in SECRETS {
            assert!(!text.contains(secret), "secret {secret:?} leaked into HTML");
        }
        text
    }

    async fn save_telegram_ok(&self) {
        let resp = self
            .post(
                "/notifications/telegram",
                &[
                    ("enabled", "on"),
                    ("bot_token", SAVED_TOKEN),
                    ("chat_id", "42"),
                    ("proxy_url", PROXY),
                ],
            )
            .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    }

    async fn save_smtp_ok(&self) {
        let port = self.smtp.port().to_string();
        let resp = self
            .post("/notifications/smtp", &smtp_fields(&port, SMTP_PASSWORD))
            .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{}", location(&resp));
    }

    async fn tg_up(&self) {
        self.tg.reset().await;
        Mock::given(method("POST"))
            .and(path_regex(r"/bot.*/sendMessage"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"ok": true, "result": {"message_id": 1}})),
            )
            .mount(&self.tg)
            .await;
    }

    async fn tg_requests(&self) -> Vec<String> {
        self.tg
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.url.path().to_owned())
            .collect()
    }
}

fn smtp_fields<'a>(port: &'a str, password: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("enabled", "on"),
        ("host", "127.0.0.1"),
        ("port", port),
        ("tls", "none"),
        ("username", "owner"),
        ("password", password),
        ("from", "pingwin@example.org"),
        ("to", "owner@example.org"),
    ]
}

#[tokio::test]
async fn the_page_shows_both_channels_and_the_queue() {
    let fx = fixture().await;
    let html = fx.text(fx.get("/notifications").await).await;
    for expected in [
        "Telegram",
        "Email (SMTP)",
        "Queue",
        "Disabled",
        "Nothing is waiting",
        "Detect chat ID",
        "Test failover",
        "name=\"csrf_token\"",
    ] {
        assert!(html.contains(expected), "missing {expected:?}");
    }
    assert!(!html.contains("coming soon"));
}

#[tokio::test]
async fn saving_needs_the_csrf_token() {
    let fx = fixture().await;
    for path in [
        "/notifications/telegram",
        "/notifications/smtp",
        "/notifications/telegram/test",
        "/notifications/telegram/chats",
        "/notifications/smtp/test",
        "/notifications/smtp/failover-test",
        "/notifications/telegram/clear/bot_token",
        "/notifications/telegram/clear/proxy_url",
        "/notifications/smtp/clear/password",
        "/notifications/queue/retry",
        "/notifications/queue/1/discard",
    ] {
        let resp = send(
            &fx.h.app,
            form_post(path, &fx.cookie, &[("bot_token", SAVED_TOKEN)]),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{path}");
    }
    let saved = load_telegram(&fx.h.store, &key()).await.unwrap();
    assert!(saved.bot_token.is_none());
}

#[tokio::test]
async fn telegram_settings_are_saved_encrypted_and_never_rendered() {
    let fx = fixture().await;
    fx.save_telegram_ok().await;

    let saved = load_telegram(&fx.h.store, &key()).await.unwrap();
    assert!(saved.enabled);
    assert_eq!(saved.bot_token.unwrap().expose(), SAVED_TOKEN);
    assert_eq!(saved.chat_id, "42");
    assert_eq!(saved.proxy_url.as_deref(), Some(PROXY));
    // The raw settings rows are ciphertext.
    let raw =
        fx.h.store
            .get_setting("notify.telegram.bot_token")
            .await
            .unwrap()
            .unwrap();
    assert!(!raw.contains("SAVED-bot-token-value"));

    let html = fx.text(fx.get("/notifications?saved=telegram").await).await;
    assert!(html.contains("Telegram settings saved"));
    assert!(html.contains("Currently: set</span>"), "{html}");
    assert!(html.contains("Currently: set (with credentials)"));
    assert!(html.contains("value=\"42\""));
}

#[tokio::test]
async fn an_empty_secret_field_keeps_the_stored_value_and_a_typed_one_replaces_it() {
    let fx = fixture().await;
    fx.save_telegram_ok().await;

    // Change the chat id only: token and proxy stay.
    let resp = fx
        .post(
            "/notifications/telegram",
            &[("enabled", "on"), ("chat_id", "43")],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let saved = load_telegram(&fx.h.store, &key()).await.unwrap();
    assert_eq!(saved.bot_token.unwrap().expose(), SAVED_TOKEN);
    assert_eq!(saved.proxy_url.as_deref(), Some(PROXY));
    assert_eq!(saved.chat_id, "43");

    // A typed value replaces the token; the proxy stays.
    let resp = fx
        .post(
            "/notifications/telegram",
            &[
                ("enabled", "on"),
                ("chat_id", "43"),
                ("bot_token", TYPED_TOKEN),
            ],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let saved = load_telegram(&fx.h.store, &key()).await.unwrap();
    assert_eq!(saved.bot_token.unwrap().expose(), TYPED_TOKEN);
    assert_eq!(saved.proxy_url.as_deref(), Some(PROXY));
}

#[tokio::test]
async fn each_clear_button_removes_only_its_own_secret() {
    let fx = fixture().await;
    fx.save_telegram_ok().await;
    fx.save_smtp_ok().await;

    // Telegram bot token: htmx gets just the fragment.
    let resp = fx
        .htmx(
            "/notifications/telegram/clear/bot_token",
            &[("chat_id", "99")],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = fx.text(resp).await;
    assert!(html.contains("id=\"tg-token-state\""), "{html}");
    assert!(html.contains("Currently: not set"), "{html}");
    assert!(!html.contains("<html") && !html.contains("<form") && !html.contains("Clear"));
    let tg = load_telegram(&fx.h.store, &key()).await.unwrap();
    assert!(tg.bot_token.is_none());
    assert_eq!(tg.proxy_url.as_deref(), Some(PROXY));
    // Non-secret settings (and the unsaved "chat_id" of the request) are untouched.
    assert!(tg.enabled);
    assert_eq!(tg.chat_id, "42");
    assert_eq!(
        load_smtp(&fx.h.store, &key())
            .await
            .unwrap()
            .password
            .unwrap()
            .expose(),
        SMTP_PASSWORD
    );

    // Proxy URL.
    let resp = fx
        .htmx("/notifications/telegram/clear/proxy_url", &[])
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(fx.text(resp).await.contains("id=\"tg-proxy-state\""));
    let tg = load_telegram(&fx.h.store, &key()).await.unwrap();
    assert!(tg.proxy_url.is_none());
    assert_eq!(tg.chat_id, "42");
    assert!(
        load_smtp(&fx.h.store, &key())
            .await
            .unwrap()
            .password
            .is_some()
    );

    // SMTP password only.
    let resp = fx.htmx("/notifications/smtp/clear/password", &[]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(fx.text(resp).await.contains("id=\"smtp-pass-state\""));
    let smtp = load_smtp(&fx.h.store, &key()).await.unwrap();
    assert!(smtp.password.is_none());
    assert_eq!(smtp.host, "127.0.0.1");
    assert_eq!(smtp.username, "owner");
    assert_eq!(smtp.from, "pingwin@example.org");

    // Nothing is set now: the page has no Clear buttons.
    let html = fx.text(fx.get("/notifications").await).await;
    assert!(!html.contains("/clear/"), "{html}");
    assert!(!html.contains("clear_bot_token"));
}

#[tokio::test]
async fn clear_buttons_show_only_for_stored_secrets_and_confirm() {
    let fx = fixture().await;
    let html = fx.text(fx.get("/notifications").await).await;
    assert!(!html.contains("/clear/"));
    fx.save_telegram_ok().await;
    let html = fx.text(fx.get("/notifications").await).await;
    assert!(html.contains("hx-post=\"/notifications/telegram/clear/bot_token\""));
    // Telegram was saved enabled, so the confirm text warns about the failing alerts.
    assert!(
        html.contains(
            "hx-confirm=\"Clear the stored bot token? Telegram is enabled: alerts by Telegram will fail until a new token is saved.\""
        ),
        "{html}"
    );
    // The proxy is optional: plain question.
    assert!(html.contains("hx-confirm=\"Clear the stored proxy URL?\""));
    assert!(html.contains("hx-target=\"#tg-token-state\""));
    assert!(html.contains("hx-post=\"/notifications/telegram/clear/proxy_url\""));
    assert!(!html.contains("/notifications/smtp/clear/password"));
}

#[tokio::test]
async fn clearing_without_javascript_redirects_with_a_flash() {
    let fx = fixture().await;
    fx.save_telegram_ok().await;
    let resp = fx
        .post("/notifications/telegram/clear/bot_token", &[])
        .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let to = location(&resp);
    assert!(to.starts_with("/notifications?saved="), "{to}");
    let html = fx.text(fx.get(&to).await).await;
    assert!(html.contains("Stored bot token cleared"), "{html}");
    assert!(
        load_telegram(&fx.h.store, &key())
            .await
            .unwrap()
            .bot_token
            .is_none()
    );
}

#[tokio::test]
async fn clearing_an_unknown_field_is_a_404_and_changes_nothing() {
    let fx = fixture().await;
    fx.save_telegram_ok().await;
    fx.save_smtp_ok().await;
    for path in [
        "/notifications/telegram/clear/password",
        "/notifications/smtp/clear/bot_token",
        "/notifications/telegram/clear/chat_id",
        "/notifications/queue/clear/password",
        "/notifications/telegram/clear/nope",
    ] {
        let resp = fx.post(path, &[]).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{path}");
        let resp = fx.htmx(path, &[]).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{path}");
    }
    let tg = load_telegram(&fx.h.store, &key()).await.unwrap();
    assert!(tg.bot_token.is_some() && tg.proxy_url.is_some());
    assert!(
        load_smtp(&fx.h.store, &key())
            .await
            .unwrap()
            .password
            .is_some()
    );
}

#[tokio::test]
async fn invalid_telegram_input_rerenders_inline_and_saves_nothing() {
    let fx = fixture().await;
    let resp = fx
        .post(
            "/notifications/telegram",
            &[
                ("enabled", "on"),
                ("bot_token", "no colon in this token"),
                ("chat_id", "not-a-chat"),
                ("proxy_url", "ftp://proxy-pass-value@host:1"),
            ],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = fx.text(resp).await;
    assert!(html.contains("must not contain spaces"), "{html}");
    assert!(html.contains("expected a number such as 123456789"));
    assert!(html.contains("unsupported scheme"));
    // What was typed in a secret field is not echoed back.
    assert!(!html.contains("no colon in this token"));
    // Nothing was saved.
    let saved = load_telegram(&fx.h.store, &key()).await.unwrap();
    assert_eq!(saved, TelegramConfig::default());

    // Enabled without a token or chat id.
    let resp = fx
        .post("/notifications/telegram", &[("enabled", "on")])
        .await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body_text(resp).await.contains("required"));
}

#[tokio::test]
async fn smtp_settings_are_saved_validated_and_the_password_stays_hidden() {
    let fx = fixture().await;
    let resp = fx
        .post(
            "/notifications/smtp",
            &[
                ("enabled", "on"),
                ("host", "mail.example.org"),
                ("port", "70000"),
                ("tls", "starttls"),
                ("username", "owner"),
                ("password", SMTP_PASSWORD),
                ("from", "not an address"),
                ("to", "owner@example.org"),
            ],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = fx.text(resp).await;
    assert!(html.contains("must be a number between 1 and 65535"));
    assert!(html.contains("not a valid email address"));
    assert!(
        load_smtp(&fx.h.store, &key())
            .await
            .unwrap()
            .host
            .is_empty()
    );

    let good = [
        ("enabled", "on"),
        ("host", "mail.example.org"),
        ("port", "587"),
        ("tls", "starttls"),
        ("username", "owner"),
        ("password", SMTP_PASSWORD),
        ("from", "pingwin@example.org"),
        ("to", "owner@example.org"),
    ];
    assert_eq!(
        fx.post("/notifications/smtp", &good).await.status(),
        StatusCode::SEE_OTHER
    );
    let saved = load_smtp(&fx.h.store, &key()).await.unwrap();
    assert_eq!(saved.port, 587);
    assert_eq!(saved.tls, TlsMode::StartTls);
    assert_eq!(saved.password.unwrap().expose(), SMTP_PASSWORD);

    // Empty password field keeps it; the form shows only "set".
    let mut keep = good.to_vec();
    keep.retain(|(k, _)| *k != "password");
    keep.push(("password", ""));
    assert_eq!(
        fx.post("/notifications/smtp", &keep).await.status(),
        StatusCode::SEE_OTHER
    );
    let saved = load_smtp(&fx.h.store, &key()).await.unwrap();
    assert_eq!(saved.password.unwrap().expose(), SMTP_PASSWORD);
    let html = fx.text(fx.get("/notifications").await).await;
    assert!(html.contains("Currently: set</span>"));
    assert!(html.contains("<option value=\"starttls\" selected>"));

    // Clear the password (its own button), then a username without a password is
    // refused when saving.
    let resp = fx.post("/notifications/smtp/clear/password", &[]).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let resp = fx.post("/notifications/smtp", &keep).await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body_text(resp).await.contains("required when a username"));
    keep.retain(|(k, _)| *k != "username");
    keep.push(("username", ""));
    assert_eq!(
        fx.post("/notifications/smtp", &keep).await.status(),
        StatusCode::SEE_OTHER
    );
    assert!(
        load_smtp(&fx.h.store, &key())
            .await
            .unwrap()
            .password
            .is_none()
    );
}

#[tokio::test]
async fn send_test_uses_the_unsaved_form_values() {
    let fx = fixture().await;
    fx.tg_up().await;
    // Nothing is saved; the form carries everything.
    let resp = fx
        .htmx(
            "/notifications/telegram/test",
            &[("bot_token", TYPED_TOKEN), ("chat_id", "42")],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = fx.text(resp).await;
    assert!(html.contains("sent successfully in"), "{html}");
    assert!(html.contains(" ms"));
    // It went to the typed token's URL, and nothing was stored.
    let hit = fx.tg_requests().await;
    assert_eq!(hit, ["/bot222222:TYPED-bot-token-value/sendMessage"]);
    assert!(
        load_telegram(&fx.h.store, &key())
            .await
            .unwrap()
            .bot_token
            .is_none()
    );
    // The test is logged as an event.
    let events =
        fx.h.store
            .events_between(i64::MIN, i64::MAX, 10)
            .await
            .unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.message.contains("test message sent"))
    );
}

#[tokio::test]
async fn send_test_falls_back_to_the_stored_secret_when_the_field_is_empty() {
    let fx = fixture().await;
    fx.tg_up().await;
    let resp = fx
        .post(
            "/notifications/telegram",
            &[
                ("enabled", "on"),
                ("bot_token", SAVED_TOKEN),
                ("chat_id", "42"),
            ],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let resp = fx
        .htmx("/notifications/telegram/test", &[("chat_id", "42")])
        .await;
    assert!(fx.text(resp).await.contains("sent successfully"));
    assert_eq!(
        fx.tg_requests().await,
        ["/bot111111:SAVED-bot-token-value/sendMessage"]
    );
}

#[tokio::test]
async fn send_test_shows_the_exact_error_and_incomplete_forms_are_not_sent() {
    let fx = fixture().await;
    fx.tg.reset().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(401).set_body_json(
            serde_json::json!({"ok": false, "error_code": 401, "description": "Unauthorized"}),
        ))
        .mount(&fx.tg)
        .await;
    let resp = fx
        .htmx(
            "/notifications/telegram/test",
            &[("bot_token", TYPED_TOKEN), ("chat_id", "42")],
        )
        .await;
    let html = fx.text(resp).await;
    assert!(html.contains("401 Unauthorized"), "{html}");
    assert!(html.contains("failed after"));

    // No chat id: not even attempted.
    let before = fx.tg_requests().await.len();
    let resp = fx
        .htmx(
            "/notifications/telegram/test",
            &[("bot_token", TYPED_TOKEN)],
        )
        .await;
    let html = fx.text(resp).await;
    assert!(html.contains("Not sent, fix the form first"), "{html}");
    assert!(html.contains("chat id: required"));
    assert_eq!(fx.tg_requests().await.len(), before);
}

#[tokio::test]
async fn a_plain_post_of_the_test_button_returns_the_whole_page() {
    let fx = fixture().await;
    fx.tg_up().await;
    let resp = fx
        .post(
            "/notifications/telegram/test",
            &[("bot_token", TYPED_TOKEN), ("chat_id", "42")],
        )
        .await;
    let html = fx.text(resp).await;
    assert!(html.contains("<h1>Notifications</h1>"));
    assert!(html.contains("sent successfully"));
}

#[tokio::test]
async fn email_send_test_with_unsaved_values_and_auth_failure() {
    let fx = fixture().await;
    let port = fx.smtp.port().to_string();
    let resp = fx
        .htmx(
            "/notifications/smtp/test",
            &smtp_fields(&port, SMTP_PASSWORD),
        )
        .await;
    let html = fx.text(resp).await;
    assert!(html.contains("sent successfully"), "{html}");
    assert_eq!(fx.smtp.messages().len(), 1);
    assert!(fx.smtp.messages()[0].contains("pingwin test message"));
    // Nothing saved.
    assert!(
        load_smtp(&fx.h.store, &key())
            .await
            .unwrap()
            .host
            .is_empty()
    );

    fx.smtp.set_behavior(Behavior::RejectAuth);
    let resp = fx
        .htmx(
            "/notifications/smtp/test",
            &smtp_fields(&port, SMTP_PASSWORD),
        )
        .await;
    let html = fx.text(resp).await;
    assert!(html.contains("failed after"), "{html}");
    assert!(html.to_lowercase().contains("auth"), "{html}");
}

#[tokio::test]
async fn email_send_test_uses_the_stored_password_when_the_field_is_empty() {
    let fx = fixture().await;
    let port = fx.smtp.port().to_string();
    let resp = fx
        .post("/notifications/smtp", &smtp_fields(&port, SMTP_PASSWORD))
        .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let resp = fx
        .htmx("/notifications/smtp/test", &smtp_fields(&port, ""))
        .await;
    assert!(fx.text(resp).await.contains("sent successfully"));
    assert_eq!(fx.smtp.auth_attempts(), 1);
}

#[tokio::test]
async fn detect_chat_id_lists_chats_and_offers_to_fill_the_field() {
    let fx = fixture().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/bot222222:TYPED-bot-token-value/getUpdates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ok": true,
            "result": [
                {"update_id": 1, "message": {"chat": {"id": 7, "type": "private", "first_name": "Ann"}}},
                {"update_id": 2, "message": {"chat": {"id": -100, "type": "supergroup", "title": "Ops <b>"}}}
            ]
        })))
        .mount(&fx.tg)
        .await;
    let resp = fx
        .htmx(
            "/notifications/telegram/chats",
            &[("bot_token", TYPED_TOKEN)],
        )
        .await;
    let html = fx.text(resp).await;
    assert!(
        html.contains("data-fill=\"#tg-chat\" data-value=\"7\""),
        "{html}"
    );
    assert!(html.contains("data-value=\"-100\""));
    assert!(html.contains("Ann"));
    // Titles are escaped.
    assert!(
        html.contains("Ops &lt;b&gt;") || html.contains("Ops &#60;b&#62;"),
        "{html}"
    );

    // No token anywhere: a clear message and no request.
    let before = fx.tg_requests().await.len();
    let resp = fx.htmx("/notifications/telegram/chats", &[]).await;
    assert!(fx.text(resp).await.contains("Enter the bot token first"));
    assert_eq!(fx.tg_requests().await.len(), before);
}

#[tokio::test]
async fn detect_chat_id_reports_a_telegram_error() {
    let fx = fixture().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(401).set_body_json(
            serde_json::json!({"ok": false, "error_code": 401, "description": "Unauthorized"}),
        ))
        .mount(&fx.tg)
        .await;
    let resp = fx
        .htmx(
            "/notifications/telegram/chats",
            &[("bot_token", TYPED_TOKEN)],
        )
        .await;
    assert!(fx.text(resp).await.contains("401 Unauthorized"));
}

#[tokio::test]
async fn test_failover_sends_the_email_with_the_outage_note() {
    let fx = fixture().await;
    let port = fx.smtp.port().to_string();
    let resp = fx
        .htmx(
            "/notifications/smtp/failover-test",
            &smtp_fields(&port, SMTP_PASSWORD),
        )
        .await;
    let html = fx.text(resp).await;
    assert!(html.contains("sent successfully"), "{html}");
    let mails = fx.smtp.messages();
    assert_eq!(mails.len(), 1);
    assert!(mails[0].contains("failover test"), "{}", mails[0]);
    assert!(mails[0].contains("Telegram unreachable since"));
    assert!(mails[0].contains("simulated failure"));
    // Telegram was not contacted and nothing was queued.
    assert!(fx.tg_requests().await.is_empty());
    assert!(fx.h.store.open_notifications().await.unwrap().is_empty());
}

async fn queue_one(fx: &Fx, text: &str) -> u64 {
    fx.h.store
        .insert_notification(NotificationV1 {
            message: text.to_owned(),
            // Not a fixed date: rows older than TELEGRAM_QUEUE_MAX_AGE expire before a retry.
            created_ms: crate::time::now_ms(),
            telegram_status: ChannelStatus::Pending.code(),
            email_status: ChannelStatus::NotUsed.code(),
            telegram_attempts: 2,
            email_attempts: 0,
            last_error: Some("connection timed out".to_owned()),
            delivered_ms: None,
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn the_queue_lists_undelivered_messages_and_discard_removes_them() {
    let fx = fixture().await;
    let id = queue_one(&fx, "edge-1: https OFFLINE <b>x</b>").await;
    let html = fx.text(fx.get("/notifications").await).await;
    assert!(html.contains(&format!("#{id}")));
    assert!(html.contains("Telegram: pending"));
    assert!(html.contains("Email: not used"));
    assert!(html.contains("connection timed out"));
    assert!(
        html.contains("edge-1: https OFFLINE &lt;b&gt;x&lt;/b&gt;")
            || html.contains("&#60;b&#62;x")
    );
    assert!(html.contains("Retry now"));

    let resp = fx
        .htmx(&format!("/notifications/queue/{id}/discard"), &[])
        .await;
    let html = fx.text(resp).await;
    assert!(html.contains(&format!("Message #{id} discarded")), "{html}");
    assert!(html.contains("Nothing is waiting"));
    assert!(fx.h.store.open_notifications().await.unwrap().is_empty());

    // Discarding twice says so.
    let resp = fx
        .htmx(&format!("/notifications/queue/{id}/discard"), &[])
        .await;
    assert!(body_text(resp).await.contains("not waiting any more"));
    // A plain POST redirects back to the queue.
    let resp = fx
        .post(&format!("/notifications/queue/{id}/discard"), &[])
        .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&resp), "/notifications#queue");
}

#[tokio::test]
async fn retry_now_delivers_the_queue_once_telegram_works() {
    let fx = fixture().await;
    fx.tg_up().await;
    // Telegram configured and enabled (the token is only used to build the URL).
    let resp = fx
        .post(
            "/notifications/telegram",
            &[
                ("enabled", "on"),
                ("bot_token", SAVED_TOKEN),
                ("chat_id", "42"),
            ],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    queue_one(&fx, "queued alert").await;

    let resp = fx.htmx("/notifications/queue/retry", &[]).await;
    let html = fx.text(resp).await;
    assert!(html.contains("Retried the queue"), "{html}");
    assert!(fx.h.store.open_notifications().await.unwrap().is_empty());
    assert!(!fx.tg_requests().await.is_empty());
}

#[tokio::test]
async fn both_channels_failing_shows_the_warning_and_the_outage() {
    let fx = fixture().await;
    fx.save_smtp_ok().await;
    let resp = fx
        .post(
            "/notifications/telegram",
            &[
                ("enabled", "on"),
                ("bot_token", SAVED_TOKEN),
                ("chat_id", "42"),
            ],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let html = fx.text(fx.get("/notifications").await).await;
    assert!(!html.contains("Alerts cannot be delivered"));
    assert!(html.contains("Healthy"));

    // The notifier keeps each channel's health in the settings table.
    for key in ["notify.telegram.health", "notify.email.health"] {
        fx.h.store
            .set_setting(
                key,
                r#"{"unreachable_since_ms":1796047200000,"last_error":"connection timed out","last_error_ms":1796047200000}"#,
            )
            .await
            .unwrap();
    }
    let html = fx.text(fx.get("/notifications").await).await;
    assert!(html.contains("Alerts cannot be delivered"), "{html}");
    assert!(html.contains("unreachable since 2026-11-30 14:00:00"));
    assert!(html.contains("Last error: connection timed out"));
}

#[tokio::test]
async fn a_telegram_rate_limit_is_named_on_the_status_page() {
    let fx = fixture().await;
    let fields = [
        ("enabled", "on"),
        ("bot_token", SAVED_TOKEN),
        ("chat_id", "42"),
    ];
    let resp = fx.post("/notifications/telegram", &fields).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    fx.h.store
        .set_setting(
            "notify.telegram.health",
            r#"{"unreachable_since_ms":1796047200000,"outage":{"RateLimited":{"retry_after_s":30}},"last_error":"Telegram rate limit hit (retry after 30 s)","last_error_ms":1796047200000}"#,
        )
        .await
        .unwrap();
    let html = fx.text(fx.get("/notifications").await).await;
    assert!(html.contains("Rate limited"), "{html}");
    assert!(
        html.contains(
            "Telegram Bot API is rate limiting the bot since 2026-11-30 14:00:00 (asked to retry after 30 s)"
        ),
        "{html}"
    );
}

#[tokio::test]
async fn the_stored_smtp_password_is_not_used_for_an_edited_server() {
    let fx = fixture().await;
    let port = fx.smtp.port().to_string();
    fx.save_smtp_ok().await;

    // Same user, other port, empty password: refused for save, test and failover test.
    let mut fields = smtp_fields("2525", "");
    fields.retain(|(k, _)| *k != "password");
    fields.push(("password", ""));
    let resp = fx.post("/notifications/smtp", &fields).await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = fx.text(resp).await;
    assert!(html.contains("re-enter the password when changing the server"));
    assert_eq!(
        load_smtp(&fx.h.store, &key()).await.unwrap().port,
        fx.smtp.port()
    );
    for path in [
        "/notifications/smtp/test",
        "/notifications/smtp/failover-test",
    ] {
        let resp = fx.htmx(path, &fields).await;
        let html = fx.text(resp).await;
        assert!(
            html.contains("re-enter the password when changing the server"),
            "{html}"
        );
    }
    assert_eq!(fx.smtp.auth_attempts(), 0, "the stored password was used");
    assert!(fx.smtp.messages().is_empty());

    // Typing a password (or an unchanged server) works.
    let resp = fx
        .htmx("/notifications/smtp/test", &smtp_fields(&port, ""))
        .await;
    assert!(fx.text(resp).await.contains("sent successfully"));
}

#[tokio::test]
async fn a_rejected_form_still_shows_what_is_stored() {
    let fx = fixture().await;
    // Nothing stored; a rejected form that carries a token must not say "set".
    let resp = fx
        .post(
            "/notifications/telegram",
            &[
                ("enabled", "on"),
                ("bot_token", TYPED_TOKEN),
                ("chat_id", "bad"),
            ],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = fx.text(resp).await;
    assert!(html.contains("Currently: not set"), "{html}");

    // And the other way round: a stored secret stays "set" after a rejected form.
    fx.save_telegram_ok().await;
    let resp = fx
        .post("/notifications/telegram", &[("chat_id", "bad")])
        .await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = fx.text(resp).await;
    assert!(html.contains("Currently: set</span>"), "{html}");
}

#[tokio::test]
async fn unreadable_stored_settings_stop_saves_and_tests() {
    let fx = fixture().await;
    fx.save_telegram_ok().await;
    fx.h.store
        .set_setting("notify.telegram.bot_token", "v1:garbage")
        .await
        .unwrap();

    let resp = fx
        .post(
            "/notifications/telegram",
            &[
                ("enabled", "on"),
                ("bot_token", TYPED_TOKEN),
                ("chat_id", "42"),
            ],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let raw =
        fx.h.store
            .get_setting("notify.telegram.bot_token")
            .await
            .unwrap();
    assert_eq!(raw.as_deref(), Some("v1:garbage"));

    let resp = fx
        .htmx("/notifications/telegram/test", &[("chat_id", "42")])
        .await;
    assert!(
        fx.text(resp)
            .await
            .contains("Not sent: cannot read Telegram settings")
    );
    let resp = fx.htmx("/notifications/telegram/chats", &[]).await;
    assert!(
        fx.text(resp)
            .await
            .contains("cannot read Telegram settings")
    );
    assert!(fx.tg_requests().await.is_empty());
}

#[tokio::test]
async fn tls_none_with_credentials_shows_a_warning_and_is_still_allowed() {
    let fx = fixture().await;
    let port = fx.smtp.port().to_string();
    let resp = fx
        .htmx(
            "/notifications/smtp/test",
            &smtp_fields(&port, SMTP_PASSWORD),
        )
        .await;
    let html = fx.text(resp).await;
    assert!(html.contains("sent successfully"), "{html}");
    assert!(html.contains("sent unencrypted"), "{html}");

    fx.save_smtp_ok().await;
    let html = fx.text(fx.get("/notifications").await).await;
    assert!(html.contains("TLS mode is none: the username"));
}

#[tokio::test]
async fn slow_buttons_disable_themselves_while_running() {
    let fx = fixture().await;
    let html = fx.text(fx.get("/notifications").await).await;
    assert_eq!(html.matches("hx-disabled-elt=\"this\"").count(), 4);
}

#[tokio::test]
async fn email_addresses_may_have_a_display_name_and_round_trip_escaped() {
    let fx = fixture().await;
    let port = fx.smtp.port().to_string();
    let mut fields = smtp_fields(&port, SMTP_PASSWORD);
    fields.retain(|(k, _)| *k != "from" && *k != "to");
    fields.push(("from", "Ping <win> <pingwin@example.org>"));
    fields.push(("to", "\"Surname, Name\" <n@example.com>"));
    // `Ping <win>` is not a valid name: rejected, and shown back escaped.
    let resp = fx.post("/notifications/smtp", &fields).await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = fx.text(resp).await;
    assert!(html.contains("not a valid email address"), "{html}");
    assert!(!html.contains("Ping <win>"), "unescaped value in HTML");

    fields.retain(|(k, _)| *k != "from");
    fields.push(("from", "Ping Win <pingwin@example.org>"));
    let resp = fx.post("/notifications/smtp", &fields).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{}", location(&resp));
    let saved = load_smtp(&fx.h.store, &key()).await.unwrap();
    assert_eq!(saved.from, "Ping Win <pingwin@example.org>");
    assert_eq!(saved.to, "\"Surname, Name\" <n@example.com>");
    let html = fx.text(fx.get("/notifications").await).await;
    assert!(
        html.contains("Ping Win &#60;pingwin@example.org&#62;"),
        "{html}"
    );
    assert!(!html.contains("Ping Win <pingwin"));
}

#[tokio::test]
async fn the_smtp_confirm_warns_only_while_the_channel_is_enabled() {
    let fx = fixture().await;
    fx.save_smtp_ok().await;
    let html = fx.text(fx.get("/notifications").await).await;
    assert!(
        html.contains(
            "hx-confirm=\"Clear the stored SMTP password? Email is enabled: alerts by email will fail until a new password is saved.\""
        ),
        "{html}"
    );
    // Disable the channel (password stays stored): plain question.
    let port = fx.smtp.port().to_string();
    let mut fields = smtp_fields(&port, "");
    fields.retain(|(k, _)| *k != "enabled");
    let resp = fx.post("/notifications/smtp", &fields).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let html = fx.text(fx.get("/notifications").await).await;
    assert!(
        html.contains("hx-confirm=\"Clear the stored SMTP password?\""),
        "{html}"
    );
}

/// Enter in a settings field submits the form with its first submit button. Clear
/// buttons belong to their own forms (`form="clear-..."`), so the first button that
/// belongs to a settings form is always Save, and no Clear form is nested in one.
#[tokio::test]
async fn clear_buttons_never_belong_to_the_settings_forms() {
    let fx = fixture().await;
    fx.save_telegram_ok().await;
    fx.save_smtp_ok().await;
    let html = fx.text(fx.get("/notifications").await).await;
    for action in ["/notifications/telegram", "/notifications/smtp"] {
        let start = html
            .find(&format!("<form method=\"post\" action=\"{action}\""))
            .unwrap();
        let form = &html[start..start + html[start..].find("</form>").unwrap()];
        assert!(
            !form.contains("/clear/"),
            "a Clear form is nested in {action}"
        );
        let first = form
            .split("<button")
            .skip(1)
            // Buttons with `form="clear-..."` belong to another form.
            .find(|b| !b.split('>').next().unwrap().contains(" form=\""))
            .unwrap();
        // Enter submits with this button: it must be Save, posting to the save route
        // (no `formaction`), not "Detect chat ID" or a test button.
        assert!(
            !first.split('>').next().unwrap().contains("formaction="),
            "{action}: the first submit button has its own formaction: {first}"
        );
        assert!(
            first.contains("Save"),
            "{action}: first own button is {first}"
        );
    }
    // Each Clear button points at its own, separate form.
    for id in ["clear-tg-token", "clear-tg-proxy", "clear-smtp-pass"] {
        assert!(
            html.contains(&format!("<form id=\"{id}\" method=\"post\"")),
            "{id}"
        );
        assert!(html.contains(&format!("form=\"{id}\"")), "{id}");
    }
}

#[tokio::test]
async fn typed_secrets_posted_to_a_clear_route_are_never_echoed() {
    let fx = fixture().await;
    fx.save_telegram_ok().await;
    // `fx.text` fails if any secret value appears in the body.
    let resp = fx
        .htmx(
            "/notifications/telegram/clear/bot_token",
            &[("bot_token", TYPED_TOKEN), ("proxy_url", PROXY)],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    fx.text(resp).await;
    let resp = fx
        .post(
            "/notifications/telegram/clear/proxy_url",
            &[("bot_token", TYPED_TOKEN)],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(!location(&resp).contains("TYPED"));
    fx.text(resp).await;
    // The typed value was not saved either.
    assert!(
        load_telegram(&fx.h.store, &key())
            .await
            .unwrap()
            .bot_token
            .is_none()
    );
}
