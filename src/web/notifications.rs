//! The Notifications page (`/notifications`): one section per channel with status,
//! setup form, "Send test", the Telegram chat-id helper, "Test failover" and the
//! queue (SOW section 4.6, page 6).
//!
//! # Secrets are write-only
//!
//! The bot token, the SMTP password and the proxy URL (it may contain
//! `user:password@`) are never put into HTML, not even when a form is shown again
//! after a validation error: the page only says "set" or "not set". A secret field
//! left empty **keeps** the stored value, typing a value **replaces** it, and the
//! "Clear" button next to the field **removes** it. Clear is a separate request
//! (see [`clear_secret`]) with its own small `<form>` outside the settings form, so
//! pressing Enter in a settings field can never trigger it; the form itself can only
//! keep or replace. The merge of form and stored values happens in
//! [`merge_telegram`] / [`merge_smtp`]; "Send test" uses the same merge, so a test
//! with an empty token field uses the saved token.
//!
//! # Request flow
//!
//! - Save (`POST /notifications/telegram`, `/notifications/smtp`): validate, then
//!   store through the notifier (which encrypts the secrets) and redirect back
//!   (post/redirect/get). Errors re-render the page with messages next to the fields.
//! - The test buttons are htmx requests that post the **current form values**
//!   (saved or not) and swap a small result fragment in. Without JavaScript the same
//!   request returns the whole page with the result in place.
//! - Queue actions return the queue section (htmx) or redirect back.

use askama::Template;
use axum::Extension;
use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use super::SharedState;
use super::auth::is_htmx;
use super::pages::{Layout, error_page_with, render, server_error, store_error};
use super::session::Session;
use super::timefmt::TimeFmt;
use crate::config::Secret;
use crate::notify::config::{
    FieldError, SecretField, SmtpConfig, TelegramConfig, TlsMode, proxy_state, validate_port,
};
use crate::notify::dispatch::{ChannelView, Outage, TestOutcome};
use crate::notify::{Notifier, TestChannel};
use crate::store::codes::ChannelStatus;

/// How many queued messages the page lists at most.
const QUEUE_LIMIT: usize = 100;

// ------------------------------------------------------------------- forms

/// Telegram form fields. Everything is text so a bad value can be shown back as typed
/// (except secrets, which are never shown). Checkboxes are present only when ticked.
#[derive(Default, Clone, Deserialize)]
#[serde(default)]
pub struct TelegramForm {
    pub enabled: String,
    pub bot_token: String,
    pub chat_id: String,
    pub proxy_url: String,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default)]
pub struct SmtpForm {
    pub enabled: String,
    pub host: String,
    pub port: String,
    pub tls: String,
    pub username: String,
    pub password: String,
    pub from: String,
    pub to: String,
}

/// `Debug` is written by hand: the forms carry the typed secrets as plain strings, so a
/// stray `{:?}` must not print them.
impl std::fmt::Debug for TelegramForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramForm")
            .field("enabled", &self.enabled)
            .field("bot_token", &"[redacted]")
            .field("chat_id", &self.chat_id)
            .field("proxy_url", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for SmtpForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpForm")
            .field("enabled", &self.enabled)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// Replace / keep one secret: a typed value replaces, an empty field keeps the stored
/// one. Removing a secret is the separate "Clear" button ([`clear_secret`]).
fn merge_secret(typed: &str, saved: Option<Secret<String>>) -> Option<Secret<String>> {
    if typed.is_empty() {
        saved
    } else {
        Some(Secret::new(typed.to_owned()))
    }
}

fn field_error(field: &'static str, message: &str) -> FieldError {
    FieldError {
        field,
        message: message.to_owned(),
    }
}

/// The configuration the Telegram form describes, with empty secret fields filled
/// from `saved`. Format checks (`validate`) are done by the caller because a test send
/// checks more than a save does.
pub fn merge_telegram(form: &TelegramForm, saved: &TelegramConfig) -> TelegramConfig {
    let token = merge_secret(form.bot_token.trim(), saved.bot_token.clone());
    let proxy = merge_secret(
        form.proxy_url.trim(),
        saved.proxy_url.clone().map(Secret::new),
    );
    TelegramConfig {
        enabled: !form.enabled.is_empty(),
        bot_token: token,
        chat_id: form.chat_id.trim().to_owned(),
        proxy_url: proxy.map(|p| p.expose().clone()),
    }
}

pub fn merge_smtp(form: &SmtpForm, saved: &SmtpConfig) -> (SmtpConfig, Vec<FieldError>) {
    let mut errors = Vec::new();
    let tls = match form.tls.parse::<TlsMode>() {
        Ok(tls) => tls,
        Err(e) => {
            errors.push(field_error("tls", &e));
            saved.tls
        }
    };
    let port = match validate_port(&form.port) {
        Ok(port) => port,
        Err(e) => {
            errors.push(field_error("port", &e));
            saved.port
        }
    };
    let password = merge_secret(&form.password, saved.password.clone());
    let mut cfg = SmtpConfig {
        enabled: !form.enabled.is_empty(),
        host: form.host.trim().to_owned(),
        port,
        tls,
        username: form.username.trim().to_owned(),
        password,
        from: form.from.trim().to_owned(),
        to: form.to.trim().to_owned(),
    };
    // The stored password belongs to the stored server. If the server or the user
    // changed and no new password was typed, sending the old one would hand it to
    // whatever host was typed (a typo, or a malicious edit), so it is not reused.
    let server_changed = cfg.host != saved.host
        || cfg.port != saved.port
        || cfg.tls != saved.tls
        || cfg.username != saved.username;
    if server_changed && form.password.is_empty() && saved.password.is_some() {
        errors.push(field_error(
            "password",
            "re-enter the password when changing the server",
        ));
        cfg.password = None;
    }
    (cfg, errors)
}

/// Add the format problems of `found`, without repeating a field that already has one.
fn with_validation(mut errors: Vec<FieldError>, found: Vec<FieldError>) -> Vec<FieldError> {
    for e in found {
        if !errors.iter().any(|x| x.field == e.field) {
            errors.push(e);
        }
    }
    errors
}

/// One line for a test result: `bot token: required; chat id: ...`.
fn describe(errors: &[FieldError]) -> String {
    errors
        .iter()
        .map(|e| format!("{}: {}", e.field.replace('_', " "), e.message))
        .collect::<Vec<_>>()
        .join("; ")
}

// ------------------------------------------------------------------- views

/// The "currently: set / not set" line of one secret, with its "Clear" button while
/// something is stored. It is also what the clear request answers with (htmx swaps it
/// in place), so unsaved edits elsewhere in the form survive.
pub struct SecretControl {
    /// DOM id of the wrapper: the swap target of the Clear button.
    pub dom_id: &'static str,
    /// `set`, `set (with credentials)` or `not set`. Never the value.
    pub state: &'static str,
    pub is_set: bool,
    /// `/notifications/{channel}/clear/{field}`
    pub clear_path: &'static str,
    /// Id of the separate Clear `<form>` (outside the settings form) that the
    /// button points to with its `form` attribute.
    pub form_id: &'static str,
    /// Question of the browser's confirm dialog (`hx-confirm`).
    pub confirm: String,
}

impl SecretControl {
    /// `channel_enabled`: clearing a secret the enabled channel needs is allowed but
    /// leaves a configuration a save would refuse, so the confirm text says so.
    fn new(field: SecretField, state: &'static str, channel_enabled: bool) -> Self {
        let (dom_id, form_id, clear_path, mut confirm) = match field {
            SecretField::TelegramBotToken => (
                "tg-token-state",
                "clear-tg-token",
                "/notifications/telegram/clear/bot_token",
                "Clear the stored bot token?".to_owned(),
            ),
            SecretField::TelegramProxyUrl => (
                "tg-proxy-state",
                "clear-tg-proxy",
                "/notifications/telegram/clear/proxy_url",
                "Clear the stored proxy URL?".to_owned(),
            ),
            SecretField::SmtpPassword => (
                "smtp-pass-state",
                "clear-smtp-pass",
                "/notifications/smtp/clear/password",
                "Clear the stored SMTP password?".to_owned(),
            ),
        };
        if channel_enabled {
            match field {
                SecretField::TelegramBotToken => confirm.push_str(
                    " Telegram is enabled: alerts by Telegram will fail until a new token is saved.",
                ),
                SecretField::SmtpPassword => confirm.push_str(
                    " Email is enabled: alerts by email will fail until a new password is saved.",
                ),
                SecretField::TelegramProxyUrl => {}
            }
        }
        Self {
            dom_id,
            state,
            is_set: state != "not set",
            clear_path,
            form_id,
            confirm,
        }
    }
}

/// What the Telegram form shows. Secrets appear only as state, never as values.
pub struct TelegramView {
    pub enabled: bool,
    pub chat_id: String,
    pub token: SecretControl,
    pub proxy: SecretControl,
    pub errors: Vec<FieldError>,
}

pub struct SmtpView {
    pub enabled: bool,
    pub host: String,
    pub port: String,
    pub tls: &'static str,
    pub username: String,
    pub password: SecretControl,
    pub from: String,
    pub to: String,
    /// TLS mode `none` with credentials: show the clear-text warning.
    pub clear_text_auth: bool,
    pub errors: Vec<FieldError>,
}

/// Credentials would travel unencrypted (TLS mode `none` with a user name or password).
fn clear_text_auth(cfg: &SmtpConfig) -> bool {
    cfg.tls == TlsMode::None && (!cfg.username.is_empty() || cfg.password.is_some())
}

const CLEAR_TEXT_WARNING: &str =
    "Warning: TLS mode is none, so the username and password are sent unencrypted.";

fn secret_state(secret: bool) -> &'static str {
    if secret { "set" } else { "not set" }
}

impl TelegramView {
    /// Show `cfg` (its secrets only as set / not set) with `errors`.
    fn of(cfg: &TelegramConfig, errors: Vec<FieldError>) -> Self {
        Self::of_form(cfg, cfg, errors)
    }

    /// Show the submitted values, except that "set / not set" describes what is
    /// **stored** (`saved`): a rejected form saved nothing.
    fn of_form(
        submitted: &TelegramConfig,
        saved: &TelegramConfig,
        errors: Vec<FieldError>,
    ) -> Self {
        Self {
            enabled: submitted.enabled,
            chat_id: submitted.chat_id.clone(),
            token: SecretControl::new(
                SecretField::TelegramBotToken,
                secret_state(saved.bot_token.is_some()),
                saved.enabled,
            ),
            proxy: SecretControl::new(
                SecretField::TelegramProxyUrl,
                proxy_state(saved.proxy_url.as_deref()),
                saved.enabled,
            ),
            errors,
        }
    }

    pub fn error(&self, field: &str) -> Option<&str> {
        field_message(&self.errors, field)
    }
}

impl SmtpView {
    fn of(cfg: &SmtpConfig, errors: Vec<FieldError>) -> Self {
        Self::of_form(cfg, cfg, errors)
    }

    /// Like [`TelegramView::of_form`].
    fn of_form(submitted: &SmtpConfig, saved: &SmtpConfig, errors: Vec<FieldError>) -> Self {
        Self {
            enabled: submitted.enabled,
            host: submitted.host.clone(),
            port: submitted.port.to_string(),
            tls: submitted.tls.as_str(),
            username: submitted.username.clone(),
            password: SecretControl::new(
                SecretField::SmtpPassword,
                secret_state(saved.password.is_some()),
                saved.enabled,
            ),
            from: submitted.from.clone(),
            to: submitted.to.clone(),
            clear_text_auth: clear_text_auth(submitted),
            errors,
        }
    }

    pub fn error(&self, field: &str) -> Option<&str> {
        field_message(&self.errors, field)
    }
}

fn field_message<'a>(errors: &'a [FieldError], field: &str) -> Option<&'a str> {
    errors
        .iter()
        .find(|e| e.field == field)
        .map(|e| e.message.as_str())
}

/// Status block of one channel.
pub struct StatusView {
    pub label: &'static str,
    pub class: &'static str,
    /// `unreachable since <time>`, or the rate-limit sentence for a Telegram 429.
    pub outage: Option<String>,
    pub last_success: String,
    pub last_error: Option<String>,
    pub config_error: Option<String>,
    pub queued: usize,
}

fn status_view(v: &ChannelView, fmt: &TimeFmt) -> StatusView {
    let (label, class) = if v.config_error.is_some() {
        ("Settings unreadable", "st-offline")
    } else if !v.enabled {
        ("Disabled", "st-unchecked")
    } else if !v.configured {
        ("Not configured", "st-unchecked")
    } else if v.unreachable_since_ms.is_some() {
        match v.outage {
            Outage::RateLimited { .. } => ("Rate limited", "st-offline"),
            Outage::Unreachable => ("Unreachable", "st-offline"),
        }
    } else {
        ("Healthy", "st-online")
    };
    StatusView {
        label,
        class,
        outage: v.unreachable_since_ms.map(|ms| {
            let since = fmt.datetime(ms);
            match v.outage {
                Outage::RateLimited { retry_after_s } => format!(
                    "Telegram Bot API is rate limiting the bot since {since} (asked to retry after {retry_after_s} s)"
                ),
                Outage::Unreachable => format!("unreachable since {since}"),
            }
        }),
        last_success: v
            .last_success_ms
            .map_or_else(|| "never".to_owned(), |ms| fmt.datetime(ms)),
        last_error: v.last_error.as_ref().map(|e| match v.last_error_ms {
            Some(ms) => format!("{e} ({})", fmt.datetime(ms)),
            None => e.clone(),
        }),
        config_error: v.config_error.clone(),
        queued: v.queued,
    }
}

/// Inline result of a test action.
pub struct TestView {
    pub ok: bool,
    pub text: String,
}

fn test_view(what: &str, outcome: &TestOutcome) -> TestView {
    let ms = outcome.elapsed.as_millis();
    match &outcome.error {
        None => TestView {
            ok: true,
            text: format!("{what}: sent successfully in {ms} ms."),
        },
        Some(e) => TestView {
            ok: false,
            text: format!("{what}: failed after {ms} ms: {e}"),
        },
    }
}

/// A test that was not even attempted because the form is incomplete.
fn not_sent(errors: &[FieldError]) -> TestView {
    TestView {
        ok: false,
        text: format!("Not sent, fix the form first: {}", describe(errors)),
    }
}

pub struct ChatRow {
    pub id: i64,
    pub title: String,
    pub kind: String,
}

/// Result of "Detect chat ID".
pub struct ChatsView {
    pub error: Option<String>,
    pub chats: Vec<ChatRow>,
}

pub struct QueueRow {
    pub id: u64,
    pub created: String,
    pub message: String,
    pub telegram: &'static str,
    pub email: &'static str,
    pub attempts: String,
    pub last_error: Option<String>,
}

fn channel_text(status: ChannelStatus) -> &'static str {
    match status {
        ChannelStatus::NotUsed => "not used",
        other => other.label(),
    }
}

// --------------------------------------------------------------- templates

#[derive(Template)]
#[template(path = "notifications.html")]
struct PageTemplate {
    layout: Layout,
    both_failing: bool,
    flash: Option<String>,
    tg_status: StatusView,
    smtp_status: StatusView,
    tg: TelegramView,
    smtp: SmtpView,
    tg_result: Option<TestView>,
    tg_chats: Option<ChatsView>,
    smtp_result: Option<TestView>,
    failover_result: Option<TestView>,
    /// The queue section, rendered on its own (the htmx actions swap just that part).
    queue_html: String,
}

#[derive(Template)]
#[template(path = "notify_result.html")]
struct ResultTemplate<'a> {
    r: &'a TestView,
}

#[derive(Template)]
#[template(path = "notify_secret.html")]
struct SecretTemplate<'a> {
    sc: &'a SecretControl,
}

#[derive(Template)]
#[template(path = "notify_chats.html")]
struct ChatsTemplate<'a> {
    c: &'a ChatsView,
}

#[derive(Template)]
#[template(path = "notify_queue.html")]
struct QueueTemplate {
    csrf_token: String,
    zone: String,
    rows: Vec<QueueRow>,
    notice: Option<String>,
}

/// The parts of the page that differ from the stored state (a re-rendered form, a test
/// result). Everything else is loaded fresh.
#[derive(Default)]
struct Overrides {
    tg: Option<TelegramView>,
    smtp: Option<SmtpView>,
    tg_result: Option<TestView>,
    tg_chats: Option<ChatsView>,
    smtp_result: Option<TestView>,
    failover_result: Option<TestView>,
    flash: Option<String>,
    status: Option<StatusCode>,
}

fn unavailable(session: &Session) -> Response {
    error_page_with(
        Layout::logged_in(session, "notifications"),
        StatusCode::SERVICE_UNAVAILABLE,
        "Notifications unavailable",
        "The notifier is not running.",
    )
}

async fn queue_template(
    state: &SharedState,
    session: &Session,
    fmt: &TimeFmt,
    notice: Option<String>,
) -> Result<QueueTemplate, crate::store::StoreError> {
    let mut open = state.store.open_notifications().await?;
    open.truncate(QUEUE_LIMIT);
    let rows = open
        .into_iter()
        .map(|(id, r)| QueueRow {
            id,
            created: fmt.datetime(r.created_ms),
            telegram: channel_text(r.telegram()),
            email: channel_text(r.email()),
            attempts: format!("{} / {}", r.telegram_attempts, r.email_attempts),
            last_error: r.last_error,
            message: crate::notify::markup::plain(&r.message),
        })
        .collect();
    Ok(QueueTemplate {
        csrf_token: session.csrf_token.clone(),
        zone: fmt.zone_name(),
        rows,
        notice,
    })
}

async fn page_response(state: &SharedState, session: &Session, ov: Overrides) -> Response {
    let Some(notifier) = &state.notifier else {
        return unavailable(session);
    };
    let fmt = TimeFmt::load(&state.store).await;
    let status = match notifier.status().await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "cannot read notifier status");
            return server_error();
        }
    };
    // Unreadable settings show as empty forms; the status block says why.
    let tg = match ov.tg {
        Some(v) => v,
        None => TelegramView::of(&saved_telegram(notifier).await, vec![]),
    };
    let smtp = match ov.smtp {
        Some(v) => v,
        None => SmtpView::of(&saved_smtp(notifier).await, vec![]),
    };
    let queue_html = match queue_template(state, session, &fmt, None).await {
        Ok(q) => match q.render() {
            Ok(html) => html,
            Err(e) => {
                tracing::error!(error = %e, "template rendering failed");
                return server_error();
            }
        },
        Err(e) => return store_error(&e),
    };
    let mut resp = render(&PageTemplate {
        layout: Layout::logged_in(session, "notifications"),
        both_failing: status.both_failing,
        flash: ov.flash,
        tg_status: status_view(&status.telegram, &fmt),
        smtp_status: status_view(&status.email, &fmt),
        tg,
        smtp,
        tg_result: ov.tg_result,
        tg_chats: ov.tg_chats,
        smtp_result: ov.smtp_result,
        failover_result: ov.failover_result,
        queue_html,
    });
    if let Some(code) = ov.status {
        *resp.status_mut() = code;
    }
    resp
}

/// Answer a test action: the result fragment for htmx, the whole page otherwise.
async fn answer_test(
    state: &SharedState,
    session: &Session,
    headers: &HeaderMap,
    result: TestView,
    place: impl FnOnce(&mut Overrides, TestView),
) -> Response {
    if is_htmx(headers) {
        return render(&ResultTemplate { r: &result });
    }
    let mut ov = Overrides::default();
    place(&mut ov, result);
    page_response(state, session, ov).await
}

/// The saved Telegram settings for display: unreadable ones show as empty (the status
/// block reports why). Saves and tests do **not** use this: they stop instead (see
/// [`stored_telegram`]), so unreadable secrets are never overwritten by blanks.
async fn saved_telegram(notifier: &Notifier) -> TelegramConfig {
    notifier.telegram_config().await.unwrap_or_default()
}

async fn saved_smtp(notifier: &Notifier) -> SmtpConfig {
    notifier.smtp_config().await.unwrap_or_default()
}

/// The stored settings, or the reason they cannot be read (never a secret).
async fn stored_telegram(notifier: &Notifier) -> Result<TelegramConfig, String> {
    notifier.telegram_config().await
}

async fn stored_smtp(notifier: &Notifier) -> Result<SmtpConfig, String> {
    notifier.smtp_config().await
}

/// 503 page for a save that cannot start because the stored settings are unreadable.
fn unreadable(session: &Session, reason: &str) -> Response {
    error_page_with(
        Layout::logged_in(session, "notifications"),
        StatusCode::SERVICE_UNAVAILABLE,
        "Stored settings unreadable",
        &format!("Nothing was changed. {reason}"),
    )
}

fn unreadable_test(reason: &str) -> TestView {
    TestView {
        ok: false,
        text: format!("Not sent: {reason}"),
    }
}

// ---------------------------------------------------------------- handlers

#[derive(Debug, Deserialize)]
pub struct PageQuery {
    saved: Option<String>,
}

/// `GET /notifications`
pub async fn page(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    Query(query): Query<PageQuery>,
) -> Response {
    let flash = match query.saved.as_deref() {
        Some("telegram") => Some("Telegram settings saved.".to_owned()),
        Some("smtp") => Some("Email settings saved.".to_owned()),
        Some("cleared-bot_token") => Some("Stored bot token cleared.".to_owned()),
        Some("cleared-proxy_url") => Some("Stored proxy URL cleared.".to_owned()),
        Some("cleared-password") => Some("Stored SMTP password cleared.".to_owned()),
        _ => None,
    };
    page_response(
        &state,
        &session,
        Overrides {
            flash,
            ..Overrides::default()
        },
    )
    .await
}

/// `POST /notifications/telegram`
pub async fn save_telegram(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    Form(form): Form<TelegramForm>,
) -> Response {
    let Some(notifier) = &state.notifier else {
        return unavailable(&session);
    };
    let saved = match stored_telegram(notifier).await {
        Ok(saved) => saved,
        Err(e) => return unreadable(&session, &e),
    };
    let cfg = merge_telegram(&form, &saved);
    let errors = cfg.validate();
    if !errors.is_empty() {
        return page_response(
            &state,
            &session,
            Overrides {
                tg: Some(TelegramView::of_form(&cfg, &saved, errors)),
                status: Some(StatusCode::UNPROCESSABLE_ENTITY),
                ..Overrides::default()
            },
        )
        .await;
    }
    match notifier.save_telegram(&cfg).await {
        Ok(()) => Redirect::to("/notifications?saved=telegram").into_response(),
        Err(e) => {
            tracing::error!(error = %e, "cannot save Telegram settings");
            server_error()
        }
    }
}

/// `POST /notifications/smtp`
pub async fn save_smtp(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    Form(form): Form<SmtpForm>,
) -> Response {
    let Some(notifier) = &state.notifier else {
        return unavailable(&session);
    };
    let saved = match stored_smtp(notifier).await {
        Ok(saved) => saved,
        Err(e) => return unreadable(&session, &e),
    };
    let (cfg, merge_errors) = merge_smtp(&form, &saved);
    let errors = with_validation(merge_errors, cfg.validate());
    if !errors.is_empty() {
        return page_response(
            &state,
            &session,
            Overrides {
                smtp: Some(SmtpView::of_form(&cfg, &saved, errors)),
                status: Some(StatusCode::UNPROCESSABLE_ENTITY),
                ..Overrides::default()
            },
        )
        .await;
    }
    match notifier.save_smtp(&cfg).await {
        Ok(()) => Redirect::to("/notifications?saved=smtp").into_response(),
        Err(e) => {
            tracing::error!(error = %e, "cannot save email settings");
            server_error()
        }
    }
}

/// `POST /notifications/{channel}/clear/{field}`: remove one stored secret, nothing
/// else. Unsaved edits in the form are not part of this request: htmx answers with just
/// the "currently: not set" fragment, so the rest of the form stays as typed. Without
/// JavaScript the browser is redirected back with a flash text.
pub async fn clear_secret(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    headers: HeaderMap,
    Path((channel, field)): Path<(String, String)>,
) -> Response {
    let Some(which) = SecretField::from_path(&channel, &field) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(notifier) = &state.notifier else {
        return unavailable(&session);
    };
    if let Err(e) = notifier.clear_secret(which).await {
        tracing::error!(error = %e, "cannot clear a stored secret");
        return server_error();
    }
    if is_htmx(&headers) {
        // The state after the clear is known without reading the store again.
        let now_empty = SecretControl::new(which, "not set", false);
        return render(&SecretTemplate { sc: &now_empty });
    }
    Redirect::to(&format!("/notifications?saved=cleared-{field}")).into_response()
}

/// The Telegram settings for a test: the form's values (empty secret fields filled
/// from the stored ones), treated as enabled so all required fields are checked.
async fn telegram_for_test(
    notifier: &Notifier,
    form: &TelegramForm,
) -> Result<(TelegramConfig, Vec<FieldError>), String> {
    let mut cfg = merge_telegram(form, &stored_telegram(notifier).await?);
    cfg.enabled = true;
    let errors = cfg.validate();
    Ok((cfg, errors))
}

async fn smtp_for_test(
    notifier: &Notifier,
    form: &SmtpForm,
) -> Result<(SmtpConfig, Vec<FieldError>), String> {
    let (mut cfg, errors) = merge_smtp(form, &stored_smtp(notifier).await?);
    cfg.enabled = true;
    let errors = with_validation(errors, cfg.validate());
    Ok((cfg, errors))
}

/// Add the clear-text warning to an email result when it applies.
fn with_clear_text_note(mut view: TestView, cfg: &SmtpConfig) -> TestView {
    if clear_text_auth(cfg) {
        view.text = format!("{} {CLEAR_TEXT_WARNING}", view.text);
    }
    view
}

/// `POST /notifications/telegram/test`: send with the values in the form.
pub async fn test_telegram(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    headers: HeaderMap,
    Form(form): Form<TelegramForm>,
) -> Response {
    let Some(notifier) = &state.notifier else {
        return unavailable(&session);
    };
    let result = match telegram_for_test(notifier, &form).await {
        Err(reason) => unreadable_test(&reason),
        Ok((_, errors)) if !errors.is_empty() => not_sent(&errors),
        Ok((cfg, _)) => test_view(
            "Telegram test",
            &notifier.send_test(TestChannel::Telegram(cfg)).await,
        ),
    };
    answer_test(&state, &session, &headers, result, |ov, r| {
        ov.tg_result = Some(r);
    })
    .await
}

/// `POST /notifications/smtp/test`
pub async fn test_smtp(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    headers: HeaderMap,
    Form(form): Form<SmtpForm>,
) -> Response {
    let Some(notifier) = &state.notifier else {
        return unavailable(&session);
    };
    let result = match smtp_for_test(notifier, &form).await {
        Err(reason) => unreadable_test(&reason),
        Ok((_, errors)) if !errors.is_empty() => not_sent(&errors),
        Ok((cfg, _)) => {
            let outcome = notifier.send_test(TestChannel::Email(cfg.clone())).await;
            with_clear_text_note(test_view("Email test", &outcome), &cfg)
        }
    };
    answer_test(&state, &session, &headers, result, |ov, r| {
        ov.smtp_result = Some(r);
    })
    .await
}

/// `POST /notifications/smtp/failover-test`: a sample alert by email with the
/// Telegram outage note, using the email values in the form.
pub async fn test_failover(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    headers: HeaderMap,
    Form(form): Form<SmtpForm>,
) -> Response {
    let Some(notifier) = &state.notifier else {
        return unavailable(&session);
    };
    let result = match smtp_for_test(notifier, &form).await {
        Err(reason) => unreadable_test(&reason),
        Ok((_, errors)) if !errors.is_empty() => not_sent(&errors),
        Ok((cfg, _)) => {
            let outcome = notifier.test_failover(Some(cfg.clone())).await;
            with_clear_text_note(test_view("Failover test", &outcome), &cfg)
        }
    };
    answer_test(&state, &session, &headers, result, |ov, r| {
        ov.failover_result = Some(r);
    })
    .await
}

/// `POST /notifications/telegram/chats`: "Detect chat ID" with the form's token.
pub async fn detect_chats(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    headers: HeaderMap,
    Form(form): Form<TelegramForm>,
) -> Response {
    let Some(notifier) = &state.notifier else {
        return unavailable(&session);
    };
    let failed = |error: String| ChatsView {
        error: Some(error),
        chats: vec![],
    };
    let cfg = match stored_telegram(notifier).await {
        Ok(saved) => merge_telegram(&form, &saved),
        Err(reason) => {
            return render(&ChatsTemplate { c: &failed(reason) });
        }
    };
    let view = if cfg.bot_token.is_none() {
        failed("Enter the bot token first (or save it).".to_owned())
    } else {
        match notifier.detect_chats(&cfg).await {
            Ok(chats) => ChatsView {
                error: None,
                chats: chats
                    .into_iter()
                    .map(|c| ChatRow {
                        id: c.id,
                        title: c.title,
                        kind: c.kind,
                    })
                    .collect(),
            },
            Err(e) => failed(e),
        }
    };
    if is_htmx(&headers) {
        return render(&ChatsTemplate { c: &view });
    }
    page_response(
        &state,
        &session,
        Overrides {
            tg_chats: Some(view),
            ..Overrides::default()
        },
    )
    .await
}

/// Answer a queue action: the queue section for htmx, a redirect otherwise.
async fn after_queue(
    state: &SharedState,
    session: &Session,
    headers: &HeaderMap,
    notice: String,
) -> Response {
    if !is_htmx(headers) {
        return Redirect::to("/notifications#queue").into_response();
    }
    let fmt = TimeFmt::load(&state.store).await;
    match queue_template(state, session, &fmt, Some(notice)).await {
        Ok(q) => render(&q),
        Err(e) => store_error(&e),
    }
}

/// `POST /notifications/queue/retry`: process the whole queue now, ignoring the
/// backoff clock. It is one action for all queued messages (the notifier retries in
/// order), not one per message.
pub async fn retry_queue(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    headers: HeaderMap,
) -> Response {
    let Some(notifier) = &state.notifier else {
        return unavailable(&session);
    };
    let notice = match notifier.retry_now().await {
        Ok(()) => "Retried the queue.".to_owned(),
        Err(e) => {
            tracing::error!(error = %e, "queue retry failed");
            "Retrying failed; see the log.".to_owned()
        }
    };
    after_queue(&state, &session, &headers, notice).await
}

/// `POST /notifications/queue/{id}/discard`
pub async fn discard(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> Response {
    let Some(notifier) = &state.notifier else {
        return unavailable(&session);
    };
    let notice = match notifier.discard(id).await {
        Ok(true) => format!("Message #{id} discarded."),
        Ok(false) => format!("Message #{id} is not waiting any more."),
        Err(e) => {
            tracing::error!(error = %e, "discard failed");
            "Discarding failed; see the log.".to_owned()
        }
    };
    after_queue(&state, &session, &headers, notice).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn saved() -> TelegramConfig {
        TelegramConfig {
            enabled: true,
            bot_token: Some(Secret::new("123:SAVED".to_owned())),
            chat_id: "1".to_owned(),
            proxy_url: Some("socks5h://u:pw@proxy:1080".to_owned()),
        }
    }

    #[test]
    fn empty_secret_fields_keep_the_saved_values() {
        let cfg = merge_telegram(&TelegramForm::default(), &saved());
        assert_eq!(cfg.bot_token.unwrap().expose(), "123:SAVED");
        assert_eq!(cfg.proxy_url.as_deref(), Some("socks5h://u:pw@proxy:1080"));
        assert!(!cfg.enabled, "an unticked checkbox disables the channel");
    }

    #[test]
    fn a_typed_value_replaces_the_saved_one() {
        let form = TelegramForm {
            bot_token: " 9:NEW ".into(),
            ..TelegramForm::default()
        };
        let cfg = merge_telegram(&form, &saved());
        assert_eq!(cfg.bot_token.unwrap().expose(), "9:NEW");
        assert_eq!(cfg.proxy_url.as_deref(), Some("socks5h://u:pw@proxy:1080"));
    }

    #[test]
    fn smtp_port_and_mode_are_checked() {
        let form = SmtpForm {
            port: "70000".into(),
            tls: "ssl".into(),
            ..SmtpForm::default()
        };
        let (_, errors) = merge_smtp(&form, &SmtpConfig::default());
        let fields: Vec<_> = errors.iter().map(|e| e.field).collect();
        assert_eq!(fields, ["tls", "port"]);
    }

    #[test]
    fn debug_output_hides_secrets() {
        let t = TelegramForm {
            bot_token: "TOKEN-SECRET".into(),
            proxy_url: "socks5h://u:PROXY-SECRET@h:1".into(),
            ..TelegramForm::default()
        };
        let m = SmtpForm {
            password: "PASSWORD-SECRET".into(),
            ..SmtpForm::default()
        };
        let text = format!("{t:?} {m:?}");
        for secret in ["TOKEN-SECRET", "PROXY-SECRET", "PASSWORD-SECRET"] {
            assert!(!text.contains(secret), "{text}");
        }
    }

    fn saved_smtp() -> SmtpConfig {
        SmtpConfig {
            enabled: true,
            host: "mail.example.org".into(),
            port: 587,
            tls: TlsMode::StartTls,
            username: "owner".into(),
            password: Some(Secret::new("stored-pw".to_owned())),
            from: "a@example.org".into(),
            to: "b@example.org".into(),
        }
    }

    fn form_for(saved: &SmtpConfig) -> SmtpForm {
        SmtpForm {
            enabled: "on".into(),
            host: saved.host.clone(),
            port: saved.port.to_string(),
            tls: saved.tls.as_str().into(),
            username: saved.username.clone(),
            from: saved.from.clone(),
            to: saved.to.clone(),
            ..SmtpForm::default()
        }
    }

    #[test]
    fn the_stored_password_does_not_follow_an_edited_server() {
        let saved = saved_smtp();
        // Unchanged server: the password is kept.
        let (cfg, errors) = merge_smtp(&form_for(&saved), &saved);
        assert!(errors.is_empty());
        assert_eq!(cfg.password.unwrap().expose(), "stored-pw");
        // Each of host, port, tls, username changes: refused.
        let edits: [fn(&mut SmtpForm); 4] = [
            |f| f.host = "evil.example".into(),
            |f| f.port = "2525".into(),
            |f| f.tls = "implicit".into(),
            |f| f.username = "other".into(),
        ];
        for edit in edits {
            let mut form = form_for(&saved);
            edit(&mut form);
            let (cfg, errors) = merge_smtp(&form, &saved);
            assert!(cfg.password.is_none());
            assert_eq!(
                errors
                    .iter()
                    .find(|e| e.field == "password")
                    .map(|e| e.message.as_str()),
                Some("re-enter the password when changing the server")
            );
        }
        // A newly typed password is fine with a new server.
        let mut form = form_for(&saved);
        form.host = "new.example.org".into();
        form.password = "new-pw".into();
        let (cfg, errors) = merge_smtp(&form, &saved);
        assert!(errors.is_empty());
        assert_eq!(cfg.password.unwrap().expose(), "new-pw");
    }
}
