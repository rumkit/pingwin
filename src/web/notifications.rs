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
//! "clear" checkbox **removes** it. The merge of form and stored values happens in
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
use super::pages::{Layout, error_page_with, render, server_error, store_error};
use super::session::Session;
use super::timefmt::TimeFmt;
use crate::config::Secret;
use crate::notify::config::{
    FieldError, SmtpConfig, TelegramConfig, TlsMode, proxy_state, validate_port,
};
use crate::notify::dispatch::{ChannelView, TestOutcome};
use crate::notify::{Notifier, TestChannel};
use crate::store::codes::ChannelStatus;

/// How many queued messages the page lists at most.
const QUEUE_LIMIT: usize = 100;

// ------------------------------------------------------------------- forms

/// Telegram form fields. Everything is text so a bad value can be shown back as typed
/// (except secrets, which are never shown). Checkboxes are present only when ticked.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct TelegramForm {
    pub enabled: String,
    pub bot_token: String,
    pub clear_bot_token: String,
    pub chat_id: String,
    pub proxy_url: String,
    pub clear_proxy_url: String,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct SmtpForm {
    pub enabled: String,
    pub host: String,
    pub port: String,
    pub tls: String,
    pub username: String,
    pub password: String,
    pub clear_password: String,
    pub from: String,
    pub to: String,
}

/// Replace / keep / clear one secret. A typed value and "clear" together are
/// ambiguous, so that is an error instead of a guess.
fn merge_secret(
    typed: &str,
    clear: &str,
    saved: Option<Secret<String>>,
    field: &'static str,
    errors: &mut Vec<FieldError>,
) -> Option<Secret<String>> {
    match (typed.is_empty(), clear.is_empty()) {
        (false, false) => {
            errors.push(field_error(
                field,
                "enter a new value or tick clear, not both",
            ));
            saved
        }
        (false, true) => Some(Secret::new(typed.to_owned())),
        (true, false) => None,
        (true, true) => saved,
    }
}

fn field_error(field: &'static str, message: &str) -> FieldError {
    FieldError {
        field,
        message: message.to_owned(),
    }
}

/// The configuration the Telegram form describes, with empty secret fields filled
/// from `saved`, plus the problems found. Format checks (`validate`) are done by the
/// caller because a test send checks more than a save does.
pub fn merge_telegram(
    form: &TelegramForm,
    saved: &TelegramConfig,
) -> (TelegramConfig, Vec<FieldError>) {
    let mut errors = Vec::new();
    let token = merge_secret(
        form.bot_token.trim(),
        &form.clear_bot_token,
        saved.bot_token.clone(),
        "bot_token",
        &mut errors,
    );
    let proxy = merge_secret(
        form.proxy_url.trim(),
        &form.clear_proxy_url,
        saved.proxy_url.clone().map(Secret::new),
        "proxy_url",
        &mut errors,
    );
    let cfg = TelegramConfig {
        enabled: !form.enabled.is_empty(),
        bot_token: token,
        chat_id: form.chat_id.trim().to_owned(),
        proxy_url: proxy.map(|p| p.expose().clone()),
    };
    (cfg, errors)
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
    let password = merge_secret(
        &form.password,
        &form.clear_password,
        saved.password.clone(),
        "password",
        &mut errors,
    );
    let cfg = SmtpConfig {
        enabled: !form.enabled.is_empty(),
        host: form.host.trim().to_owned(),
        port,
        tls,
        username: form.username.trim().to_owned(),
        password,
        from: form.from.trim().to_owned(),
        to: form.to.trim().to_owned(),
    };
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

/// What the Telegram form shows. Secrets appear only as state, never as values.
pub struct TelegramView {
    pub enabled: bool,
    pub chat_id: String,
    pub token_state: &'static str,
    pub proxy_state: &'static str,
    pub errors: Vec<FieldError>,
}

pub struct SmtpView {
    pub enabled: bool,
    pub host: String,
    pub port: String,
    pub tls: &'static str,
    pub username: String,
    pub password_state: &'static str,
    pub from: String,
    pub to: String,
    pub errors: Vec<FieldError>,
}

fn secret_state(secret: bool) -> &'static str {
    if secret { "set" } else { "not set" }
}

impl TelegramView {
    /// Show `cfg` (its secrets only as set / not set) with `errors`.
    fn of(cfg: &TelegramConfig, errors: Vec<FieldError>) -> Self {
        Self {
            enabled: cfg.enabled,
            chat_id: cfg.chat_id.clone(),
            token_state: secret_state(cfg.bot_token.is_some()),
            proxy_state: proxy_state(cfg.proxy_url.as_deref()),
            errors,
        }
    }

    pub fn error(&self, field: &str) -> Option<&str> {
        field_message(&self.errors, field)
    }
}

impl SmtpView {
    fn of(cfg: &SmtpConfig, errors: Vec<FieldError>) -> Self {
        Self {
            enabled: cfg.enabled,
            host: cfg.host.clone(),
            port: cfg.port.to_string(),
            tls: cfg.tls.as_str(),
            username: cfg.username.clone(),
            password_state: secret_state(cfg.password.is_some()),
            from: cfg.from.clone(),
            to: cfg.to.clone(),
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
    pub unreachable_since: Option<String>,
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
        ("Unreachable", "st-offline")
    } else {
        ("Healthy", "st-online")
    };
    StatusView {
        label,
        class,
        unreachable_since: v.unreachable_since_ms.map(|ms| fmt.datetime(ms)),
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
            message: r.message,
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

fn is_htmx(headers: &HeaderMap) -> bool {
    headers.contains_key("hx-request")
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

/// The saved Telegram settings; unreadable ones count as empty (the status block
/// reports why).
async fn saved_telegram(notifier: &Notifier) -> TelegramConfig {
    notifier.telegram_config().await.unwrap_or_default()
}

async fn saved_smtp(notifier: &Notifier) -> SmtpConfig {
    notifier.smtp_config().await.unwrap_or_default()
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
    let (cfg, merge_errors) = merge_telegram(&form, &saved_telegram(notifier).await);
    let errors = with_validation(merge_errors, cfg.validate());
    if !errors.is_empty() {
        return page_response(
            &state,
            &session,
            Overrides {
                tg: Some(TelegramView::of(&cfg, errors)),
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
    let (cfg, merge_errors) = merge_smtp(&form, &saved_smtp(notifier).await);
    let errors = with_validation(merge_errors, cfg.validate());
    if !errors.is_empty() {
        return page_response(
            &state,
            &session,
            Overrides {
                smtp: Some(SmtpView::of(&cfg, errors)),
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

/// The Telegram settings for a test: the form's values (empty secret fields filled
/// from the stored ones), treated as enabled so all required fields are checked.
async fn telegram_for_test(
    notifier: &Notifier,
    form: &TelegramForm,
) -> (TelegramConfig, Vec<FieldError>) {
    let (mut cfg, errors) = merge_telegram(form, &saved_telegram(notifier).await);
    cfg.enabled = true;
    let errors = with_validation(errors, cfg.validate());
    (cfg, errors)
}

async fn smtp_for_test(notifier: &Notifier, form: &SmtpForm) -> (SmtpConfig, Vec<FieldError>) {
    let (mut cfg, errors) = merge_smtp(form, &saved_smtp(notifier).await);
    cfg.enabled = true;
    let errors = with_validation(errors, cfg.validate());
    (cfg, errors)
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
    let (cfg, errors) = telegram_for_test(notifier, &form).await;
    let result = if errors.is_empty() {
        test_view(
            "Telegram test",
            &notifier.send_test(TestChannel::Telegram(cfg)).await,
        )
    } else {
        not_sent(&errors)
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
    let (cfg, errors) = smtp_for_test(notifier, &form).await;
    let result = if errors.is_empty() {
        test_view(
            "Email test",
            &notifier.send_test(TestChannel::Email(cfg)).await,
        )
    } else {
        not_sent(&errors)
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
    let (cfg, errors) = smtp_for_test(notifier, &form).await;
    let result = if errors.is_empty() {
        test_view("Failover test", &notifier.test_failover(Some(cfg)).await)
    } else {
        not_sent(&errors)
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
    let (cfg, merge_errors) = merge_telegram(&form, &saved_telegram(notifier).await);
    let failed = |error: String| ChatsView {
        error: Some(error),
        chats: vec![],
    };
    let view = if let Some(problem) = merge_errors
        .iter()
        .find(|e| e.field == "bot_token" || e.field == "proxy_url")
    {
        failed(describe(std::slice::from_ref(problem)))
    } else if cfg.bot_token.is_none() {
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
        Ok(outcome) => format!("Retried the queue: {outcome}."),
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
        let (cfg, errors) = merge_telegram(&TelegramForm::default(), &saved());
        assert!(errors.is_empty());
        assert_eq!(cfg.bot_token.unwrap().expose(), "123:SAVED");
        assert_eq!(cfg.proxy_url.as_deref(), Some("socks5h://u:pw@proxy:1080"));
        assert!(!cfg.enabled, "an unticked checkbox disables the channel");
    }

    #[test]
    fn a_typed_value_replaces_and_clear_removes() {
        let form = TelegramForm {
            bot_token: " 9:NEW ".into(),
            clear_proxy_url: "on".into(),
            ..TelegramForm::default()
        };
        let (cfg, errors) = merge_telegram(&form, &saved());
        assert!(errors.is_empty());
        assert_eq!(cfg.bot_token.unwrap().expose(), "9:NEW");
        assert_eq!(cfg.proxy_url, None);
    }

    #[test]
    fn value_and_clear_together_is_an_error() {
        let form = TelegramForm {
            bot_token: "9:NEW".into(),
            clear_bot_token: "on".into(),
            ..TelegramForm::default()
        };
        let (cfg, errors) = merge_telegram(&form, &saved());
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field, "bot_token");
        // The stored value stays.
        assert_eq!(cfg.bot_token.unwrap().expose(), "123:SAVED");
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
}
