//! Add, edit and delete a target (pages 3 of SOW §4.6).
//!
//! Routes (all behind the login; the POSTs also need the CSRF token):
//! - `GET /targets/new`, `POST /targets/new`
//! - `GET /targets/{id}/edit`, `POST /targets/{id}/edit`
//! - `GET /targets/{id}/delete` (the confirmation page), `POST /targets/{id}/delete`
//!
//! # Flow of a save
//! 1. The form arrives as plain text fields ([`TargetForm`]).
//! 2. [`parse`] checks every field and either returns a [`TargetV1`] or a
//!    [`FormErrors`] with one message per bad field. Errors re-render the same form
//!    with the user's input kept (status 422).
//! 3. The store saves the row (it checks the name is unique, which only the
//!    database can do reliably).
//! 4. **After** the database changed, the scheduler is told (its docs ask for this
//!    order: it re-reads the target from the database when the command arrives).
//!    That is how new, edited and deleted targets take effect without a restart.

use std::net::IpAddr;

use askama::Template;
use axum::Extension;
use axum::extract::{Form, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use super::SharedState;
use super::pages::{Layout, render, store_error, target_not_found};
use super::session::Session;
use super::timefmt::now_ms;
use crate::store::codes::EventKind;
use crate::store::events::NewEvent;
use crate::store::schema::TargetV1;
use crate::store::targets::{MAX_INTERVAL, MIN_INTERVAL};
use crate::store::{StoreError, Target};

/// Interval limits in whole minutes, for the form (the form asks in minutes).
const MIN_MINUTES: u32 = (MIN_INTERVAL.as_secs() / 60) as u32;
const MAX_MINUTES: u32 = (MAX_INTERVAL.as_secs() / 60) as u32;
/// Allowed range of a per-target retry delay, in seconds.
const RETRY_DELAY_RANGE: std::ops::RangeInclusive<u32> = 10..=86_400;
/// Allowed range of a per-target retry count.
const RETRY_COUNT_RANGE: std::ops::RangeInclusive<u32> = 0..=10;
const DEFAULT_INTERVAL_MINUTES: u32 = 60;
const MAX_NAME_CHARS: usize = 100;

/// The raw form fields, exactly as the browser sent them. Everything is text so a
/// bad value can be shown back to the user as typed. A checkbox is in the body only
/// when ticked (value `on`), so for those "not empty" means "ticked". The hidden
/// `csrf_token` field is checked by the middleware and ignored here.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct TargetForm {
    pub name: String,
    pub host: String,
    pub enabled: String,
    pub interval_minutes: String,
    pub ssh_enabled: String,
    pub ssh_port: String,
    pub https_enabled: String,
    pub https_port: String,
    pub https_sni: String,
    pub https_get: String,
    pub retry_delay_secs: String,
    pub retry_count: String,
}

impl TargetForm {
    /// The blank "add target" form with the defaults of SOW §4.1.
    fn blank() -> Self {
        Self {
            enabled: "on".into(),
            interval_minutes: DEFAULT_INTERVAL_MINUTES.to_string(),
            ssh_port: "22".into(),
            https_port: "443".into(),
            ..Self::default()
        }
    }

    /// The form filled from a stored target (for editing).
    fn from_row(row: &TargetV1) -> Self {
        let tick = |on: bool| if on { "on".to_owned() } else { String::new() };
        Self {
            name: row.name.clone(),
            host: row.host.clone(),
            enabled: tick(row.enabled),
            interval_minutes: (row.interval_secs / 60).to_string(),
            ssh_enabled: tick(row.ssh_port.is_some()),
            ssh_port: row.ssh_port.unwrap_or(22).to_string(),
            https_enabled: tick(row.https_port.is_some()),
            https_port: row.https_port.unwrap_or(443).to_string(),
            https_sni: row.https_sni.clone().unwrap_or_default(),
            https_get: tick(row.https_get),
            retry_delay_secs: row
                .retry_delay_secs
                .map(|n| n.to_string())
                .unwrap_or_default(),
            retry_count: row.retry_count.map(|n| n.to_string()).unwrap_or_default(),
        }
    }

    // Small helpers for the template (askama cannot do `!s.is_empty()` inline
    // in an attribute position as readably).
    pub fn enabled_on(&self) -> bool {
        !self.enabled.is_empty()
    }
    pub fn ssh_on(&self) -> bool {
        !self.ssh_enabled.is_empty()
    }
    pub fn https_on(&self) -> bool {
        !self.https_enabled.is_empty()
    }
    pub fn https_get_on(&self) -> bool {
        !self.https_get.is_empty()
    }
}

/// One message per field that failed, plus a general one (shown at the top).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FormErrors {
    pub general: Option<String>,
    pub name: Option<String>,
    pub host: Option<String>,
    pub interval: Option<String>,
    pub ssh_port: Option<String>,
    pub https_port: Option<String>,
    pub https_sni: Option<String>,
    pub retry_delay: Option<String>,
    pub retry_count: Option<String>,
}

impl FormErrors {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// A whole number in `range`, or a message naming the field.
fn number(text: &str, range: &std::ops::RangeInclusive<u32>, what: &str) -> Result<u32, String> {
    let n: u32 = text
        .trim()
        .parse()
        .map_err(|_| format!("{what} must be a whole number"))?;
    if range.contains(&n) {
        Ok(n)
    } else {
        Err(format!(
            "{what} must be between {} and {}",
            range.start(),
            range.end()
        ))
    }
}

fn port(text: &str) -> Result<u16, String> {
    number(text, &(1..=65_535), "the port")
        .and_then(|n| u16::try_from(n).map_err(|e| e.to_string()))
}

/// Is `text` a plausible host name (letters, digits, `-`, `_`, dots; labels of at
/// most 63 characters)? Whether it resolves is only known when a check runs.
fn is_hostname(text: &str) -> bool {
    text.len() <= 253
        && text.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

/// An IP address or a host name.
fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("the host must not be empty".into());
    }
    if host.parse::<IpAddr>().is_ok() || is_hostname(host) {
        Ok(())
    } else {
        Err("enter an IP address or a host name such as example.org".into())
    }
}

/// Check the whole form. The row's `created_ms` is passed in (a new target gets the
/// current time, an edited one keeps its own).
pub fn parse(form: &TargetForm, created_ms: i64) -> Result<TargetV1, Box<FormErrors>> {
    let mut errors = FormErrors::default();

    let name = form.name.trim().to_owned();
    if name.is_empty() {
        errors.name = Some("the name must not be empty".into());
    } else if name.chars().count() > MAX_NAME_CHARS {
        errors.name = Some(format!(
            "the name must be at most {MAX_NAME_CHARS} characters"
        ));
    } else if name.chars().any(char::is_control) {
        errors.name = Some("the name must not contain control characters".into());
    }

    let host = form.host.trim().to_owned();
    if let Err(e) = validate_host(&host) {
        errors.host = Some(e);
    }

    let interval_minutes = number(
        &form.interval_minutes,
        &(MIN_MINUTES..=MAX_MINUTES),
        "the interval (minutes)",
    )
    .map_err(|e| errors.interval = Some(e))
    .unwrap_or(DEFAULT_INTERVAL_MINUTES);

    let ssh_port = if form.ssh_on() {
        port(&form.ssh_port)
            .map_err(|e| errors.ssh_port = Some(e))
            .ok()
    } else {
        None
    };

    let (https_port, https_sni) = if form.https_on() {
        let sni = form.https_sni.trim();
        if !sni.is_empty() && !is_hostname(sni) {
            errors.https_sni = Some("enter a host name such as example.org, or leave empty".into());
        }
        (
            port(&form.https_port)
                .map_err(|e| errors.https_port = Some(e))
                .ok(),
            (!sni.is_empty()).then(|| sni.to_owned()),
        )
    } else {
        (None, None)
    };

    // Blank = "use the global setting".
    let retry_delay_secs = match form.retry_delay_secs.trim() {
        "" => None,
        text => number(text, &RETRY_DELAY_RANGE, "the retry delay (seconds)")
            .map_err(|e| errors.retry_delay = Some(e))
            .ok(),
    };
    let retry_count = match form.retry_count.trim() {
        "" => None,
        text => number(text, &RETRY_COUNT_RANGE, "the retry count")
            .map_err(|e| errors.retry_count = Some(e))
            .ok()
            .and_then(|n| u8::try_from(n).ok()),
    };

    if !errors.is_empty() {
        return Err(Box::new(errors));
    }
    Ok(TargetV1 {
        name,
        host,
        enabled: form.enabled_on(),
        interval_secs: interval_minutes * 60,
        ssh_port,
        https_port,
        https_sni,
        https_get: https_port.is_some() && form.https_get_on(),
        retry_delay_secs,
        retry_count,
        created_ms,
    })
}

// ------------------------------------------------------------------ templates

#[derive(Template)]
#[template(path = "target_form.html")]
struct FormTemplate {
    layout: Layout,
    heading: String,
    /// Where the form posts to.
    action: String,
    /// Where "Cancel" goes.
    cancel_href: String,
    submit_label: &'static str,
    form: TargetForm,
    errors: FormErrors,
    min_minutes: u32,
    max_minutes: u32,
}

#[derive(Template)]
#[template(path = "target_delete.html")]
struct DeleteTemplate {
    layout: Layout,
    id: u32,
    name: String,
    host: String,
}

fn form_page(
    session: &Session,
    existing: Option<&Target>,
    form: TargetForm,
    errors: FormErrors,
) -> Response {
    let (heading, action, cancel_href, submit_label) = match existing {
        Some(t) => (
            format!("Edit {}", t.row.name),
            format!("/targets/{}/edit", t.id),
            format!("/targets/{}", t.id),
            "Save changes",
        ),
        None => (
            "Add target".to_owned(),
            "/targets/new".to_owned(),
            "/".to_owned(),
            "Add target",
        ),
    };
    let failed = !errors.is_empty();
    let mut resp = render(&FormTemplate {
        layout: Layout::logged_in(session, "overview"),
        heading,
        action,
        cancel_href,
        submit_label,
        form,
        errors,
        min_minutes: MIN_MINUTES,
        max_minutes: MAX_MINUTES,
    });
    if failed {
        *resp.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
    }
    resp
}

#[allow(
    clippy::result_large_err,
    reason = "the error is the finished error page, returned to the client as it is"
)]
/// Load the target named in the URL, or answer with the right error page.
async fn load(state: &SharedState, session: &Session, id: &str) -> Result<Target, Response> {
    let layout = Layout::logged_in(session, "overview");
    let Ok(id) = id.parse::<u32>() else {
        return Err(target_not_found(layout));
    };
    match state.store.get_target(id).await {
        Ok(Some(t)) => Ok(t),
        Ok(None) => Err(target_not_found(layout)),
        Err(e) => Err(store_error(&e)),
    }
}

/// Record a target change in the event log. A failure to log is not worth failing
/// the request for (the change itself is already saved).
async fn log_change(state: &SharedState, id: u32, message: String) {
    let event = NewEvent::plain(now_ms(), Some(id), EventKind::TargetChanged, message);
    if let Err(e) = state.store.append_event(event).await {
        tracing::warn!(error = %e, "could not log a target change");
    }
}

// ------------------------------------------------------------------ handlers

/// `GET /targets/new`
pub async fn new_page(Extension(session): Extension<Session>) -> Response {
    form_page(&session, None, TargetForm::blank(), FormErrors::default())
}

/// `POST /targets/new`
pub async fn create(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    Form(form): Form<TargetForm>,
) -> Response {
    let row = match parse(&form, now_ms()) {
        Ok(row) => row,
        Err(errors) => return form_page(&session, None, form, *errors),
    };
    match state.store.create_target(row).await {
        Ok(target) => {
            // Database first, then the scheduler (it re-reads the target).
            if let Some(scheduler) = &state.scheduler {
                scheduler.target_added(target.id).await;
            }
            log_change(
                &state,
                target.id,
                format!("target \"{}\" added", target.row.name),
            )
            .await;
            Redirect::to(&format!("/targets/{}", target.id)).into_response()
        }
        Err(e) => store_failure(&session, None, form, e),
    }
}

/// A store error on save: name clashes and invalid values go back to the form, the
/// rest is a 500.
fn store_failure(
    session: &Session,
    existing: Option<&Target>,
    form: TargetForm,
    error: StoreError,
) -> Response {
    let mut errors = FormErrors::default();
    match error {
        StoreError::NameTaken(name) => {
            errors.name = Some(format!("a target named \"{name}\" already exists"));
        }
        StoreError::InvalidTarget(msg) => errors.general = Some(msg),
        other => return store_error(&other),
    }
    form_page(session, existing, form, errors)
}

/// `GET /targets/{id}/edit`
pub async fn edit_page(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    Path(id): Path<String>,
) -> Response {
    match load(&state, &session, &id).await {
        Ok(target) => form_page(
            &session,
            Some(&target),
            TargetForm::from_row(&target.row),
            FormErrors::default(),
        ),
        Err(resp) => resp,
    }
}

/// `POST /targets/{id}/edit`
pub async fn update(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    Path(id): Path<String>,
    Form(form): Form<TargetForm>,
) -> Response {
    let existing = match load(&state, &session, &id).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let row = match parse(&form, existing.row.created_ms) {
        Ok(row) => row,
        Err(errors) => return form_page(&session, Some(&existing), form, *errors),
    };
    let name = row.name.clone();
    match state.store.update_target(existing.id, row).await {
        Ok(true) => {
            if let Some(scheduler) = &state.scheduler {
                scheduler.target_changed(existing.id).await;
            }
            log_change(&state, existing.id, format!("target \"{name}\" edited")).await;
            Redirect::to(&format!("/targets/{}", existing.id)).into_response()
        }
        // Deleted while the form was open.
        Ok(false) => target_not_found(Layout::logged_in(&session, "overview")),
        Err(e) => store_failure(&session, Some(&existing), form, e),
    }
}

/// `GET /targets/{id}/delete`: the confirmation page. Deleting is a POST from here,
/// never a link, so a stray click or a crawler cannot delete anything.
pub async fn delete_page(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    Path(id): Path<String>,
) -> Response {
    match load(&state, &session, &id).await {
        Ok(target) => render(&DeleteTemplate {
            layout: Layout::logged_in(&session, "overview"),
            id: target.id,
            name: target.row.name,
            host: target.row.host,
        }),
        Err(resp) => resp,
    }
}

/// `POST /targets/{id}/delete`: delete the target and its history.
pub async fn delete(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    Path(id): Path<String>,
) -> Response {
    let target = match load(&state, &session, &id).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    match state.store.delete_target(target.id).await {
        Ok(_) => {
            if let Some(scheduler) = &state.scheduler {
                scheduler.target_deleted(target.id).await;
            }
            log_change(
                &state,
                target.id,
                format!("target \"{}\" deleted with its history", target.row.name),
            )
            .await;
            Redirect::to("/").into_response()
        }
        Err(e) => store_error(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filled() -> TargetForm {
        TargetForm {
            name: " web ".into(),
            host: "192.0.2.1".into(),
            enabled: "on".into(),
            interval_minutes: "60".into(),
            ..TargetForm::blank()
        }
    }

    #[test]
    fn a_minimal_form_parses_with_trimmed_name() {
        let row = parse(&filled(), 7).unwrap();
        assert_eq!(row.name, "web");
        assert_eq!(row.interval_secs, 3600);
        assert_eq!((row.ssh_port, row.https_port), (None, None));
        assert!(row.enabled);
        assert_eq!(row.created_ms, 7);
    }

    #[test]
    fn services_overrides_and_checkboxes() {
        let mut f = filled();
        f.enabled = String::new();
        f.ssh_enabled = "on".into();
        f.ssh_port = "2222".into();
        f.https_enabled = "on".into();
        f.https_port = "8443".into();
        f.https_sni = " site.example ".into();
        f.https_get = "on".into();
        f.retry_delay_secs = "30".into();
        f.retry_count = "0".into();
        let row = parse(&f, 1).unwrap();
        assert!(!row.enabled);
        assert_eq!(row.ssh_port, Some(2222));
        assert_eq!(row.https_port, Some(8443));
        assert_eq!(row.https_sni.as_deref(), Some("site.example"));
        assert!(row.https_get);
        assert_eq!(row.retry_delay_secs, Some(30));
        assert_eq!(row.retry_count, Some(0));
        // Ports of unticked services are ignored, even when invalid.
        let mut f = filled();
        f.ssh_port = "bogus".into();
        f.https_get = "on".into();
        let row = parse(&f, 1).unwrap();
        assert_eq!(row.ssh_port, None);
        assert!(!row.https_get, "GET needs the https service");
    }

    #[test]
    fn every_bad_field_gets_its_own_message() {
        let f = TargetForm {
            name: "  ".into(),
            host: "not a host!".into(),
            interval_minutes: "4".into(),
            ssh_enabled: "on".into(),
            ssh_port: "70000".into(),
            https_enabled: "on".into(),
            https_port: "0".into(),
            https_sni: "bad sni".into(),
            retry_delay_secs: "1".into(),
            retry_count: "99".into(),
            ..TargetForm::default()
        };
        let e = parse(&f, 1).unwrap_err();
        for (what, msg) in [
            ("name", &e.name),
            ("host", &e.host),
            ("interval", &e.interval),
            ("ssh_port", &e.ssh_port),
            ("https_port", &e.https_port),
            ("https_sni", &e.https_sni),
            ("retry_delay", &e.retry_delay),
            ("retry_count", &e.retry_count),
        ] {
            assert!(msg.is_some(), "{what} should have an error");
        }
    }

    #[test]
    fn interval_bounds() {
        for (text, ok) in [
            ("5", true),
            ("10080", true),
            ("4", false),
            ("10081", false),
            ("1h", false),
        ] {
            let mut f = filled();
            f.interval_minutes = text.into();
            assert_eq!(parse(&f, 1).is_ok(), ok, "{text}");
        }
    }

    #[test]
    fn hosts() {
        for ok in [
            "192.0.2.1",
            "::1",
            "2001:db8::1",
            "example.org",
            "my_host-1.lan",
        ] {
            assert!(validate_host(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "a b",
            "-x.org",
            "x..org",
            "http://x.org",
            "x.org/path",
            "[::1]",
        ] {
            assert!(validate_host(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn editing_round_trips_through_the_form() {
        let mut f = filled();
        f.ssh_enabled = "on".into();
        f.https_enabled = "on".into();
        f.https_get = "on".into();
        f.retry_count = "2".into();
        let row = parse(&f, 5).unwrap();
        let again = parse(&TargetForm::from_row(&row), 5).unwrap();
        assert_eq!(row, again);
    }
}
