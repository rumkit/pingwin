//! The settings page (`/settings`): the global defaults of SOW §4.6 page 5.
//!
//! All values live in the `settings_v1` table as text (the same keys the
//! scheduler, the retention job, the notifier and the dashboard already read).
//! Nothing needs a restart: the scheduler reads the retry and timeout settings at
//! the start of every check, the retention job reads its value when it runs, the
//! heartbeat and the pages read the time zone when they need it.
//!
//! A save goes through the same two steps as the target form: [`parse`] checks
//! every field (re-rendering the form with messages on error), then one store
//! transaction writes all keys together.

use std::ops::RangeInclusive;

use askama::Template;
use axum::Extension;
use axum::extract::{Form, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use super::SharedState;
use super::pages::{Layout, render, store_error};
use super::session::Session;
use crate::notify::config::{keys, validate_hhmm, validate_tz};
use crate::store::settings::{
    RETENTION_DAYS, RETENTION_DAYS_RANGE, RETRY_COUNT, RETRY_DELAY_SECS, SERVICE_TIMEOUT_SECS,
};

/// Allowed retry delay in seconds (global setting and per-target override).
pub(super) const RETRY_DELAY_RANGE: RangeInclusive<u32> = 10..=86_400;
/// Allowed retry count (global setting and per-target override).
pub(super) const RETRY_COUNT_RANGE: RangeInclusive<u32> = 0..=10;
const TIMEOUT_RANGE: RangeInclusive<u32> = 1..=60;
const DEFAULT_HEARTBEAT_TIME: &str = "08:00";

/// The raw form fields (text, so bad input can be shown back as typed). The
/// heartbeat checkbox is in the body only when ticked.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct SettingsForm {
    pub retry_delay_secs: String,
    pub retry_count: String,
    pub service_timeout_secs: String,
    pub retention_days: String,
    pub display_tz: String,
    pub heartbeat_enabled: String,
    pub heartbeat_time: String,
}

impl SettingsForm {
    pub fn heartbeat_on(&self) -> bool {
        !self.heartbeat_enabled.is_empty()
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SettingsErrors {
    pub retry_delay: Option<String>,
    pub retry_count: Option<String>,
    pub service_timeout: Option<String>,
    pub retention: Option<String>,
    pub tz: Option<String>,
    pub heartbeat_time: Option<String>,
}

impl SettingsErrors {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// A whole number in `range`, or a message naming the field.
pub(super) fn number(text: &str, range: &RangeInclusive<u32>, what: &str) -> Result<u32, String> {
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

/// Check the form and return the `(key, value)` pairs to store.
pub fn parse(form: &SettingsForm) -> Result<Vec<(&'static str, String)>, Box<SettingsErrors>> {
    let mut errors = SettingsErrors::default();
    let mut pairs = Vec::new();

    let mut take = |key: &'static str,
                    text: &str,
                    range: &RangeInclusive<u32>,
                    what: &str,
                    slot: &mut Option<String>| {
        match number(text, range, what) {
            Ok(n) => pairs.push((key, n.to_string())),
            Err(e) => *slot = Some(e),
        }
    };
    take(
        RETRY_DELAY_SECS,
        &form.retry_delay_secs,
        &RETRY_DELAY_RANGE,
        "the retry delay (seconds)",
        &mut errors.retry_delay,
    );
    take(
        RETRY_COUNT,
        &form.retry_count,
        &RETRY_COUNT_RANGE,
        "the retry count",
        &mut errors.retry_count,
    );
    take(
        SERVICE_TIMEOUT_SECS,
        &form.service_timeout_secs,
        &TIMEOUT_RANGE,
        "the service timeout (seconds)",
        &mut errors.service_timeout,
    );
    take(
        RETENTION_DAYS,
        &form.retention_days,
        &RETENTION_DAYS_RANGE,
        "the retention (days)",
        &mut errors.retention,
    );

    // An empty zone means UTC.
    let tz = match form.display_tz.trim() {
        "" => "UTC",
        name => name,
    };
    match validate_tz(tz) {
        Ok(()) => pairs.push((keys::DISPLAY_TZ, tz.to_owned())),
        Err(e) => errors.tz = Some(e),
    }

    // The time is only required while the heartbeat is on, but a value that is
    // there must be valid. It is stored in the `HH:MM` form either way.
    let time = form.heartbeat_time.trim();
    if time.is_empty() && !form.heartbeat_on() {
        // Keep whatever is stored.
    } else {
        match validate_hhmm(time) {
            Ok((h, m)) => pairs.push((keys::HEARTBEAT_TIME, format!("{h:02}:{m:02}"))),
            Err(e) => errors.heartbeat_time = Some(e),
        }
    }
    pairs.push((keys::HEARTBEAT_ENABLED, form.heartbeat_on().to_string()));

    if errors.is_empty() {
        Ok(pairs)
    } else {
        Err(Box::new(errors))
    }
}

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsTemplate {
    layout: Layout,
    form: SettingsForm,
    errors: SettingsErrors,
    saved: bool,
}

fn page_response(
    session: &Session,
    form: SettingsForm,
    errors: SettingsErrors,
    saved: bool,
) -> Response {
    let failed = !errors.is_empty();
    let mut resp = render(&SettingsTemplate {
        layout: Layout::logged_in(session, "settings"),
        form,
        errors,
        saved,
    });
    if failed {
        *resp.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
    }
    resp
}

#[derive(Debug, Deserialize)]
pub struct SavedQuery {
    saved: Option<String>,
}

/// `GET /settings`: the current values (defaults where nothing is stored).
pub async fn page(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    Query(query): Query<SavedQuery>,
) -> Response {
    let store = &state.store;
    let settings = match store.load_settings().await {
        Ok(s) => s,
        Err(e) => return store_error(&e),
    };
    let tz = store.get_setting(keys::DISPLAY_TZ).await;
    let hb_on = store.get_setting(keys::HEARTBEAT_ENABLED).await;
    let hb_time = store.get_setting(keys::HEARTBEAT_TIME).await;
    let (tz, hb_on, hb_time) = match (tz, hb_on, hb_time) {
        (Ok(a), Ok(b), Ok(c)) => (a, b, c),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return store_error(&e),
    };
    let form = SettingsForm {
        retry_delay_secs: settings.retry_delay.as_secs().to_string(),
        retry_count: settings.retry_count.to_string(),
        service_timeout_secs: settings.service_timeout.get().as_secs().to_string(),
        retention_days: settings.retention_days.to_string(),
        display_tz: tz
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| "UTC".to_owned()),
        heartbeat_enabled: if hb_on.as_deref() == Some("true") {
            "on".to_owned()
        } else {
            String::new()
        },
        heartbeat_time: hb_time.unwrap_or_else(|| DEFAULT_HEARTBEAT_TIME.to_owned()),
    };
    page_response(
        &session,
        form,
        SettingsErrors::default(),
        query.saved.is_some(),
    )
}

/// `POST /settings`
pub async fn save(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    Form(form): Form<SettingsForm>,
) -> Response {
    let pairs = match parse(&form) {
        Ok(pairs) => pairs,
        Err(errors) => return page_response(&session, form, *errors, false),
    };
    match state.store.set_settings(pairs).await {
        // Post/redirect/get: a reload of the result page does not resubmit.
        Ok(()) => Redirect::to("/settings?saved=1").into_response(),
        Err(e) => store_error(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> SettingsForm {
        SettingsForm {
            retry_delay_secs: "180".into(),
            retry_count: "1".into(),
            service_timeout_secs: "5".into(),
            retention_days: "365".into(),
            display_tz: "Europe/Dublin".into(),
            heartbeat_enabled: "on".into(),
            heartbeat_time: "8:05".into(),
        }
    }

    fn value(pairs: &[(&'static str, String)], key: &str) -> Option<String> {
        pairs
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.clone())
    }

    #[test]
    fn a_good_form_gives_normalised_pairs() {
        let pairs = parse(&good()).unwrap();
        assert_eq!(
            value(&pairs, keys::HEARTBEAT_TIME).as_deref(),
            Some("08:05")
        );
        assert_eq!(
            value(&pairs, keys::HEARTBEAT_ENABLED).as_deref(),
            Some("true")
        );
        assert_eq!(value(&pairs, RETENTION_DAYS).as_deref(), Some("365"));
        assert_eq!(
            value(&pairs, keys::DISPLAY_TZ).as_deref(),
            Some("Europe/Dublin")
        );
    }

    #[test]
    fn empty_zone_is_utc_and_disabled_heartbeat_needs_no_time() {
        let mut f = good();
        f.display_tz = "  ".into();
        f.heartbeat_enabled = String::new();
        f.heartbeat_time = String::new();
        let pairs = parse(&f).unwrap();
        assert_eq!(value(&pairs, keys::DISPLAY_TZ).as_deref(), Some("UTC"));
        assert_eq!(
            value(&pairs, keys::HEARTBEAT_ENABLED).as_deref(),
            Some("false")
        );
        assert_eq!(value(&pairs, keys::HEARTBEAT_TIME), None);
    }

    #[test]
    fn every_bad_field_is_reported() {
        let f = SettingsForm {
            retry_delay_secs: "1".into(),
            retry_count: "x".into(),
            service_timeout_secs: "61".into(),
            retention_days: "0".into(),
            display_tz: "Mars/Olympus".into(),
            heartbeat_enabled: "on".into(),
            heartbeat_time: "25:00".into(),
        };
        let e = parse(&f).unwrap_err();
        assert!(e.retry_delay.is_some());
        assert!(e.retry_count.is_some());
        assert!(e.service_timeout.is_some());
        assert!(e.retention.is_some());
        assert!(e.tz.is_some());
        assert!(e.heartbeat_time.is_some());
        // An enabled heartbeat needs a time.
        let mut f = good();
        f.heartbeat_time = String::new();
        assert!(parse(&f).unwrap_err().heartbeat_time.is_some());
    }
}
