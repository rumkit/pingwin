//! The overview page (`/`) and its htmx fragment (`/fragments/overview`).
//!
//! The page is a shell; the target cards are a fragment that htmx reloads every
//! 10 seconds. One refresh reads: the display time zone (one settings read),
//! `Store::overview()` (a single read transaction for all targets, no per-target
//! queries), the scheduler's published next-run map (in memory) and the notifier
//! status (open notifications plus the channel settings, a handful of small
//! reads). Nothing grows with the length of the history.

use askama::Template;
use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use super::SharedState;
use super::labels::{rtt_text, state_class, state_label};
use super::pages::{Layout, render, store_error};
use super::session::Session;
use super::timefmt::TimeFmt;
use crate::scheduler::{CheckNowResult, NextRunInfo, NextRunMap};
use crate::store::StoreError;
use crate::store::codes::{FailureReason, ProbeOutcome, SubjectKind, SubjectState, Trigger};
use crate::store::overview::TargetOverview;

/// One subject badge: state as text and as a CSS class.
pub struct SubjectCell {
    pub name: &'static str,
    pub text: &'static str,
    pub class: &'static str,
    /// Why the last probe failed, while it is failing.
    pub reason: Option<&'static str>,
}

/// One target card.
pub struct TargetCard {
    pub id: u32,
    pub name: String,
    pub host: String,
    pub enabled: bool,
    pub subjects: Vec<SubjectCell>,
    /// Start of the last check, display zone; `None` if never checked.
    pub last_check: Option<String>,
    pub last_rtt: String,
    pub next: NextCheck,
}

/// What to show for "next check".
#[derive(Debug, PartialEq, Eq)]
pub struct NextCheck {
    pub text: String,
    /// The next/running check is a re-check after a failure.
    pub recheck: bool,
}

/// Next-check text from the scheduler's published info (see `NextRunInfo`).
///
/// - target disabled: "paused"
/// - no info (scheduler absent, target not planned yet): "-"
/// - a check is running, or the next time is not decided yet: "checking..."
/// - otherwise the planned time, flagged as a re-check when `retry` is set.
pub fn next_check(enabled: bool, info: Option<&NextRunInfo>, fmt: &TimeFmt) -> NextCheck {
    let plain = |text: &str| NextCheck {
        text: text.to_owned(),
        recheck: false,
    };
    if !enabled {
        return plain("paused");
    }
    let Some(info) = info else {
        return plain("-");
    };
    let recheck = info.retry || info.running == Some(Trigger::Retry);
    match info.at_ms {
        Some(at) if info.running.is_none() => NextCheck {
            text: fmt.datetime(at),
            recheck,
        },
        _ => NextCheck {
            text: "checking\u{2026}".to_owned(),
            recheck,
        },
    }
}

/// The ping RTT of the last run as text: `12 ms`, `no reply`, or `-`.
fn last_rtt(t: &TargetOverview) -> String {
    let Some((_, probes)) = &t.last_run else {
        return "-".to_owned();
    };
    match probes.iter().find(|p| p.kind == SubjectKind::Ping) {
        Some(p) if ProbeOutcome::from_code(p.row.outcome) == ProbeOutcome::Success => {
            rtt_text(p.row.rtt_ms)
        }
        Some(_) => "no reply".to_owned(),
        None => "-".to_owned(),
    }
}

/// Shown instead of a service's stale state when the last run did not probe it.
pub(super) const NOT_CHECKED: &str = "not checked";
/// The reason shown with it. A failed ping is the only thing that skips a service
/// today (`probe::with_skipped_services`); revisit this if that changes.
pub(super) const NOT_CHECKED_WHY: &str = "ping failed";

/// True if the last run recorded `kind` as skipped (SOW 4.2: a failed ping skips
/// the services, and their stored state stays as it was). Display only: the badge
/// then says "not checked" rather than a state that may be out of date.
pub(super) fn skipped_in_last_run(t: &TargetOverview, kind: SubjectKind) -> bool {
    let Some((_, probes)) = &t.last_run else {
        return false;
    };
    probes
        .iter()
        .any(|p| p.kind == kind && ProbeOutcome::from_code(p.row.outcome) == ProbeOutcome::Skipped)
}

pub(super) fn card(
    t: &TargetOverview,
    next_runs: Option<&NextRunMap>,
    fmt: &TimeFmt,
) -> TargetCard {
    let mut subjects: Vec<SubjectCell> = t
        .subjects
        .iter()
        .map(|(kind, s)| {
            let state = SubjectState::from_code(s.state);
            if skipped_in_last_run(t, *kind) {
                return SubjectCell {
                    name: kind.label(),
                    text: NOT_CHECKED,
                    class: state_class(SubjectState::Unchecked),
                    reason: Some(NOT_CHECKED_WHY),
                };
            }
            SubjectCell {
                name: kind.label(),
                text: state_label(state),
                class: state_class(state),
                reason: s.last_reason.map(|c| FailureReason::from_code(c).label()),
            }
        })
        .collect();
    if subjects.is_empty() {
        // A target that was never checked has no subject rows yet.
        subjects.push(SubjectCell {
            name: SubjectKind::Ping.label(),
            text: state_label(SubjectState::Unchecked),
            class: state_class(SubjectState::Unchecked),
            reason: None,
        });
    }
    let info = next_runs.and_then(|m| m.get(&t.target.id));
    TargetCard {
        id: t.target.id,
        name: t.target.row.name.clone(),
        host: t.target.row.host.clone(),
        enabled: t.target.row.enabled,
        subjects,
        last_check: t
            .last_run
            .as_ref()
            .map(|(check, _)| fmt.datetime(check.started_ms)),
        last_rtt: last_rtt(t),
        next: next_check(t.target.row.enabled, info, fmt),
    }
}

#[derive(Template)]
#[template(path = "overview.html")]
struct OverviewTemplate {
    layout: Layout,
}

#[derive(Template)]
#[template(path = "overview_fragment.html")]
struct FragmentTemplate {
    cards: Vec<TargetCard>,
    both_failing: bool,
    zone: String,
    /// CSRF token for the "Check now" forms (they also work without JavaScript).
    csrf_token: String,
    /// Result of the last "Check now", shown once above the cards.
    notice: Option<String>,
}

async fn fragment_data(
    state: &SharedState,
    session: &Session,
    notice: Option<String>,
) -> Result<FragmentTemplate, StoreError> {
    let fmt = TimeFmt::load(&state.store).await;
    let overview = state.store.overview().await?;
    let next_runs = state
        .scheduler
        .as_ref()
        .map(|s| s.next_runs().borrow().clone());
    let both_failing = match &state.notifier {
        Some(n) => match n.status().await {
            Ok(status) => status.both_failing,
            Err(e) => {
                tracing::warn!(error = %e, "cannot read notifier status");
                false
            }
        },
        None => false,
    };
    Ok(FragmentTemplate {
        cards: overview
            .iter()
            .map(|t| card(t, next_runs.as_ref(), &fmt))
            .collect(),
        both_failing,
        zone: fmt.zone_name(),
        csrf_token: session.csrf_token.clone(),
        notice,
    })
}

/// `GET /`: the page shell; htmx loads the fragment right away and every 10 s. The
/// fragment goes through the same login check as any page, so an expired session
/// ends in `HX-Redirect: /login` (see `auth::require_session`).
pub async fn page(Extension(session): Extension<Session>) -> Response {
    render(&OverviewTemplate {
        layout: Layout::logged_in(&session, "overview"),
    })
}

/// `GET /fragments/overview`
pub async fn fragment(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
) -> Response {
    match fragment_data(&state, &session, None).await {
        Ok(data) => render(&data),
        Err(e) => store_error(&e),
    }
}

/// What to tell the user about a "Check now" for one target.
fn check_now_notice(result: Option<CheckNowResult>) -> String {
    match result {
        Some(CheckNowResult::Started) => "Check started.",
        Some(CheckNowResult::Busy) => {
            "A check of this target is already running (or it is still loading). Try again shortly."
        }
        Some(CheckNowResult::Disabled) => "This target is paused. Enable it to check it.",
        Some(CheckNowResult::Unknown) => "No such target (it may have been deleted).",
        None => "The scheduler is not running, so no check was started.",
    }
    .to_owned()
}

/// Answer a "Check now" POST. htmx (the overview buttons) gets the refreshed
/// fragment, which replaces the card list without a page reload. A plain form post
/// (no JavaScript) is redirected back instead.
async fn after_check(
    state: &SharedState,
    session: &Session,
    headers: &HeaderMap,
    notice: String,
    back_to: String,
) -> Response {
    if !super::auth::is_htmx(headers) {
        return Redirect::to(&back_to).into_response();
    }
    match fragment_data(state, session, Some(notice)).await {
        Ok(data) => render(&data),
        Err(e) => store_error(&e),
    }
}

/// Where a "Check now" was clicked, besides the overview.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CheckNowFrom {
    Target,
}

/// Query of `POST /targets/{id}/check-now`.
#[derive(Debug, Deserialize)]
pub struct CheckNowQuery {
    /// `from=target`: the button on the target page. Its htmx request gets the
    /// target's state fragment instead of the overview fragment. A query flag (not a
    /// separate route) keeps one handler, one CSRF/session path and one test setup.
    /// Any other value is rejected with a 400; absent means the overview.
    from: Option<CheckNowFrom>,
}

/// `POST /targets/{id}/check-now`: start a manual check of one target. It does not
/// shift the regular schedule (the scheduler's rule, SOW section 4.4).
pub async fn check_now(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<CheckNowQuery>,
) -> Response {
    let Ok(id) = id.parse::<u32>() else {
        return super::pages::target_not_found(Layout::logged_in(&session, "overview"));
    };
    let result = match &state.scheduler {
        Some(scheduler) => scheduler.check_now(id).await,
        None => None,
    };
    let notice = check_now_notice(result);
    if query.from == Some(CheckNowFrom::Target) && super::auth::is_htmx(&headers) {
        return super::target::state_fragment_response(&state, &session, id, true, Some(notice))
            .await;
    }
    after_check(&state, &session, &headers, notice, format!("/targets/{id}")).await
}

/// `POST /check-all`: start a manual check of every enabled target.
pub async fn check_all(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    headers: HeaderMap,
) -> Response {
    let result = match &state.scheduler {
        Some(scheduler) => scheduler.check_all().await,
        None => None,
    };
    let notice = match result {
        None => "The scheduler is not running, so no check was started.".to_owned(),
        Some(r) if r.busy == 0 => format!("Started {} check(s).", r.started),
        Some(r) => format!(
            "Started {} check(s); {} already running.",
            r.started, r.busy
        ),
    };
    after_check(&state, &session, &headers, notice, "/".to_owned()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::tz::TimeZone;

    fn fmt() -> TimeFmt {
        TimeFmt::new(TimeZone::UTC)
    }

    fn info(at_ms: Option<i64>, retry: bool, running: Option<Trigger>) -> NextRunInfo {
        NextRunInfo {
            at_ms,
            retry,
            running,
        }
    }

    #[test]
    fn next_check_texts() {
        let f = fmt();
        let t0 = 1_796_047_200_000;
        assert_eq!(next_check(false, None, &f).text, "paused");
        assert_eq!(next_check(true, None, &f).text, "-");
        let planned = next_check(true, Some(&info(Some(t0), false, None)), &f);
        assert_eq!(planned.text, "2026-11-30 14:00:00");
        assert!(!planned.recheck);
        let retry = next_check(true, Some(&info(Some(t0), true, None)), &f);
        assert!(retry.recheck);
        let running = next_check(true, Some(&info(None, false, Some(Trigger::Scheduled))), &f);
        assert!(running.text.starts_with("checking"));
        assert!(!running.recheck);
        let rerun = next_check(true, Some(&info(None, false, Some(Trigger::Retry))), &f);
        assert!(rerun.recheck);
        // Time known but a check is still in flight: still "checking".
        let both = next_check(
            true,
            Some(&info(Some(t0), false, Some(Trigger::Manual))),
            &f,
        );
        assert!(both.text.starts_with("checking"));
    }
}
