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
use axum::extract::State;
use axum::response::Response;

use super::SharedState;
use super::labels::{rtt_text, state_class, state_label};
use super::pages::{Layout, render, store_error};
use super::session::Session;
use super::timefmt::TimeFmt;
use crate::scheduler::{NextRunInfo, NextRunMap};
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
        Some(at) if !info.in_flight => NextCheck {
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

fn card(t: &TargetOverview, next_runs: Option<&NextRunMap>, fmt: &TimeFmt) -> TargetCard {
    let mut subjects: Vec<SubjectCell> = t
        .subjects
        .iter()
        .map(|(kind, s)| {
            let state = SubjectState::from_code(s.state);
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
}

async fn fragment_data(state: &SharedState) -> Result<FragmentTemplate, StoreError> {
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
pub async fn fragment(State(state): State<SharedState>) -> Response {
    match fragment_data(&state).await {
        Ok(data) => render(&data),
        Err(e) => store_error(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::tz::TimeZone;

    fn fmt() -> TimeFmt {
        TimeFmt::new(TimeZone::UTC)
    }

    fn info(
        at_ms: Option<i64>,
        retry: bool,
        in_flight: bool,
        running: Option<Trigger>,
    ) -> NextRunInfo {
        NextRunInfo {
            at_ms,
            retry,
            in_flight,
            running,
        }
    }

    #[test]
    fn next_check_texts() {
        let f = fmt();
        let t0 = 1_796_047_200_000;
        assert_eq!(next_check(false, None, &f).text, "paused");
        assert_eq!(next_check(true, None, &f).text, "-");
        let planned = next_check(true, Some(&info(Some(t0), false, false, None)), &f);
        assert_eq!(planned.text, "2026-11-30 14:00:00");
        assert!(!planned.recheck);
        let retry = next_check(true, Some(&info(Some(t0), true, false, None)), &f);
        assert!(retry.recheck);
        let running = next_check(
            true,
            Some(&info(None, false, true, Some(Trigger::Scheduled))),
            &f,
        );
        assert!(running.text.starts_with("checking"));
        assert!(!running.recheck);
        let rerun = next_check(
            true,
            Some(&info(None, false, true, Some(Trigger::Retry))),
            &f,
        );
        assert!(rerun.recheck);
        // Time known but a check is still in flight: still "checking".
        let both = next_check(true, Some(&info(Some(t0), false, true, None)), &f);
        assert!(both.text.starts_with("checking"));
    }
}
