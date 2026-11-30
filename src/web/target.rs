//! The target detail page (`/targets/{id}`): current states, a status timeline and
//! an RTT chart for a chosen range, and a paginated history of runs.
//!
//! # Cursor pagination of the history
//!
//! Runs are keyed by `(target, started_ms)`. The table shows the newest runs first,
//! `PAGE_SIZE` per page. The "Older" link carries `before=<started_ms of the last
//! row shown>`; the next page asks for runs with `started_ms <= before - 1`. Because
//! the cursor is a *time*, not an offset, runs that arrive while the page is open
//! never shift or repeat rows (an offset like "skip 50" would). To know whether an
//! older page exists, one extra row (`PAGE_SIZE + 1`) is requested and dropped.

use std::collections::HashMap;

use askama::Template;
use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;

use super::SharedState;
use super::chart::{self, Bucket};
use super::labels::{rtt_text, state_class, state_label, trigger_label};
use super::pages::{Layout, error_page_with, render, store_error};
use super::session::Session;
use super::timefmt::{TimeFmt, now_ms};
use super::timeline::{self, StateChange, TimelineRow};
use crate::store::checks::RunEntry;
use crate::store::codes::{EventKind, FailureReason, ProbeOutcome, SubjectKind, SubjectState};
use crate::store::events::EventEntry;
use crate::store::schema::SubjectV1;
use crate::store::{Store, StoreError};

/// Rows per history page.
pub const PAGE_SIZE: usize = 50;
/// Most runs read for the RTT chart. A year of 5-minute checks is ~105 000 runs;
/// reading all of them on every page view is too much for a small box, so the chart
/// covers the newest `CHART_RUN_LIMIT` runs and says so when that cuts the range.
pub const CHART_RUN_LIMIT: usize = 20_000;
/// Most events read for the timeline of one range.
pub const TIMELINE_EVENT_LIMIT: usize = 2_000;
/// How many events before the range are looked at to find the state at its start.
const PRIOR_EVENT_LIMIT: usize = 100;
/// The RTT chart never draws more points than this.
pub const MAX_CHART_POINTS: usize = 500;

const SUBJECT_ORDER: [SubjectKind; 3] = [SubjectKind::Ping, SubjectKind::Ssh, SubjectKind::Https];

// ---------------------------------------------------------------------- range

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    Day,
    Week,
    Month,
    Year,
}

impl Range {
    pub const ALL: [Range; 4] = [Range::Day, Range::Week, Range::Month, Range::Year];

    /// The `range=` value in URLs.
    pub fn slug(self) -> &'static str {
        match self {
            Range::Day => "24h",
            Range::Week => "7d",
            Range::Month => "30d",
            Range::Year => "1y",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Range::Day => "24 hours",
            Range::Week => "7 days",
            Range::Month => "30 days",
            Range::Year => "1 year",
        }
    }

    pub fn millis(self) -> i64 {
        const DAY: i64 = 24 * 60 * 60 * 1000;
        match self {
            Range::Day => DAY,
            Range::Week => 7 * DAY,
            Range::Month => 30 * DAY,
            Range::Year => 365 * DAY,
        }
    }

    /// Unknown or missing values mean the default, 24 hours.
    pub fn parse(text: Option<&str>) -> Self {
        Self::ALL
            .into_iter()
            .find(|r| Some(r.slug()) == text)
            .unwrap_or(Range::Day)
    }
}

// ---------------------------------------------------------------- pure helpers

fn is_state_change(e: &EventEntry) -> bool {
    e.kind == EventKind::StateChange
}

/// The state changes of each subject from a list of events (any order in, oldest
/// first out). Events that lack the structured fields are skipped.
pub fn changes_by_subject(events: &[EventEntry]) -> HashMap<SubjectKind, Vec<StateChange>> {
    let mut map: HashMap<SubjectKind, Vec<StateChange>> = HashMap::new();
    for e in events.iter().filter(|e| is_state_change(e)) {
        if let (Some(subject), Some(from), Some(to)) = (e.subject, e.from_state, e.to_state) {
            map.entry(subject).or_default().push(StateChange {
                at_ms: e.time_ms,
                from,
                to,
            });
        }
    }
    for list in map.values_mut() {
        list.sort_by_key(|c| c.at_ms);
    }
    map
}

/// `to_state` of the newest state change of `kind` in `events_newest_first`.
pub fn latest_state_of(
    events_newest_first: &[EventEntry],
    kind: SubjectKind,
) -> Option<SubjectState> {
    events_newest_first
        .iter()
        .filter(|e| is_state_change(e) && e.subject == Some(kind))
        .find_map(|e| e.to_state)
}

/// The ping RTT series of a list of runs (newest first in, oldest first out).
/// A failed ping is `None` (lost); runs without a ping probe are skipped.
pub fn ping_points(runs_newest_first: &[RunEntry]) -> Vec<(i64, Option<u16>)> {
    runs_newest_first
        .iter()
        .rev()
        .filter_map(|(check, probes)| {
            let ping = probes.iter().find(|p| p.kind == SubjectKind::Ping)?;
            match ProbeOutcome::from_code(ping.row.outcome) {
                ProbeOutcome::Success => ping.row.rtt_ms.map(|ms| (check.started_ms, Some(ms))),
                ProbeOutcome::Failure => Some((check.started_ms, None)),
                _ => None,
            }
        })
        .collect()
}

fn rtt_summary(points: &[(i64, Option<u16>)]) -> String {
    let replies: Vec<u16> = points.iter().filter_map(|p| p.1).collect();
    let lost = points.len() - replies.len();
    let Some((min, max)) = replies.iter().min().zip(replies.iter().max()) else {
        return format!("{} pings, all lost", points.len());
    };
    let avg = replies.iter().map(|&r| u64::from(r)).sum::<u64>() / replies.len() as u64;
    format!(
        "{} pings, {lost} lost; RTT min {min} ms, avg {avg} ms, max {max} ms",
        points.len()
    )
}

// ---------------------------------------------------------------- view models

pub struct CurrentState {
    pub name: &'static str,
    pub text: &'static str,
    pub class: &'static str,
    pub since: String,
    pub reason: Option<&'static str>,
}

pub struct RangeLink {
    pub label: &'static str,
    pub url: String,
    pub active: bool,
}

pub struct SummaryPart {
    pub text: &'static str,
    pub class: &'static str,
    pub pct: String,
}

pub struct TimelineSummary {
    pub label: &'static str,
    pub parts: Vec<SummaryPart>,
}

pub struct ProbeLine {
    pub name: &'static str,
    pub outcome: &'static str,
    pub failed: bool,
    pub reason: Option<&'static str>,
    pub detail: Option<String>,
    pub rtt: String,
    pub extra: Vec<String>,
}

pub struct RunRow {
    pub time: String,
    pub trigger: &'static str,
    pub probes: Vec<ProbeLine>,
}

fn run_row(run: &RunEntry, fmt: &TimeFmt) -> RunRow {
    let (check, probes) = run;
    let probes = probes
        .iter()
        .map(|p| {
            let outcome = ProbeOutcome::from_code(p.row.outcome);
            let mut extra = Vec::new();
            if !p.row.ping_rtts_ms.is_empty() {
                let got = p.row.ping_rtts_ms.iter().flatten().count();
                extra.push(format!("{got}/{} replies", p.row.ping_rtts_ms.len()));
            }
            if let Some(ms) = p.row.tls_handshake_ms {
                extra.push(format!("TLS handshake {ms} ms"));
            }
            if let Some(code) = p.row.http_status {
                extra.push(format!("HTTP {code}"));
            }
            if p.row.cert_valid == Some(false) {
                extra.push("certificate not valid".to_owned());
            }
            ProbeLine {
                name: p.kind.label(),
                outcome: outcome.label(),
                failed: outcome == ProbeOutcome::Failure,
                reason: p.row.failure.map(|c| FailureReason::from_code(c).label()),
                detail: p.row.detail.clone(),
                rtt: rtt_text(p.row.rtt_ms),
                extra,
            }
        })
        .collect();
    RunRow {
        time: fmt.datetime(check.started_ms),
        trigger: trigger_label(check.trigger),
        probes,
    }
}

#[derive(Template)]
#[template(path = "target.html")]
struct TargetTemplate {
    layout: Layout,
    name: String,
    host: String,
    enabled: bool,
    zone: String,
    ranges: Vec<RangeLink>,
    range_label: &'static str,
    export_href: String,
    current: Vec<CurrentState>,
    timeline_svg: String,
    timeline_summary: Vec<TimelineSummary>,
    timeline_note: Option<String>,
    rtt_svg: Option<String>,
    rtt_summary: String,
    rtt_note: Option<String>,
    rows: Vec<RunRow>,
    older_url: Option<String>,
    newest_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TargetQuery {
    range: Option<String>,
    before: Option<String>,
}

/// Everything read from the store for one page view. The five reads are
/// independent, so they run concurrently (each on its own blocking-pool thread).
struct Loaded {
    subjects: Vec<(SubjectKind, SubjectV1)>,
    range_events: Vec<EventEntry>,
    prior_events: Vec<EventEntry>,
    chart_runs: Vec<RunEntry>,
    page_runs: Vec<RunEntry>,
}

async fn load(
    store: &Store,
    id: u32,
    start: i64,
    now: i64,
    page_to: i64,
) -> Result<Loaded, StoreError> {
    let (subjects, range_events, prior_events, chart_runs, page_runs) = tokio::try_join!(
        store.subjects(id),
        store.events_for_target(id, start, now, TIMELINE_EVENT_LIMIT),
        store.events_for_target(id, 0, start - 1, PRIOR_EVENT_LIMIT),
        store.runs_between(id, start, now, CHART_RUN_LIMIT),
        store.runs_between(id, start, page_to, PAGE_SIZE + 1),
    )?;
    Ok(Loaded {
        subjects,
        range_events,
        prior_events,
        chart_runs,
        page_runs,
    })
}

fn target_url(id: u32, range: Range, before: Option<i64>) -> String {
    match before {
        Some(b) => format!("/targets/{id}?range={}&before={b}#history", range.slug()),
        None => format!("/targets/{id}?range={}", range.slug()),
    }
}

/// `GET /targets/{id}?range=24h|7d|30d|1y&before=<ms>`
pub async fn page(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    Path(id): Path<String>,
    Query(query): Query<TargetQuery>,
) -> Response {
    let layout = Layout::logged_in(&session, "overview");
    let not_found = |layout| {
        error_page_with(
            layout,
            StatusCode::NOT_FOUND,
            "Target not found",
            "There is no target with this id. It may have been deleted.",
        )
    };
    let Ok(id) = id.parse::<u32>() else {
        return not_found(layout);
    };
    let target = match state.store.get_target(id).await {
        Ok(Some(t)) => t,
        Ok(None) => return not_found(layout),
        Err(e) => return store_error(&e),
    };

    let range = Range::parse(query.range.as_deref());
    let now = now_ms();
    let start = now - range.millis();
    let before = query.before.as_deref().and_then(|b| b.parse::<i64>().ok());
    let page_to = before.map_or(now, |b| b.saturating_sub(1));

    let fmt = TimeFmt::load(&state.store).await;
    let loaded = match load(&state.store, id, start, now, page_to).await {
        Ok(l) => l,
        Err(e) => return store_error(&e),
    };

    // ---- timeline
    let mut timeline_note = None;
    let mut tl_start = start;
    if loaded.range_events.len() >= TIMELINE_EVENT_LIMIT
        && let Some(oldest) = loaded.range_events.last()
    {
        // The newest-first read hit its limit: older changes are missing, so the
        // timeline only starts at the oldest event we did get.
        tl_start = oldest.time_ms - 1;
        timeline_note = Some(format!(
            "This range has more than {TIMELINE_EVENT_LIMIT} events; the timeline starts at {}.",
            fmt.minute(tl_start)
        ));
    }
    let changes = changes_by_subject(&loaded.range_events);
    let mut rows = Vec::new();
    let mut summaries = Vec::new();
    for kind in SUBJECT_ORDER {
        let stored = loaded.subjects.iter().find(|(k, _)| *k == kind);
        let before_range = latest_state_of(&loaded.prior_events, kind);
        let list = changes.get(&kind).map_or(&[][..], Vec::as_slice);
        if stored.is_none() && list.is_empty() && before_range.is_none() {
            continue; // a service this target never had
        }
        let current = stored.map(|(_, s)| (SubjectState::from_code(s.state), s.state_since_ms));
        let intervals = timeline::build_intervals(tl_start, now, before_range, list, current);
        summaries.push(TimelineSummary {
            label: kind.label(),
            parts: timeline::summarize(&intervals)
                .into_iter()
                .map(|(s, pct)| SummaryPart {
                    text: state_label(s),
                    class: state_class(s),
                    pct: format!("{pct:.1}%"),
                })
                .collect(),
        });
        rows.push(TimelineRow {
            label: kind.label().to_owned(),
            intervals,
        });
    }
    let timeline_svg = timeline::render_svg(&rows, tl_start, now, &fmt);

    // ---- RTT chart
    let points = ping_points(&loaded.chart_runs);
    let mut rtt_note = None;
    let mut chart_start = start;
    if loaded.chart_runs.len() >= CHART_RUN_LIMIT
        && let Some((oldest, _)) = loaded.chart_runs.last()
    {
        chart_start = oldest.started_ms;
        rtt_note = Some(format!(
            "Only the newest {CHART_RUN_LIMIT} checks are charted; the chart starts at {}.",
            fmt.minute(chart_start)
        ));
    }
    let rtt_svg = (!points.is_empty()).then(|| {
        let buckets: Vec<Bucket> = chart::downsample(&points, MAX_CHART_POINTS);
        chart::render_rtt_svg(&buckets, chart_start, now, &fmt)
    });

    // ---- history page
    let mut page_runs = loaded.page_runs;
    let has_older = page_runs.len() > PAGE_SIZE;
    page_runs.truncate(PAGE_SIZE);
    let older_url = has_older
        .then(|| page_runs.last())
        .flatten()
        .map(|(check, _)| target_url(id, range, Some(check.started_ms)));

    let current = loaded
        .subjects
        .iter()
        .map(|(kind, s)| {
            let state = SubjectState::from_code(s.state);
            CurrentState {
                name: kind.label(),
                text: state_label(state),
                class: state_class(state),
                since: fmt.datetime(s.state_since_ms),
                reason: s.last_reason.map(|c| FailureReason::from_code(c).label()),
            }
        })
        .collect();

    render(&TargetTemplate {
        layout,
        name: target.row.name,
        host: target.row.host,
        enabled: target.row.enabled,
        zone: fmt.zone_name(),
        ranges: Range::ALL
            .into_iter()
            .map(|r| RangeLink {
                label: r.label(),
                url: target_url(id, r, None),
                active: r == range,
            })
            .collect(),
        range_label: range.label(),
        export_href: format!("/targets/{id}/export.csv?range={}", range.slug()),
        current,
        timeline_svg,
        timeline_summary: summaries,
        timeline_note,
        rtt_svg,
        rtt_summary: rtt_summary(&points),
        rtt_note,
        rows: page_runs.iter().map(|r| run_row(r, &fmt)).collect(),
        older_url,
        newest_url: before.map(|_| target_url(id, range, None)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::checks::{CheckEntry, ProbeEntry};
    use crate::store::codes::Trigger;
    use crate::store::schema::ProbeResultV1;

    fn event(
        time_ms: i64,
        subject: SubjectKind,
        from: SubjectState,
        to: SubjectState,
    ) -> EventEntry {
        EventEntry {
            time_ms,
            seq: 0,
            kind: EventKind::StateChange,
            target_id: Some(1),
            message: String::new(),
            subject: Some(subject),
            from_state: Some(from),
            to_state: Some(to),
            reason: None,
        }
    }

    fn run(started_ms: i64, outcome: ProbeOutcome, rtt: Option<u16>) -> RunEntry {
        (
            CheckEntry {
                started_ms,
                trigger: Trigger::Scheduled,
                finished_ms: started_ms + 10,
            },
            vec![ProbeEntry {
                started_ms,
                kind: SubjectKind::Ping,
                row: ProbeResultV1 {
                    outcome: outcome.code(),
                    failure: None,
                    detail: None,
                    rtt_ms: rtt,
                    tls_handshake_ms: None,
                    ping_rtts_ms: vec![],
                    cert_valid: None,
                    http_status: None,
                },
            }],
        )
    }

    #[test]
    fn range_parsing_defaults_to_24h() {
        assert_eq!(Range::parse(Some("7d")), Range::Week);
        assert_eq!(Range::parse(Some("1y")), Range::Year);
        assert_eq!(Range::parse(Some("bogus")), Range::Day);
        assert_eq!(Range::parse(None), Range::Day);
        for r in Range::ALL {
            assert_eq!(Range::parse(Some(r.slug())), r);
        }
    }

    #[test]
    fn changes_are_grouped_per_subject_oldest_first() {
        use SubjectState::*;
        let events = vec![
            event(30, SubjectKind::Ping, Degraded, Offline),
            event(20, SubjectKind::Ssh, Online, Degraded),
            event(10, SubjectKind::Ping, Online, Degraded),
        ];
        let map = changes_by_subject(&events);
        assert_eq!(map[&SubjectKind::Ping].len(), 2);
        assert_eq!(map[&SubjectKind::Ping][0].at_ms, 10);
        assert_eq!(map[&SubjectKind::Ssh].len(), 1);
        assert_eq!(
            latest_state_of(&events, SubjectKind::Ping),
            Some(Offline),
            "newest-first input: the first match is the latest"
        );
        assert_eq!(latest_state_of(&events, SubjectKind::Https), None);
    }

    #[test]
    fn ping_points_are_oldest_first_with_losses() {
        let runs = vec![
            run(3000, ProbeOutcome::Success, Some(9)),
            run(2000, ProbeOutcome::Failure, None),
            run(1000, ProbeOutcome::Success, Some(4)),
        ];
        assert_eq!(
            ping_points(&runs),
            vec![(1000, Some(4)), (2000, None), (3000, Some(9))]
        );
        assert!(rtt_summary(&ping_points(&runs)).contains("1 lost"));
    }
}
