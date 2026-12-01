//! The target detail page (`/targets/{id}`): current states, a status timeline and
//! an RTT chart for a chosen range, and a paginated history of runs.
//!
//! The range selects what the timeline and the chart cover. The history is NOT
//! limited to the range: it always starts at the newest run, and its "Older" link
//! keeps going back past the start of the range, to the first run ever stored.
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
use axum::http::HeaderMap;
use axum::response::Response;
use serde::Deserialize;

use super::SharedState;
use super::chart::{self, Bucket};
use super::labels::{rtt_text, state_class, state_label, trigger_label};
use super::overview::{NOT_CHECKED, NOT_CHECKED_WHY, TargetCard, card, skipped_in_last_run};
use super::pages::{Layout, render, store_error, target_gone, target_not_found};
use super::session::Session;
use super::timefmt::TimeFmt;
use super::timeline::{self, StateChange, TimelineRow};
use crate::store::checks::RunEntry;
use crate::store::codes::{EventKind, FailureReason, ProbeOutcome, SubjectKind, SubjectState};
use crate::store::events::EventEntry;
use crate::store::overview::TargetOverview;
use crate::store::schema::SubjectV1;
use crate::store::{Store, StoreError};
use crate::time::now_ms;

/// Rows per history page.
pub const PAGE_SIZE: usize = 50;
/// Most points read for the RTT chart. A year of 5-minute checks is ~105 000 runs.
/// The chart read ([`Store::ping_series`]) keeps only two small fields per run
/// (about 2 MB for this many points), so a year at 5 minutes fits. Beyond it the
/// chart covers the newest `CHART_RUN_LIMIT` points and says so.
pub const CHART_RUN_LIMIT: usize = 120_000;
/// Most events read for the timeline of one range.
pub const TIMELINE_EVENT_LIMIT: usize = 2_000;
/// How many events before the range are looked at to find the state at its start.
///
/// This is a lookback scan: `events_for_target` walks the (global) event log
/// backwards from the range start and keeps the first `PRIOR_EVENT_LIMIT` events of
/// this target. The newest state change of each subject among them is its state at
/// the start. If a subject has no change in those events (it has been quiet for a
/// very long time), the timeline falls back to the first change in the range or to
/// the subject's current state, see `timeline::build_intervals`.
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
    // `seq` orders events of the same millisecond; it is only needed for sorting.
    let mut sorted: HashMap<SubjectKind, Vec<(i64, u32, StateChange)>> = HashMap::new();
    for e in events.iter().filter(|e| is_state_change(e)) {
        if let (Some(subject), Some(from), Some(to)) = (e.subject, e.from_state, e.to_state) {
            sorted.entry(subject).or_default().push((
                e.time_ms,
                e.seq,
                StateChange {
                    at_ms: e.time_ms,
                    from,
                    to,
                },
            ));
        }
    }
    sorted
        .into_iter()
        .map(|(subject, mut list)| {
            list.sort_by_key(|(time, seq, _)| (*time, *seq));
            (subject, list.into_iter().map(|(_, _, c)| c).collect())
        })
        .collect()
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

/// The timeline bars of one target: one row per service it has (or had) data for.
///
/// `capped` says the range's event read hit its limit, so `tl_start` was moved
/// forward to the oldest event read. Then "the state before the range" is not
/// looked up: the prior events belong to the original start, and a stale
/// `to_state` from there would be wrong for `tl_start`. Instead the first in-range
/// change gives the starting state (its `from_state`), and a subject without any
/// change in the window falls back to its current state, which is then also its
/// state at `tl_start`.
///
/// Limitation: a service that was disabled (its subject row is gone) keeps its last
/// known state until the end of the bar. The store keeps no "removed at" time and
/// finding the last probe of that service would take another scan.
fn timeline_rows(
    subjects: &[(SubjectKind, SubjectV1)],
    range_events: &[EventEntry],
    prior_events: &[EventEntry],
    capped: bool,
    tl_start: i64,
    now: i64,
) -> Vec<TimelineRow> {
    let changes = changes_by_subject(range_events);
    let mut rows = Vec::new();
    for kind in SUBJECT_ORDER {
        let stored = subjects.iter().find(|(k, _)| *k == kind);
        let before_range = if capped {
            None
        } else {
            latest_state_of(prior_events, kind)
        };
        let list = changes.get(&kind).map_or(&[][..], Vec::as_slice);
        if stored.is_none() && list.is_empty() && before_range.is_none() {
            continue; // a service this target never had
        }
        let current = stored.map(|(_, s)| (SubjectState::from_code(s.state), s.state_since_ms));
        rows.push(TimelineRow {
            label: kind.label(),
            intervals: timeline::build_intervals(tl_start, now, before_range, list, current),
        });
    }
    rows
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

/// The part of the target page that refreshes itself every 10 s (and after
/// "Check now"): current states, last/next check, the "paused" tag.
pub struct StateView {
    pub card: TargetCard,
    pub current: Vec<CurrentState>,
    /// Result of the last "Check now", shown once above the states.
    pub notice: Option<String>,
}

fn current_states(t: &TargetOverview, fmt: &TimeFmt) -> Vec<CurrentState> {
    t.subjects
        .iter()
        .map(|(kind, s)| {
            let state = SubjectState::from_code(s.state);
            let since = fmt.datetime(s.state_since_ms);
            if skipped_in_last_run(t, *kind) {
                // The stale state stays visible as text, but not as the headline.
                return CurrentState {
                    name: kind.label(),
                    text: NOT_CHECKED,
                    class: state_class(SubjectState::Unchecked),
                    since: format!("last state {} since {since}", state_label(state)),
                    reason: Some(NOT_CHECKED_WHY),
                };
            }
            CurrentState {
                name: kind.label(),
                text: state_label(state),
                class: state_class(state),
                since: format!("since {since}"),
                reason: s.last_reason.map(|c| FailureReason::from_code(c).label()),
            }
        })
        .collect()
}

/// Build the state block from one target read (shared by the page and the fragment).
async fn state_view(
    state: &SharedState,
    t: &TargetOverview,
    fmt: &TimeFmt,
    notice: Option<String>,
) -> StateView {
    let next_runs = state
        .scheduler
        .as_ref()
        .map(|s| s.next_runs().borrow().clone());
    StateView {
        current: current_states(t, fmt),
        card: card(t, next_runs.as_ref(), fmt),
        notice,
    }
}

#[derive(Template)]
#[template(path = "target_state.html")]
struct StateTemplate {
    state: StateView,
}

/// `GET /targets/{id}/fragments/state`: only the state block. One read
/// transaction for the target, plus the time zone and the scheduler's in-memory
/// next-run map; it does not touch the history, the timeline or the chart.
pub async fn state_fragment(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let htmx = super::auth::is_htmx(&headers);
    let Ok(id) = id.parse::<u32>() else {
        return target_gone(Layout::logged_in(&session, "overview"), htmx);
    };
    state_fragment_response(&state, &session, id, htmx, None).await
}

/// The state fragment for `id` (404 page if it does not exist), with an optional
/// notice. Also the answer to "Check now" on the target page.
pub async fn state_fragment_response(
    state: &SharedState,
    session: &Session,
    id: u32,
    htmx: bool,
    notice: Option<String>,
) -> Response {
    let t = match state.store.target_overview(id).await {
        Ok(Some(t)) => t,
        Ok(None) => return target_gone(Layout::logged_in(session, "overview"), htmx),
        Err(e) => return store_error(&e),
    };
    let fmt = TimeFmt::load(&state.store).await;
    render(&StateTemplate {
        state: state_view(state, &t, &fmt, notice).await,
    })
}

#[derive(Template)]
#[template(path = "target.html")]
struct TargetTemplate {
    layout: Layout,
    id: u32,
    name: String,
    host: String,
    state: StateView,
    zone: String,
    ranges: Vec<RangeLink>,
    range_label: &'static str,
    export_href: String,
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
    /// `(started_ms, rtt)`, oldest first, see `Store::ping_series`.
    chart_points: Vec<(i64, Option<u16>)>,
    page_runs: Vec<RunEntry>,
}

async fn load(
    store: &Store,
    id: u32,
    start: i64,
    now: i64,
    page_to: i64,
) -> Result<Loaded, StoreError> {
    let (subjects, range_events, prior_events, chart_points, page_runs) = tokio::try_join!(
        store.subjects(id),
        store.events_for_target(id, start, now, TIMELINE_EVENT_LIMIT),
        store.events_for_target(id, 0, start - 1, PRIOR_EVENT_LIMIT),
        store.ping_series(id, start, now, CHART_RUN_LIMIT),
        // The history is not limited to the range: it goes back to the first run.
        store.runs_between(id, i64::MIN, page_to, PAGE_SIZE + 1),
    )?;
    Ok(Loaded {
        subjects,
        range_events,
        prior_events,
        chart_points,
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
    let Ok(id) = id.parse::<u32>() else {
        return target_not_found(layout);
    };
    let overview = match state.store.target_overview(id).await {
        Ok(Some(t)) => t,
        Ok(None) => return target_not_found(layout),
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
    let capped = loaded.range_events.len() >= TIMELINE_EVENT_LIMIT;
    if capped && let Some(oldest) = loaded.range_events.last() {
        // The newest-first read hit its limit: older changes are missing, so the
        // timeline only starts at the oldest event we did get.
        tl_start = oldest.time_ms - 1;
        timeline_note = Some(format!(
            "This range has more than {TIMELINE_EVENT_LIMIT} events; the timeline starts at {}.",
            fmt.minute(tl_start)
        ));
    }
    let rows = timeline_rows(
        &loaded.subjects,
        &loaded.range_events,
        &loaded.prior_events,
        capped,
        tl_start,
        now,
    );
    let summaries: Vec<TimelineSummary> = rows
        .iter()
        .map(|row| TimelineSummary {
            label: row.label,
            parts: timeline::summarize(&row.intervals)
                .into_iter()
                .map(|(s, pct)| SummaryPart {
                    text: state_label(s),
                    class: state_class(s),
                    pct: format!("{pct:.1}%"),
                })
                .collect(),
        })
        .collect();
    let timeline_svg = timeline::render_svg(&rows, tl_start, now, &fmt);

    // ---- RTT chart
    let points = loaded.chart_points;
    let mut rtt_note = None;
    let mut chart_start = start;
    if points.len() >= CHART_RUN_LIMIT
        && let Some(&(oldest, _)) = points.first()
    {
        chart_start = oldest;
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

    let state_view = state_view(&state, &overview, &fmt, None).await;

    render(&TargetTemplate {
        layout,
        id,
        name: overview.target.row.name,
        host: overview.target.row.host,
        state: state_view,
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
    fn rtt_summary_counts_losses() {
        let points = [(1000, Some(4)), (2000, None), (3000, Some(9))];
        assert_eq!(
            rtt_summary(&points),
            "3 pings, 1 lost; RTT min 4 ms, avg 6 ms, max 9 ms"
        );
        assert_eq!(rtt_summary(&[(1, None)]), "1 pings, all lost");
    }

    #[test]
    fn changes_of_one_millisecond_are_ordered_by_seq() {
        use SubjectState::*;
        // Newest first, as the store returns them: same time, seq 1 is later.
        let mut later = event(10, SubjectKind::Ping, Degraded, Offline);
        later.seq = 1;
        let mut earlier = event(10, SubjectKind::Ping, Online, Degraded);
        earlier.seq = 0;
        for events in [
            vec![later.clone(), earlier.clone()],
            vec![earlier.clone(), later.clone()],
        ] {
            let list = &changes_by_subject(&events)[&SubjectKind::Ping];
            assert_eq!((list[0].from, list[1].to), (Online, Offline));
        }
    }

    fn stored(state: SubjectState, since_ms: i64) -> SubjectV1 {
        SubjectV1 {
            state: state.code(),
            state_since_ms: since_ms,
            retries_left: 0,
            last_reason: None,
            failing_since_ms: None,
        }
    }

    #[test]
    fn capped_timeline_uses_current_state_for_quiet_subjects() {
        use SubjectState::*;
        // Ssh went Offline long ago (before the window), ping flaps endlessly.
        // The window [1000, 5000] is what the capped read still covers.
        let mut range_events = Vec::new();
        for i in 0..TIMELINE_EVENT_LIMIT as i64 {
            let (from, to) = if i % 2 == 0 {
                (Online, Offline)
            } else {
                (Offline, Online)
            };
            range_events.push(event(5000 - i, SubjectKind::Ping, from, to));
        }
        let tl_start = range_events.last().unwrap().time_ms - 1;
        // The lookback (events before the ORIGINAL range start) says ssh was
        // Online then; that is stale for `tl_start`, ssh went Offline in between.
        let prior = vec![event(-50, SubjectKind::Ssh, Offline, Online)];
        let subjects = vec![
            (SubjectKind::Ping, stored(Online, 4999)),
            (SubjectKind::Ssh, stored(Offline, -10)),
        ];
        let rows = timeline_rows(&subjects, &range_events, &prior, true, tl_start, 6000);
        let ssh = rows.iter().find(|r| r.label == "ssh").unwrap();
        assert_eq!(ssh.intervals.len(), 1);
        assert_eq!(ssh.intervals[0].state, Offline, "{:?}", ssh.intervals);
        // Without the cap the stale lookback state would be used.
        let stale = timeline_rows(&subjects, &range_events, &prior, false, tl_start, 6000);
        let ssh = stale.iter().find(|r| r.label == "ssh").unwrap();
        assert_eq!(ssh.intervals[0].state, Online);
    }
}
