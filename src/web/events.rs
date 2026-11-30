//! The events page (`/events`): the event log, newest first, filtered by target
//! and by type, with cursor pagination.
//!
//! # Cursor pagination
//!
//! Events are keyed by `(time_ms, seq)`; `seq` separates events of the same
//! millisecond. The "Older" link carries `before=<time_ms>.<seq>` of the last event
//! shown, and the next page contains only events strictly older than that key.
//! A key (not an offset) keeps pages stable while new events are appended.
//!
//! The store can filter by time and (with a scan) by target, but not by type, so
//! the type filter is applied here. To still fill a page when most events are of
//! other types, events are read in batches of `BATCH` and filtered until
//! `PAGE_SIZE + 1` matches are found (the extra one only tells us that an older
//! page exists). The scan stops after `MAX_BATCHES` batches; if it ran out of
//! budget the page may be short, and the "Older" link continues from where the
//! scan stopped, so nothing is skipped.
//!
//! The store's time filter is inclusive and ignores `seq`, so each read asks for
//! `SAME_MS_SLACK` extra rows to be able to step over events of the cursor's own
//! millisecond that were already shown.
//!
//! Known limit: if more than `SAME_MS_SLACK` events share the cursor's own
//! millisecond, the read returns only rows already shown, nothing moves forward
//! and the page ends with an "Older" link to the same position. Events are written
//! one at a time by one process, so a burst that large in a single millisecond is
//! not expected; the SOW's volumes are a few events per check.

use std::collections::HashMap;

use askama::Template;
use axum::Extension;
use axum::extract::{Query, State};
use axum::response::Response;
use serde::Deserialize;

use super::SharedState;
use super::labels::{EVENT_KINDS, event_kind_label, state_class, state_label};
use super::pages::{Layout, render, store_error};
use super::session::Session;
use super::timefmt::TimeFmt;
use crate::store::codes::{EventKind, FailureReason};
use crate::store::events::EventEntry;
use crate::store::targets::Target;
use crate::store::{Store, StoreError};

pub const PAGE_SIZE: usize = 50;
const BATCH: usize = 200;
const MAX_BATCHES: usize = 10;
const SAME_MS_SLACK: usize = 64;

/// Position in the event log: `(time_ms, seq)`.
pub type Cursor = (i64, u32);

/// Parse `before=<time_ms>.<seq>`.
pub fn parse_cursor(text: &str) -> Option<Cursor> {
    let (t, s) = text.split_once('.')?;
    Some((t.parse().ok()?, s.parse().ok()?))
}

pub fn format_cursor((t, s): Cursor) -> String {
    format!("{t}.{s}")
}

#[derive(Debug, Default, Clone)]
pub struct Filter {
    pub target: Option<u32>,
    pub kind: Option<EventKind>,
}

/// One page of events plus the cursor of the next (older) page, if any.
pub struct EventPage {
    pub events: Vec<EventEntry>,
    pub next: Option<Cursor>,
}

/// One bounded read: events strictly older than `cursor`, newest first, at most
/// `n`, and whether the log has nothing older than what was returned.
///
/// The read asks for `n + SAME_MS_SLACK` rows, so it can return more than `n` after
/// filtering. The surplus is cut off by `take(n)`; then the log is NOT exhausted
/// even if the store returned fewer rows than it was asked for, and the caller's
/// cursor (the last row returned) points right before the first cut-off row.
async fn read_batch(
    store: &Store,
    target: Option<u32>,
    cursor: Option<Cursor>,
    n: usize,
) -> Result<(Vec<EventEntry>, bool), StoreError> {
    let to = cursor.map_or(i64::MAX, |c| c.0);
    let want = n + SAME_MS_SLACK;
    let raw = match target {
        Some(id) => store.events_for_target(id, 0, to, want).await?,
        None => store.events_between(0, to, want).await?,
    };
    let store_done = raw.len() < want;
    let mut fresh = raw
        .into_iter()
        .filter(|e| cursor.is_none_or(|c| (e.time_ms, e.seq) < c));
    let events: Vec<EventEntry> = fresh.by_ref().take(n).collect();
    // Rows left over after `take` are still unread.
    let cut_off = fresh.next().is_some();
    Ok((events, store_done && !cut_off))
}

/// Read one page of the event log (see the module docs for the algorithm).
pub async fn read_page(
    store: &Store,
    filter: &Filter,
    before: Option<Cursor>,
) -> Result<EventPage, StoreError> {
    let mut events: Vec<EventEntry> = Vec::new();
    let mut cursor = before;
    let mut exhausted = false;
    'scan: for _ in 0..MAX_BATCHES {
        let (batch, done) = read_batch(store, filter.target, cursor, BATCH).await?;
        exhausted = done;
        for e in batch {
            cursor = Some((e.time_ms, e.seq));
            if filter.kind.is_none_or(|k| k == e.kind) {
                events.push(e);
                if events.len() > PAGE_SIZE {
                    break 'scan;
                }
            }
        }
        if exhausted {
            break;
        }
    }
    if events.len() > PAGE_SIZE {
        events.truncate(PAGE_SIZE);
        let next = events.last().map(|e| (e.time_ms, e.seq));
        return Ok(EventPage { events, next });
    }
    // Fewer than a full page: either the log is exhausted, or the scan budget ran
    // out and the next page continues after the last event looked at.
    let next = if exhausted { None } else { cursor };
    Ok(EventPage { events, next })
}

// ---------------------------------------------------------------- view models

pub struct TargetRef {
    pub id: u32,
    pub name: String,
    /// The target still exists (so the name can link to its page).
    pub known: bool,
}

pub struct ChangeView {
    pub subject: &'static str,
    pub from_text: &'static str,
    pub from_class: &'static str,
    pub to_text: &'static str,
    pub to_class: &'static str,
    pub reason: Option<&'static str>,
}

pub struct EventRow {
    pub time: String,
    pub kind: &'static str,
    pub target: Option<TargetRef>,
    pub change: Option<ChangeView>,
    pub message: String,
}

pub struct FilterOption {
    pub value: String,
    pub label: String,
    pub selected: bool,
}

fn event_row(e: &EventEntry, names: &HashMap<u32, String>, fmt: &TimeFmt) -> EventRow {
    let change = match (e.subject, e.from_state, e.to_state) {
        (Some(subject), Some(from), Some(to)) => Some(ChangeView {
            subject: subject.label(),
            from_text: state_label(from),
            from_class: state_class(from),
            to_text: state_label(to),
            to_class: state_class(to),
            reason: e.reason.map(FailureReason::label),
        }),
        _ => None,
    };
    EventRow {
        time: fmt.datetime(e.time_ms),
        kind: event_kind_label(e.kind),
        target: e.target_id.map(|id| match names.get(&id) {
            Some(name) => TargetRef {
                id,
                name: name.clone(),
                known: true,
            },
            None => TargetRef {
                id,
                name: format!("target #{id} (deleted)"),
                known: false,
            },
        }),
        change,
        message: e.message.clone(),
    }
}

/// The target `<select>` options: every existing target, plus one "deleted target
/// #N" entry when the filter names a target id that no longer exists.
fn target_options(targets: &[Target], selected: Option<u32>) -> Vec<FilterOption> {
    let mut options: Vec<FilterOption> = targets
        .iter()
        .map(|t| FilterOption {
            value: t.id.to_string(),
            label: t.row.name.clone(),
            selected: Some(t.id) == selected,
        })
        .collect();
    if let Some(id) = selected
        && !targets.iter().any(|t| t.id == id)
    {
        options.push(FilterOption {
            value: id.to_string(),
            label: format!("deleted target #{id}"),
            selected: true,
        });
    }
    options
}

#[derive(Template)]
#[template(path = "events.html")]
struct EventsTemplate {
    layout: Layout,
    zone: String,
    target_filter: String,
    kind_filter: String,
    target_options: Vec<FilterOption>,
    kind_options: Vec<FilterOption>,
    rows: Vec<EventRow>,
    older_url: Option<String>,
    newest_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct EventsQuery {
    target: Option<String>,
    kind: Option<String>,
    before: Option<String>,
}

/// `/events` with the given filters; `before` is added for the "older" link.
fn events_url(target: &str, kind: &str, before: Option<Cursor>) -> String {
    let mut params = Vec::new();
    if !target.is_empty() {
        params.push(format!("target={target}"));
    }
    if !kind.is_empty() {
        params.push(format!("kind={kind}"));
    }
    if let Some(c) = before {
        params.push(format!("before={}", format_cursor(c)));
    }
    if params.is_empty() {
        "/events".to_owned()
    } else {
        format!("/events?{}", params.join("&"))
    }
}

/// `GET /events?target=<id>&kind=<slug>&before=<time>.<seq>`
pub async fn page(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    Query(query): Query<EventsQuery>,
) -> Response {
    let fmt = TimeFmt::load(&state.store).await;
    let targets = match state.store.list_targets().await {
        Ok(t) => t,
        Err(e) => return store_error(&e),
    };
    // Unknown kinds and unparsable ids are ignored (shown as "all"), never an
    // error. Any numeric target id is accepted, also one that was deleted: its
    // events stay in the log, so the filter still has to work for it.
    let target = query.target.as_deref().and_then(|t| t.parse::<u32>().ok());
    let kind = query
        .kind
        .as_deref()
        .and_then(|k| EVENT_KINDS.iter().find(|(slug, _, _)| *slug == k));
    let before = query.before.as_deref().and_then(parse_cursor);

    let filter = Filter {
        target,
        kind: kind.map(|(_, _, k)| *k),
    };
    let page = match read_page(&state.store, &filter, before).await {
        Ok(p) => p,
        Err(e) => return store_error(&e),
    };

    // One map for the whole page: no per-event lookups.
    let names: HashMap<u32, String> = targets.iter().map(|t| (t.id, t.row.name.clone())).collect();
    let target_value = target.map(|t| t.to_string()).unwrap_or_default();
    let kind_value = kind
        .map(|(slug, _, _)| (*slug).to_owned())
        .unwrap_or_default();

    render(&EventsTemplate {
        layout: Layout::logged_in(&session, "events"),
        zone: fmt.zone_name(),
        target_options: target_options(&targets, target),
        kind_options: EVENT_KINDS
            .iter()
            .map(|(slug, label, _)| FilterOption {
                value: (*slug).to_owned(),
                label: (*label).to_owned(),
                selected: *slug == kind_value,
            })
            .collect(),
        rows: page
            .events
            .iter()
            .map(|e| event_row(e, &names, &fmt))
            .collect(),
        older_url: page
            .next
            .map(|c| events_url(&target_value, &kind_value, Some(c))),
        newest_url: before.map(|_| events_url(&target_value, &kind_value, None)),
        target_filter: target_value,
        kind_filter: kind_value,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trips_and_rejects_garbage() {
        assert_eq!(
            parse_cursor("1796047200000.3"),
            Some((1_796_047_200_000, 3))
        );
        assert_eq!(format_cursor((5, 0)), "5.0");
        for bad in ["", "5", "a.b", "5.", ".5", "5.-1", "5.6.7"] {
            assert_eq!(parse_cursor(bad), None, "{bad}");
        }
    }

    #[test]
    fn urls_keep_the_filters() {
        assert_eq!(events_url("", "", None), "/events");
        assert_eq!(
            events_url("2", "state_change", Some((10, 1))),
            "/events?target=2&kind=state_change&before=10.1"
        );
    }
}
