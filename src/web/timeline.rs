//! The status timeline: state intervals per subject, drawn as a server-side SVG.
//!
//! # How the intervals are built
//!
//! The database does not store "state over time"; it stores *state changes* (events
//! with `from_state` / `to_state`). To draw the range `[start, end]` we need to know:
//!
//! 1. **the state at `start`**, and
//! 2. every change inside `[start, end]`.
//!
//! The state at `start` is, in order of preference:
//! - the `to_state` of the newest change *before* the range (`before_range`);
//! - else the `from_state` of the first change inside the range (nothing earlier
//!   happened, so the subject was in that state before);
//! - else the subject's current state, if it has been in it since before `start`;
//! - else `Unchecked` (a subject younger than the range has no data before its
//!   first state, so the left part of the bar is grey).
//!
//! Then we walk the changes in time order, keeping a cursor: each change closes the
//! interval `[cursor, change.at)` in the current state and opens the next one. The
//! last interval runs to `end`. Zero-length intervals are dropped and neighbours in
//! the same state are merged, so the output is minimal. This is [`build_intervals`],
//! a pure function with no I/O, which is why it is unit-tested directly.

use std::fmt::Write;

use super::labels::{state_class, state_label};
use super::timefmt::TimeFmt;
use crate::store::codes::SubjectState;

/// One state change of a subject, as read from a state-change event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateChange {
    pub at_ms: i64,
    pub from: SubjectState,
    pub to: SubjectState,
}

/// The subject was in `state` from `start_ms` (inclusive) to `end_ms` (exclusive).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interval {
    pub start_ms: i64,
    pub end_ms: i64,
    pub state: SubjectState,
}

/// Build the state intervals covering `[start, end]` (see the module docs).
///
/// - `before_range`: `to_state` of the newest change at or before `start`.
/// - `changes`: changes of this subject, **oldest first**. Ones outside
///   `[start, end]` are ignored. A change exactly at `start` counts as inside (the
///   lookback for `before_range` only covers events strictly before `start`).
/// - `current`: the subject's stored `(state, state_since_ms)`.
pub fn build_intervals(
    start: i64,
    end: i64,
    before_range: Option<SubjectState>,
    changes: &[StateChange],
    current: Option<(SubjectState, i64)>,
) -> Vec<Interval> {
    if end <= start {
        return Vec::new();
    }
    let inside: Vec<StateChange> = changes
        .iter()
        .copied()
        .filter(|c| c.at_ms >= start && c.at_ms <= end)
        .collect();

    // The synthetic change is for the "current state only" case below.
    let synthetic;
    let (initial, changes): (SubjectState, &[StateChange]) = match (before_range, inside.first()) {
        (Some(state), _) => (state, &inside),
        (None, Some(first)) => (first.from, &inside),
        (None, None) => match current {
            Some((state, since)) if since > start && since <= end => {
                synthetic = [StateChange {
                    at_ms: since,
                    from: SubjectState::Unchecked,
                    to: state,
                }];
                (SubjectState::Unchecked, &synthetic)
            }
            Some((state, _)) => (state, &[]),
            None => (SubjectState::Unchecked, &[]),
        },
    };

    let mut out: Vec<Interval> = Vec::new();
    let mut push = |s: i64, e: i64, state: SubjectState| {
        if e <= s {
            return;
        }
        match out.last_mut() {
            Some(last) if last.state == state => last.end_ms = e,
            _ => out.push(Interval {
                start_ms: s,
                end_ms: e,
                state,
            }),
        }
    };
    let (mut cursor, mut state) = (start, initial);
    for change in changes {
        push(cursor, change.at_ms, state);
        cursor = change.at_ms;
        state = change.to;
    }
    push(cursor, end, state);
    out
}

/// Share of the range spent in each state, as `(state, percent)`, largest first.
pub fn summarize(intervals: &[Interval]) -> Vec<(SubjectState, f64)> {
    let total: i64 = intervals.iter().map(|i| i.end_ms - i.start_ms).sum();
    if total <= 0 {
        return Vec::new();
    }
    let mut sums: Vec<(SubjectState, i64)> = Vec::new();
    for i in intervals {
        let len = i.end_ms - i.start_ms;
        match sums.iter_mut().find(|(s, _)| *s == i.state) {
            Some((_, sum)) => *sum += len,
            None => sums.push((i.state, len)),
        }
    }
    sums.sort_by_key(|(_, len)| std::cmp::Reverse(*len));
    sums.into_iter()
        .map(|(state, len)| (state, len as f64 * 100.0 / total as f64))
        .collect()
}

// ------------------------------------------------------------------ drawing

const WIDTH: f64 = 720.0;
const LABEL_W: f64 = 52.0;
const PLOT_L: f64 = LABEL_W + 8.0;
const PLOT_R: f64 = WIDTH - 10.0;
const ROW_H: f64 = 22.0;
const ROW_GAP: f64 = 10.0;
const TOP: f64 = 4.0;
const TICKS: i64 = 4;

/// One labelled bar of the timeline.
pub struct TimelineRow {
    /// A fixed label (the service name), so it never needs escaping in the SVG.
    pub label: &'static str,
    pub intervals: Vec<Interval>,
}

/// Draw the rows as one SVG. Colours come from CSS classes (`st-online`, ...) in
/// `assets/dashboard.css`; every bar also has a `<title>` with the state and times,
/// and the SVG has an accessible name. The page adds the legend and text summary.
///
/// The SVG is inserted into the page unescaped, so every piece of text in it must be
/// safe by construction: row labels are `&'static str`, state names are fixed
/// strings and times are digits and punctuation formatted by [`TimeFmt`]. Never add
/// user-supplied text (such as a target name) here without XML-escaping it.
pub fn render_svg(rows: &[TimelineRow], start: i64, end: i64, fmt: &TimeFmt) -> String {
    let span = (end - start).max(1);
    let plot_w = PLOT_R - PLOT_L;
    let x_of = |ms: i64| PLOT_L + plot_w * (ms - start) as f64 / span as f64;
    let rows_h = rows.len() as f64 * (ROW_H + ROW_GAP);
    let axis_y = TOP + rows_h;
    let height = axis_y + 22.0;

    let mut svg = String::new();
    let _ = write!(
        svg,
        "<svg class=\"timeline\" viewBox=\"0 0 {WIDTH} {height}\" role=\"img\" \
         aria-label=\"Status timeline from {} to {}\">",
        fmt.minute(start),
        fmt.minute(end)
    );
    for (n, row) in rows.iter().enumerate() {
        let y = TOP + n as f64 * (ROW_H + ROW_GAP);
        let _ = write!(
            svg,
            "<text class=\"chart-label\" x=\"0\" y=\"{:.1}\">{}</text>",
            y + ROW_H * 0.7,
            row.label
        );
        for i in &row.intervals {
            let x = x_of(i.start_ms);
            let w = (x_of(i.end_ms) - x).max(1.0);
            let _ = write!(
                svg,
                "<rect class=\"bar {}\" x=\"{x:.1}\" y=\"{y:.1}\" width=\"{w:.1}\" \
                 height=\"{ROW_H}\"><title>{}: {} to {}</title></rect>",
                state_class(i.state),
                state_label(i.state),
                fmt.minute(i.start_ms),
                fmt.minute(i.end_ms)
            );
        }
    }
    // Axis: a baseline and evenly spaced time labels.
    let _ = write!(
        svg,
        "<line class=\"axis\" x1=\"{PLOT_L}\" y1=\"{axis_y:.1}\" x2=\"{PLOT_R}\" y2=\"{axis_y:.1}\"/>"
    );
    for t in 0..=TICKS {
        let ms = start + span * t / TICKS;
        let anchor = match t {
            0 => "start",
            TICKS => "end",
            _ => "middle",
        };
        let _ = write!(
            svg,
            "<text class=\"chart-tick\" text-anchor=\"{anchor}\" x=\"{:.1}\" y=\"{:.1}\">{}</text>",
            x_of(ms),
            axis_y + 16.0,
            fmt.axis(ms, span)
        );
    }
    svg.push_str("</svg>");
    svg
}

#[cfg(test)]
mod tests {
    use super::SubjectState::{Degraded, Offline, Online, Unchecked};
    use super::*;
    use jiff::tz::TimeZone;

    fn ch(at_ms: i64, from: SubjectState, to: SubjectState) -> StateChange {
        StateChange { at_ms, from, to }
    }

    fn iv(start_ms: i64, end_ms: i64, state: SubjectState) -> Interval {
        Interval {
            start_ms,
            end_ms,
            state,
        }
    }

    #[test]
    fn state_at_range_start_comes_from_the_event_before_it() {
        let got = build_intervals(
            100,
            200,
            Some(Offline),
            &[ch(150, Offline, Online)],
            Some((Online, 150)),
        );
        assert_eq!(got, vec![iv(100, 150, Offline), iv(150, 200, Online)]);
    }

    #[test]
    fn several_changes_inside_the_range() {
        let got = build_intervals(
            0,
            100,
            Some(Online),
            &[
                ch(10, Online, Degraded),
                ch(30, Degraded, Offline),
                ch(60, Offline, Online),
            ],
            Some((Online, 60)),
        );
        assert_eq!(
            got,
            vec![
                iv(0, 10, Online),
                iv(10, 30, Degraded),
                iv(30, 60, Offline),
                iv(60, 100, Online)
            ]
        );
    }

    #[test]
    fn without_an_earlier_event_the_first_change_tells_the_start_state() {
        let got = build_intervals(0, 100, None, &[ch(40, Unchecked, Online)], None);
        assert_eq!(got, vec![iv(0, 40, Unchecked), iv(40, 100, Online)]);
    }

    #[test]
    fn a_change_exactly_at_the_range_start_is_not_lost() {
        // The lookback for the state before the range only covers events strictly
        // before `start`, so this change must be counted as inside.
        let got = build_intervals(
            100,
            200,
            None,
            &[ch(100, Offline, Online), ch(150, Online, Degraded)],
            Some((Degraded, 150)),
        );
        assert_eq!(got, vec![iv(100, 150, Online), iv(150, 200, Degraded)]);
        // Also with a known earlier state: the zero-length first interval is dropped.
        let got = build_intervals(
            100,
            200,
            Some(Offline),
            &[ch(100, Offline, Online)],
            Some((Online, 100)),
        );
        assert_eq!(got, vec![iv(100, 200, Online)]);
    }

    #[test]
    fn empty_range_with_no_events_uses_the_current_state() {
        let got = build_intervals(0, 100, None, &[], Some((Online, -500)));
        assert_eq!(got, vec![iv(0, 100, Online)]);
    }

    #[test]
    fn young_subject_without_events_is_unchecked_until_it_got_its_state() {
        let got = build_intervals(0, 100, None, &[], Some((Online, 70)));
        assert_eq!(got, vec![iv(0, 70, Unchecked), iv(70, 100, Online)]);
    }

    #[test]
    fn no_information_at_all_is_one_unchecked_interval() {
        assert_eq!(
            build_intervals(0, 100, None, &[], None),
            vec![iv(0, 100, Unchecked)]
        );
    }

    #[test]
    fn degenerate_range_is_empty() {
        assert!(build_intervals(100, 100, Some(Online), &[], None).is_empty());
        assert!(build_intervals(200, 100, Some(Online), &[], None).is_empty());
    }

    #[test]
    fn changes_outside_the_range_are_ignored_and_same_state_neighbours_merge() {
        let got = build_intervals(
            100,
            200,
            Some(Online),
            &[
                ch(50, Offline, Online),
                ch(120, Online, Online),
                ch(300, Online, Offline),
            ],
            None,
        );
        assert_eq!(got, vec![iv(100, 200, Online)]);
    }

    #[test]
    fn summary_adds_up_to_100_percent() {
        let s = summarize(&[iv(0, 75, Online), iv(75, 100, Offline)]);
        assert_eq!(s[0].0, Online);
        assert!((s[0].1 - 75.0).abs() < 1e-9);
        assert!((s[1].1 - 25.0).abs() < 1e-9);
        assert!(summarize(&[]).is_empty());
    }

    #[test]
    fn svg_has_one_bar_per_interval_and_text_alternatives() {
        let fmt = TimeFmt::new(TimeZone::UTC);
        let rows = [TimelineRow {
            label: "ping",
            intervals: vec![iv(0, 50, Online), iv(50, 100, Offline)],
        }];
        let svg = render_svg(&rows, 0, 100, &fmt);
        assert_eq!(svg.matches("<rect").count(), 2);
        assert!(svg.contains("st-offline"));
        assert!(svg.contains("<title>Offline:"));
        assert!(svg.contains("role=\"img\""));
        assert!(svg.contains(">ping</text>"));
        assert!(!svg.contains("style="));
    }
}
