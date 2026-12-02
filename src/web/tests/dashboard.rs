//! Tests of the read-only dashboard pages (overview, target detail, events) against a
//! temporary store with seeded targets, runs and events. No scheduler is running:
//! the next-check column is covered by unit tests in `overview.rs`.

use std::collections::HashSet;

use super::*;
use crate::config::Secret;
use crate::notify::Notifier;
use crate::notify::config::{TelegramConfig, save_telegram};
use crate::store::checks::RunRecord;
use crate::store::codes::{
    EventKind, FailureReason, ProbeOutcome, SubjectKind, SubjectState, Trigger,
};
use crate::store::events::NewEvent;
use crate::store::schema::{ProbeResultV1, SubjectV1, TargetV1};
use crate::time::now_ms;

const MIN: i64 = 60_000;
/// 2026-11-30 14:00:00 UTC
const T0: i64 = 1_796_047_200_000;

pub(super) fn target_row(name: &str) -> TargetV1 {
    TargetV1 {
        name: name.into(),
        host: "192.0.2.1".into(),
        enabled: true,
        interval_secs: 3600,
        ssh_port: Some(22),
        https_port: None,
        https_sni: None,
        https_get: false,
        retry_delay_secs: None,
        retry_count: None,
        created_ms: 1,
    }
}

fn probe(outcome: ProbeOutcome, failure: Option<FailureReason>, rtt: Option<u16>) -> ProbeResultV1 {
    ProbeResultV1 {
        outcome: outcome.code(),
        failure: failure.map(FailureReason::code),
        detail: failure.map(|_| "connection refused".to_owned()),
        rtt_ms: rtt,
        tls_handshake_ms: None,
        ping_rtts_ms: vec![rtt],
        cert_valid: None,
        http_status: None,
    }
}

fn subject(state: SubjectState, since_ms: i64, reason: Option<FailureReason>) -> SubjectV1 {
    SubjectV1 {
        state: state.code(),
        state_since_ms: since_ms,
        retries_left: 0,
        last_reason: reason.map(FailureReason::code),
        failing_since_ms: reason.map(|_| since_ms),
    }
}

fn change(
    time_ms: i64,
    target: u32,
    subject: SubjectKind,
    from: SubjectState,
    to: SubjectState,
    reason: Option<FailureReason>,
    message: &str,
) -> NewEvent {
    NewEvent {
        time_ms,
        target_id: Some(target),
        kind: EventKind::StateChange,
        message: message.into(),
        subject: Some(subject),
        from_state: Some(from),
        to_state: Some(to),
        reason,
    }
}

/// One run of a target: ping succeeds with `rtt` (or is lost), ssh is refused.
fn run(target: u32, started_ms: i64, rtt: Option<u16>, with_subjects: bool) -> RunRecord {
    let ping = match rtt {
        Some(_) => probe(ProbeOutcome::Success, None, rtt),
        None => probe(ProbeOutcome::Failure, Some(FailureReason::Timeout), None),
    };
    RunRecord {
        target_id: target,
        started_ms,
        finished_ms: started_ms + 50,
        trigger: Trigger::Scheduled,
        probes: vec![
            (SubjectKind::Ping, ping),
            (
                SubjectKind::Ssh,
                probe(ProbeOutcome::Failure, Some(FailureReason::Refused), Some(1)),
            ),
        ],
        subjects: if with_subjects {
            vec![
                (SubjectKind::Ping, subject(SubjectState::Online, 1, None)),
                (
                    SubjectKind::Ssh,
                    subject(
                        SubjectState::Offline,
                        started_ms - 5 * MIN,
                        Some(FailureReason::Refused),
                    ),
                ),
            ]
        } else {
            vec![]
        },
        remove_subjects: vec![],
        events: vec![],
    }
}

/// "alpha": 120 runs, one per minute for the last two hours, one lost ping, ssh
/// refused, ssh Online -> Degraded -> Offline events. "beta": one healthy run.
/// Returns (alpha id, beta id).
async fn seed(store: &Store) -> (u32, u32) {
    let now = now_ms();
    let alpha = store.create_target(target_row("alpha")).await.unwrap().id;
    let beta = store.create_target(target_row("beta")).await.unwrap().id;
    for i in 0..120i64 {
        let rtt = if i == 7 {
            None
        } else {
            Some(5 + (i % 9) as u16)
        };
        store
            .save_run(run(alpha, now - (i + 1) * MIN, rtt, i == 0))
            .await
            .unwrap();
    }
    for ev in [
        change(
            now - 180 * MIN,
            alpha,
            SubjectKind::Ssh,
            SubjectState::Unchecked,
            SubjectState::Online,
            None,
            "ssh unchecked to online",
        ),
        change(
            now - 150 * MIN,
            alpha,
            SubjectKind::Ssh,
            SubjectState::Online,
            SubjectState::Degraded,
            Some(FailureReason::Refused),
            "ssh online to degraded",
        ),
        change(
            now - 145 * MIN,
            alpha,
            SubjectKind::Ssh,
            SubjectState::Degraded,
            SubjectState::Offline,
            Some(FailureReason::Refused),
            "ssh degraded to offline",
        ),
        NewEvent::plain(
            now - 140 * MIN,
            Some(alpha),
            EventKind::NotificationSent,
            "alert sent to telegram",
        ),
        NewEvent::plain(
            now - 120 * MIN,
            None,
            EventKind::ChannelDown,
            "telegram channel down",
        ),
        change(
            now - 5 * MIN,
            beta,
            SubjectKind::Ping,
            SubjectState::Unchecked,
            SubjectState::Online,
            None,
            "beta ping came online",
        ),
    ] {
        store.append_event(ev).await.unwrap();
    }
    let mut beta_run = run(beta, now - 5 * MIN, Some(3), true);
    beta_run.probes.truncate(1);
    beta_run.subjects = vec![(
        SubjectKind::Ping,
        subject(SubjectState::Online, now - 5 * MIN, None),
    )];
    store.save_run(beta_run).await.unwrap();
    (alpha, beta)
}

pub(super) async fn html(h: &Harness, cookie: &str, uri: &str) -> (StatusCode, String) {
    let resp = send(&h.app, get_with_cookie(uri, cookie)).await;
    let status = resp.status();
    (status, body_text(resp).await)
}

/// The URL in the `href` of the link whose text contains `label`. Askama escapes
/// `&` in attributes, so undo that.
fn link_to(html: &str, label: &str) -> Option<String> {
    let at = html.find(label)?;
    let start = html[..at].rfind("href=\"")? + "href=\"".len();
    let end = start + html[start..].find('"')?;
    Some(html[start..end].replace("&#38;", "&").replace("&amp;", "&"))
}

fn count(html: &str, needle: &str) -> usize {
    html.matches(needle).count()
}

// ------------------------------------------------------------------- overview

#[tokio::test]
async fn overview_shows_every_subject_state_as_text_and_class() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    seed(&h.store).await;
    let (status, page) = html(&h, &cookie, "/fragments/overview").await;
    assert_eq!(status, StatusCode::OK);
    for expected in [
        "alpha",
        "beta",
        "<strong>Online</strong>",
        "<strong>Offline</strong>",
        "st-offline",
        "st-online",
        "(refused)",
        "5 ms", // last ping of alpha
        "3 ms", // last ping of beta
        "Last check",
        "Next check",
        "Times are shown in UTC",
    ] {
        assert!(page.contains(expected), "missing {expected:?} in {page}");
    }
    // No scheduler in this harness: no next-run info, and no warning banner.
    assert!(!page.contains("Alerts cannot be delivered"));
    // Both cards link to their detail pages.
    assert_eq!(count(&page, "href=\"/targets/"), 2);
}

/// A run whose ping failed: ssh is recorded as skipped, its stored state (Online)
/// is unchanged.
fn run_with_ssh_skipped(target: u32, started_ms: i64) -> RunRecord {
    let mut r = run(target, started_ms, None, true);
    r.probes[1].1 = probe(ProbeOutcome::Skipped, None, None);
    r.subjects[1].1 = subject(SubjectState::Online, 1, None);
    r
}

#[tokio::test]
async fn services_skipped_by_a_failed_ping_show_as_not_checked() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let id = h.store.create_target(target_row("gamma")).await.unwrap().id;
    let now = now_ms();
    let card_uri = "/fragments/overview";
    let state_uri = format!("/targets/{id}/fragments/state");

    // Ping failed, ssh skipped: ssh is greyed out, not "Online".
    h.store
        .save_run(run_with_ssh_skipped(id, now - 2 * MIN))
        .await
        .unwrap();
    for uri in [card_uri, state_uri.as_str()] {
        let (_, page) = html(&h, &cookie, uri).await;
        assert!(
            page.contains("<strong>not checked</strong>"),
            "{uri}: {page}"
        );
        assert!(page.contains("(ping failed)"), "{uri}");
        // The badge itself is grey (the target page legend also has st-unchecked).
        assert!(page.contains("badge st-unchecked"), "{uri}");
        assert_eq!(count(&page, "<strong>Online</strong>"), 1, "{uri}"); // only ping
    }
    let (_, frag) = html(&h, &cookie, &state_uri).await;
    assert!(
        frag.contains(r#"title="last state Online since "#),
        "{frag}"
    );
    assert!(
        frag.contains(r#"<span class="visually-hidden">, last state Online since"#),
        "{frag}"
    );

    // Next run probes ssh again: the normal state badge is back.
    h.store
        .save_run(run(id, now - MIN, Some(4), true))
        .await
        .unwrap();
    for uri in [card_uri, state_uri.as_str()] {
        let (_, page) = html(&h, &cookie, uri).await;
        assert!(!page.contains("not checked"), "{uri}: {page}");
        assert!(page.contains("<strong>Offline</strong>"), "{uri}");
    }
}

#[tokio::test]
async fn overview_without_targets_says_so() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let (_, page) = html(&h, &cookie, "/fragments/overview").await;
    assert!(page.contains("No targets yet"));
}

#[tokio::test]
async fn overview_page_shell_polls_the_fragment() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let (_, page) = html(&h, &cookie, "/").await;
    assert!(page.contains("hx-get=\"/fragments/overview\""));
    assert!(page.contains("every 10s"));
}

#[tokio::test]
async fn both_failing_notifier_shows_the_warning_banner() {
    // The notifier's key differs from the one the Telegram settings were saved
    // with, so its config cannot be decrypted: the channel counts as failing, and
    // email is disabled, so no channel is left.
    let h = harness_build(false, None, super::super::ARGON2_SLOTS, |state| {
        state.notifier = Some(Notifier::new(state.store.clone(), Secret::new([9; 32])));
    });
    let (cookie, _) = session_for(&h);
    let cfg = TelegramConfig {
        enabled: true,
        bot_token: Some(Secret::new("123456:token".into())),
        chat_id: "42".into(),
        proxy_url: None,
    };
    save_telegram(&h.store, &Secret::new([7; 32]), &cfg)
        .await
        .unwrap();
    let (status, page) = html(&h, &cookie, "/fragments/overview").await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("role=\"alert\""), "{page}");
    assert!(page.contains("Alerts cannot be delivered"));
    assert!(!page.contains("123456:token"));
}

#[tokio::test]
async fn healthy_notifier_shows_no_banner() {
    let h = harness_build(false, None, super::super::ARGON2_SLOTS, |state| {
        state.notifier = Some(Notifier::new(state.store.clone(), Secret::new([9; 32])));
    });
    let (cookie, _) = session_for(&h);
    let (_, page) = html(&h, &cookie, "/fragments/overview").await;
    assert!(!page.contains("Alerts cannot be delivered"));
}

#[tokio::test]
async fn times_follow_the_display_time_zone_setting() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let id = h.store.create_target(target_row("tz")).await.unwrap().id;
    h.store.save_run(run(id, T0, Some(4), true)).await.unwrap();

    let (_, utc) = html(&h, &cookie, "/fragments/overview").await;
    assert!(utc.contains("2026-11-30 14:00:00"), "{utc}");
    assert!(utc.contains("Times are shown in UTC"));

    h.store
        .set_setting("display_tz", "Asia/Tokyo")
        .await
        .unwrap();
    let (_, tokyo) = html(&h, &cookie, "/fragments/overview").await;
    assert!(tokyo.contains("2026-11-30 23:00:00"), "{tokyo}");
    assert!(tokyo.contains("Times are shown in Asia/Tokyo"));
}

// -------------------------------------------------------------- target detail

#[tokio::test]
async fn target_detail_renders_timeline_and_chart_for_every_range() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let (alpha, _) = seed(&h.store).await;
    for (slug, label) in [
        ("24h", "24 hours"),
        ("7d", "7 days"),
        ("30d", "30 days"),
        ("1y", "1 year"),
    ] {
        let (status, page) = html(&h, &cookie, &format!("/targets/{alpha}?range={slug}")).await;
        assert_eq!(status, StatusCode::OK, "{slug}");
        assert!(page.contains("<svg class=\"timeline\""), "{slug}");
        assert!(page.contains("<svg class=\"rtt-chart\""), "{slug}");
        assert!(page.contains("class=\"rtt-line\""), "{slug}");
        assert!(
            page.contains("class=\"lost-mark\""),
            "{slug}: lost ping mark"
        );
        assert!(page.contains("<title>Offline:"), "{slug}");
        assert!(page.contains("<title>Degraded:"), "{slug}");
        assert!(page.contains("Showing the last"));
        assert!(page.contains(label));
        // Text alternatives: legend and per-subject percentages.
        assert!(page.contains("Unchecked / no data"));
        assert!(page.contains("class=\"st-offline pct\""), "{slug}");
        // The export link carries the selected range.
        assert!(page.contains(&format!("/targets/{alpha}/export.csv?range={slug}")));
    }
    // The range selector marks the active entry.
    let (_, week) = html(&h, &cookie, &format!("/targets/{alpha}?range=7d")).await;
    assert!(week.contains("class=\"range active\" aria-current=\"true\">7 days"));
    // Unknown range falls back to 24 hours.
    let (status, page) = html(&h, &cookie, &format!("/targets/{alpha}?range=bogus")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Showing the last 24 hours"));
}

#[tokio::test]
async fn target_without_data_still_renders() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let id = h.store.create_target(target_row("empty")).await.unwrap().id;
    let (status, page) = html(&h, &cookie, &format!("/targets/{id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("No ping results in this range"));
    assert!(page.contains("No checks yet"));
    assert!(page.contains("<svg class=\"timeline\""));
}

#[tokio::test]
async fn unknown_target_is_a_404_page() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    for uri in ["/targets/999", "/targets/abc", "/targets/-1"] {
        let (status, page) = html(&h, &cookie, uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert!(page.contains("Target not found"), "{uri}");
        // Still inside the logged-in layout.
        assert!(page.contains("href=\"/events\""), "{uri}");
    }
}

#[tokio::test]
async fn state_fragment_shows_states_and_last_and_next_check() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let (alpha, _) = seed(&h.store).await;
    let (status, frag) = html(&h, &cookie, &format!("/targets/{alpha}/fragments/state")).await;
    assert_eq!(status, StatusCode::OK);
    // A fragment, not a page; it has the states and the facts, not the history.
    assert!(!frag.contains("<html"));
    assert!(frag.contains("Current state") && frag.contains(r#"title="since "#));
    assert!(frag.contains("Last check") && frag.contains("Last RTT"));
    assert!(frag.contains("Next check"));
    assert!(!frag.contains("Check history"));
}

#[tokio::test]
async fn state_fragment_marks_a_paused_target() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let mut row = target_row("idle");
    row.enabled = false;
    let id = h.store.create_target(row).await.unwrap().id;
    let (_, frag) = html(&h, &cookie, &format!("/targets/{id}/fragments/state")).await;
    assert!(frag.contains("paused"));
    assert!(frag.contains("Not checked yet"));
}

#[tokio::test]
async fn target_page_polls_the_state_fragment_only() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let (alpha, _) = seed(&h.store).await;
    let (_, page) = html(&h, &cookie, &format!("/targets/{alpha}?range=7d")).await;
    assert!(page.contains(&format!("hx-get=\"/targets/{alpha}/fragments/state\"")));
    assert!(page.contains("every 10s"));
    assert_eq!(
        page.matches("hx-trigger").count(),
        1,
        "only the state polls"
    );
    // The initial render already contains the state block.
    assert!(page.contains("Current state") && page.contains("Next check"));
    assert!(page.contains(&format!(
        "hx-post=\"/targets/{alpha}/check-now?from=target\""
    )));
}

#[tokio::test]
async fn htmx_state_poll_of_a_deleted_target_redirects_to_the_overview() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let mut req = get_with_cookie("/targets/999/fragments/state", &cookie);
    req.headers_mut()
        .insert("hx-request", "true".parse().unwrap());
    let resp = send(&h.app, req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(header_str(&resp, "hx-redirect"), "/");
    // A plain request gets no such header.
    let resp = send(
        &h.app,
        get_with_cookie("/targets/999/fragments/state", &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert!(resp.headers().get("hx-redirect").is_none());
}

#[tokio::test]
async fn state_fragment_of_an_unknown_target_is_404() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    for uri in [
        "/targets/999/fragments/state",
        "/targets/abc/fragments/state",
    ] {
        let (status, _) = html(&h, &cookie, uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }
}

#[tokio::test]
async fn history_cursor_pages_are_complete_disjoint_and_stable() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let (alpha, _) = seed(&h.store).await;
    let row = "<td class=\"nowrap\">";
    let times = |page: &str| -> Vec<String> {
        page.split(row)
            .skip(1)
            .map(|c| c[..c.find('<').unwrap()].to_owned())
            .collect()
    };

    let (_, first) = html(&h, &cookie, &format!("/targets/{alpha}?range=24h")).await;
    assert_eq!(count(&first, row), 50);
    assert!(
        link_to(&first, "Newest").is_none(),
        "the first page has no way back"
    );
    let second_url = link_to(&first, "Older checks").expect("older link on page 1");
    assert!(second_url.contains("before="), "{second_url}");
    assert!(second_url.contains("range=24h"));

    // A new run arriving now must not shift the second page (a cursor is a time,
    // not an offset).
    let (_, second_before) = html(&h, &cookie, &second_url).await;
    h.store
        .save_run(run(alpha, now_ms(), Some(2), false))
        .await
        .unwrap();
    let (_, second) = html(&h, &cookie, &second_url).await;
    assert_eq!(times(&second), times(&second_before));
    assert_eq!(count(&second, row), 50);
    assert!(link_to(&second, "Newest").is_some());

    let third_url = link_to(&second, "Older checks").expect("older link on page 2");
    let (_, third) = html(&h, &cookie, &third_url).await;
    assert_eq!(count(&third, row), 20);
    assert!(link_to(&third, "Older checks").is_none(), "last page");

    let mut all: Vec<String> = [&first, &second, &third]
        .into_iter()
        .flat_map(|p| times(p))
        .collect();
    assert_eq!(all.len(), 120);
    assert_eq!(all.iter().collect::<HashSet<_>>().len(), 120, "no repeats");
    // Newest first within and across pages.
    let sorted = {
        let mut s = all.clone();
        s.sort_by(|a, b| b.cmp(a));
        s
    };
    assert_eq!(all, sorted);
    all.clear();

    // Probe details are shown: outcome, failure reason, detail and RTT.
    assert!(first.contains("failure: refused"));
    assert!(first.contains("connection refused"));
    assert!(first.contains("success"));
}

// --------------------------------------------------------------------- events

fn event_cards(page: &str) -> usize {
    count(page, "<li class=\"card event\">")
}

#[tokio::test]
async fn events_page_lists_newest_first_with_structured_fields() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let (alpha, _) = seed(&h.store).await;
    let (status, page) = html(&h, &cookie, "/events").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(event_cards(&page), 6);
    // Newest first: beta's event (5 min ago) before the ssh offline event.
    let pos = |needle: &str| page.find(needle).unwrap_or_else(|| panic!("{needle}"));
    assert!(pos("beta ping came online") < pos("ssh degraded to offline"));
    assert!(pos("ssh degraded to offline") < pos("ssh online to degraded"));
    // Structured state change: subject, from -> to, reason.
    assert!(page.contains("<strong>ssh</strong>"));
    assert!(page.contains("(refused)"));
    assert!(page.contains("st-degraded"));
    assert!(page.contains(&format!("href=\"/targets/{alpha}\"")));
    // Every kind appears with its label.
    for label in ["State changes", "Notifications sent", "Channel outages"] {
        assert!(page.contains(label), "{label}");
    }
}

#[tokio::test]
async fn events_filters_by_target_and_type() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let (alpha, beta) = seed(&h.store).await;

    let (_, by_beta) = html(&h, &cookie, &format!("/events?target={beta}")).await;
    assert_eq!(event_cards(&by_beta), 1);
    assert!(by_beta.contains("beta ping came online"));
    assert!(!by_beta.contains("ssh degraded to offline"));
    assert!(by_beta.contains(&format!("<option value=\"{beta}\" selected>")));

    let (_, by_alpha) = html(&h, &cookie, &format!("/events?target={alpha}")).await;
    assert_eq!(event_cards(&by_alpha), 4);
    assert!(!by_alpha.contains("telegram channel down"), "global event");

    let (_, by_kind) = html(&h, &cookie, "/events?kind=channel_down").await;
    assert_eq!(event_cards(&by_kind), 1);
    assert!(by_kind.contains("telegram channel down"));
    assert!(by_kind.contains("<option value=\"channel_down\" selected>"));

    let (_, both) = html(
        &h,
        &cookie,
        &format!("/events?target={alpha}&kind=notification_sent"),
    )
    .await;
    assert_eq!(event_cards(&both), 1);
    assert!(both.contains("alert sent to telegram"));

    let (_, none) = html(
        &h,
        &cookie,
        &format!("/events?target={beta}&kind=channel_down"),
    )
    .await;
    assert_eq!(event_cards(&none), 0);
    assert!(none.contains("No events match"));

    // Garbage in the filters is ignored, not an error.
    let (status, all) = html(&h, &cookie, "/events?target=zzz&kind=bogus&before=nope").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(event_cards(&all), 6);
}

/// Page through `/events` with the given filter and return the number of events on
/// each page plus every message seen.
async fn walk_events(h: &Harness, cookie: &str, query: &str) -> (Vec<usize>, Vec<String>) {
    let mut url = format!("/events{query}");
    let (mut sizes, mut messages) = (Vec::new(), Vec::new());
    for _ in 0..20 {
        let (status, page) = html(h, cookie, &url).await;
        assert_eq!(status, StatusCode::OK);
        sizes.push(event_cards(&page));
        for part in page.split("<p class=\"message\">").skip(1) {
            messages.push(part[..part.find('<').unwrap()].to_owned());
        }
        match link_to(&page, "Older events") {
            Some(next) => url = next,
            None => return (sizes, messages),
        }
    }
    panic!("pagination did not end");
}

#[tokio::test]
async fn events_cursor_pagination_with_and_without_type_filter() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    // 130 events, alternating state changes (even) and sent notifications (odd).
    for i in 0..130i64 {
        let kind = if i % 2 == 0 {
            EventKind::StateChange
        } else {
            EventKind::NotificationSent
        };
        h.store
            .append_event(NewEvent::plain(
                T0 + i * 1000,
                None,
                kind,
                format!("event number {i}"),
            ))
            .await
            .unwrap();
    }
    let (sizes, messages) = walk_events(&h, &cookie, "").await;
    assert_eq!(sizes, vec![50, 50, 30]);
    assert_eq!(messages.len(), 130);
    assert_eq!(messages.iter().collect::<HashSet<_>>().len(), 130);
    assert_eq!(messages[0], "event number 129", "newest first");

    // The type filter is applied while scanning: pages stay full.
    let (sizes, messages) = walk_events(&h, &cookie, "?kind=state_change").await;
    assert_eq!(sizes, vec![50, 15]);
    assert_eq!(messages.len(), 65);
    assert!(messages.iter().all(|m| {
        m.trim_start_matches("event number ")
            .parse::<i64>()
            .unwrap()
            % 2
            == 0
    }));
}

#[tokio::test]
async fn events_in_the_same_millisecond_are_not_skipped_or_repeated_at_a_page_edge() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    for i in 0..60 {
        h.store
            .append_event(NewEvent::plain(
                T0,
                None,
                EventKind::TestMessage,
                format!("same ms {i}"),
            ))
            .await
            .unwrap();
    }
    let (sizes, messages) = walk_events(&h, &cookie, "").await;
    assert_eq!(sizes, vec![50, 10]);
    assert_eq!(messages.iter().collect::<HashSet<_>>().len(), 60);
}

#[tokio::test]
async fn events_of_a_deleted_target_are_still_listed() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let (alpha, _) = seed(&h.store).await;
    assert!(h.store.delete_target(alpha).await.unwrap());
    let (status, page) = html(&h, &cookie, "/events").await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains(&format!("target #{alpha} (deleted)")));
}

#[tokio::test]
async fn type_filter_reaches_every_match_in_a_long_log() {
    // 250 events, every 5th a channel outage: the filtered scan has to walk the
    // whole log to fill the page, and must not drop any match on the way.
    let h = harness();
    let (cookie, _) = session_for(&h);
    for i in 0..250i64 {
        let kind = if i % 5 == 0 {
            EventKind::ChannelDown
        } else {
            EventKind::NotificationSent
        };
        h.store
            .append_event(NewEvent::plain(
                T0 + i * 1000,
                None,
                kind,
                format!("event {i}"),
            ))
            .await
            .unwrap();
    }
    let (sizes, messages) = walk_events(&h, &cookie, "?kind=channel_down").await;
    assert_eq!(messages.len(), 50, "sizes {sizes:?}");
    assert_eq!(messages.iter().collect::<HashSet<_>>().len(), 50);
    assert_eq!(messages[0], "event 245");
    assert_eq!(messages[49], "event 0");
}

#[tokio::test]
async fn events_filter_accepts_a_deleted_target_id() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let (alpha, _) = seed(&h.store).await;
    assert!(h.store.delete_target(alpha).await.unwrap());
    let (status, page) = html(&h, &cookie, &format!("/events?target={alpha}")).await;
    assert_eq!(status, StatusCode::OK);
    // Only alpha's four events, not all six, and the filter says what it is.
    assert_eq!(event_cards(&page), 4);
    assert!(page.contains(&format!("deleted target #{alpha}")));
    assert!(page.contains(&format!("<option value=\"{alpha}\" selected>")));
    // A numeric id that never existed: nothing to show, still not "all".
    let (_, none) = html(&h, &cookie, "/events?target=4242").await;
    assert_eq!(event_cards(&none), 0);
    assert!(none.contains("deleted target #4242"));
}

#[tokio::test]
async fn markup_in_a_target_name_is_escaped_everywhere() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let evil = "</text><script>alert(1)</script>";
    let id = h.store.create_target(target_row(evil)).await.unwrap().id;
    h.store
        .save_run(run(id, now_ms() - MIN, Some(4), true))
        .await
        .unwrap();
    h.store
        .append_event(change(
            now_ms() - 30 * MIN,
            id,
            SubjectKind::Ping,
            SubjectState::Unchecked,
            SubjectState::Online,
            None,
            "came online",
        ))
        .await
        .unwrap();
    for uri in [
        "/fragments/overview".to_owned(),
        format!("/targets/{id}"),
        format!("/events?target={id}"),
        "/events".to_owned(),
    ] {
        let (status, page) = html(&h, &cookie, &uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert!(!page.contains("<script>alert"), "{uri}: {page}");
        assert!(!page.contains("</text><script"), "{uri}");
        assert!(page.contains("alert(1)"), "{uri}: name is shown, escaped");
    }
    // On the target page that covers the title, the h1 and every SVG.
    let (_, page) = html(&h, &cookie, &format!("/targets/{id}")).await;
    assert!(page.contains("<svg class=\"timeline\""));
    let title = page.split("<title>").nth(1).unwrap();
    assert!(!title[..title.find("</title>").unwrap()].contains('<'));
    let h1 = page.split("<h1>").nth(1).unwrap();
    assert!(!h1[..h1.find("</h1>").unwrap()].contains("<script"));
    // The events filter `<option>` carries the escaped name.
    let (_, events) = html(&h, &cookie, "/events").await;
    let option = events.split("<option value=\"1\"").nth(1).unwrap();
    assert!(!option[..option.find("</option>").unwrap()].contains('<'));
}

#[tokio::test]
async fn bad_before_and_range_values_never_give_a_server_error() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let (alpha, _) = seed(&h.store).await;
    for query in [
        "before=abc",
        "before=",
        "before=-1",
        "before=-9223372036854775808",
        "before=9223372036854775807",
        "before=99999999999999999999999",
        "before=1.5",
        "range=",
        "range=bogus",
        "range=1Y",
        "range=%00",
        "range=%FF",
        "range=24h&range=1y",
        "range=7d&before=0",
    ] {
        let (status, page) = html(&h, &cookie, &format!("/targets/{alpha}?{query}")).await;
        assert!(
            status == StatusCode::OK || status == StatusCode::BAD_REQUEST,
            "{query}: {status}"
        );
        assert!(!status.is_server_error(), "{query}: {page}");
    }
    // The same for the events cursor.
    for query in [
        "before=x.y",
        "before=-1.-1",
        "before=9223372036854775807.4294967295",
    ] {
        let (status, _) = html(&h, &cookie, &format!("/events?{query}")).await;
        assert_eq!(status, StatusCode::OK, "{query}");
    }
}

#[tokio::test]
async fn history_pages_back_past_the_start_of_the_range() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let now = now_ms();
    let id = h.store.create_target(target_row("old")).await.unwrap().id;
    // 3 runs inside the 24 h range, 60 runs 3 to 4 days ago (outside it).
    for i in 0..3 {
        h.store
            .save_run(run(id, now - (i + 1) * MIN, Some(5), i == 0))
            .await
            .unwrap();
    }
    for i in 0..60 {
        h.store
            .save_run(run(id, now - 3 * 24 * 60 * MIN - i * MIN, Some(5), false))
            .await
            .unwrap();
    }
    let (_, first) = html(&h, &cookie, &format!("/targets/{id}?range=24h")).await;
    assert_eq!(count(&first, "<tr>") - 1, 50, "a full page, not 3 rows");
    let older = link_to(&first, "Older checks").expect("older link past the range");
    let (_, second) = html(&h, &cookie, &older).await;
    assert_eq!(count(&second, "<tr>") - 1, 13);
}

#[tokio::test]
async fn ping_series_is_oldest_first_and_keeps_only_ping_probes() {
    let h = harness();
    let (alpha, beta) = seed(&h.store).await;
    let all = h.store.ping_series(alpha, 0, i64::MAX, 1000).await.unwrap();
    assert_eq!(all.len(), 120, "ssh probes are not included");
    assert!(all.windows(2).all(|w| w[0].0 < w[1].0), "oldest first");
    assert_eq!(all.iter().filter(|p| p.1.is_none()).count(), 1);
    // The limit keeps the newest points, still oldest first.
    let newest = h.store.ping_series(alpha, 0, i64::MAX, 5).await.unwrap();
    assert_eq!(newest, all[115..]);
    // Time bounds are inclusive; other targets are not mixed in.
    let (t0, t1) = (all[10].0, all[20].0);
    let part = h.store.ping_series(alpha, t0, t1, 1000).await.unwrap();
    assert_eq!(part, all[10..=20]);
    assert_eq!(
        h.store
            .ping_series(beta, 0, i64::MAX, 10)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        h.store
            .ping_series(alpha, 0, i64::MAX, 0)
            .await
            .unwrap()
            .is_empty()
    );
}

// ------------------------------------------------------------- auth and CSP

#[tokio::test]
async fn dashboard_pages_work_under_the_csp() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let (alpha, _) = seed(&h.store).await;
    for path in [
        "/".to_owned(),
        "/fragments/overview".to_owned(),
        format!("/targets/{alpha}?range=7d"),
        "/events".to_owned(),
    ] {
        let resp = send(&h.app, get_with_cookie(&path, &cookie)).await;
        let csp = header_str(&resp, "content-security-policy").to_owned();
        assert!(csp.contains("default-src 'self'"), "{path}");
        assert!(!csp.contains("unsafe-inline"), "{path}");
        let page = body_text(resp).await;
        // No inline styles, scripts or event handlers: the CSP would block them.
        assert!(!page.contains(" style="), "{path}: style attribute");
        assert_eq!(
            count(&page, "<script"),
            count(&page, "<script src=") + count(&page, "<script src ="),
            "{path}: inline script"
        );
        assert!(!page.contains("<style"), "{path}: style element");
        for handler in [" onclick=", " onload=", " onerror=", "javascript:"] {
            assert!(!page.contains(handler), "{path}: {handler}");
        }
    }
}
