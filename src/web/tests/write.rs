//! Tests of the pages that change data: add/edit/delete target, settings, check
//! now and the CSV download. Requests go through the real router with a real
//! session cookie and CSRF token; where a scheduler is needed, a real one runs
//! with fake probes (no network).

use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::probe::{CheckSpec, ProbeResult};
use crate::scheduler::queue::os_rng;
use crate::scheduler::{BoxFuture, Deps, LogSink, ProbeRunner, Scheduler, start};
use crate::store::codes::{EventKind, SubjectKind, Trigger};
use crate::test_seed::seed_run;
use crate::time::SystemClock;
use crate::time::now_ms;

/// Fake probes: the ping always succeeds.
struct OkProbes;

impl ProbeRunner for OkProbes {
    fn run(&self, _spec: CheckSpec) -> BoxFuture<Vec<ProbeResult>> {
        Box::pin(async {
            let mut ping = ProbeResult::success(SubjectKind::Ping, "fake");
            ping.rtt_ms = Some(1);
            vec![ping]
        })
    }
}

/// A harness whose app talks to a running scheduler (with fake probes). Keep the
/// returned `Scheduler` alive for the test's duration.
async fn with_scheduler() -> (Harness, Scheduler) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("pingwin.redb")).unwrap();
    let scheduler = start(Deps {
        store: store.clone(),
        clock: Arc::new(SystemClock),
        runner: Arc::new(OkProbes),
        sink: Arc::new(LogSink),
        rng: os_rng(),
    })
    .await
    .unwrap();
    let handle = scheduler.handle();
    let h = harness_over(dir, store, false, None, super::super::ARGON2_SLOTS, |s| {
        s.scheduler = Some(handle);
    });
    (h, scheduler)
}

/// A POST with the CSRF token as a form field, like the HTML forms send it.
pub(super) fn post(
    cookie: &str,
    token: &str,
    path: &str,
    fields: &[(&str, &str)],
) -> Request<Body> {
    let mut all = fields.to_vec();
    all.push(("csrf_token", token));
    form_post(path, cookie, &all)
}

/// A POST the way htmx sends it: token in the header, `HX-Request` set.
pub(super) fn htmx_post(cookie: &str, token: &str, path: &str) -> Request<Body> {
    let mut req = form_post(path, cookie, &[]);
    req.headers_mut()
        .insert("x-csrf-token", token.parse().unwrap());
    req.headers_mut()
        .insert("hx-request", "true".parse().unwrap());
    req
}

fn valid_fields<'a>(name: &'a str, host: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("name", name),
        ("host", host),
        ("enabled", "on"),
        ("interval_minutes", "30"),
        ("ssh_port", "22"),
        ("https_port", "443"),
    ]
}

pub(super) fn location(resp: &Response<Body>) -> String {
    header_str(resp, "location").to_owned()
}

async fn target_named(h: &Harness, name: &str) -> Option<crate::store::Target> {
    h.store.get_target_by_name(name).await.unwrap()
}

async fn wait_for_check(store: &Store, id: u32) -> crate::store::checks::CheckEntry {
    for _ in 0..200 {
        if let Some(c) = store.last_check(id).await.unwrap() {
            return c;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no check ran for target {id}");
}

// ------------------------------------------------------------------ add target

#[tokio::test]
async fn add_target_form_has_defaults_and_a_csrf_field() {
    let h = harness();
    let (cookie, token) = session_for(&h);
    let resp = send(&h.app, get_with_cookie("/targets/new", &cookie)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_text(resp).await;
    assert!(page.contains("Add target"));
    assert!(page.contains("name=\"interval_minutes\""));
    assert!(page.contains("value=\"60\""), "default interval is hourly");
    assert!(page.contains("value=\"22\"") && page.contains("value=\"443\""));
    assert_eq!(token_in_html(&page), token);
}

#[tokio::test]
async fn creating_a_target_saves_it_and_logs_an_event() {
    let h = harness();
    let (cookie, token) = session_for(&h);
    let mut fields = valid_fields(" web ", "192.0.2.7");
    fields.retain(|(k, _)| *k != "ssh_port");
    fields.extend([
        ("ssh_enabled", "on"),
        ("ssh_port", "2222"),
        ("https_enabled", "on"),
        ("https_sni", "web.example"),
        ("https_get", "on"),
        ("retry_delay_secs", "45"),
    ]);
    let resp = send(&h.app, post(&cookie, &token, "/targets/new", &fields)).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let t = target_named(&h, "web").await.expect("target was saved");
    assert_eq!(location(&resp), format!("/targets/{}", t.id));
    assert_eq!(t.row.host, "192.0.2.7");
    assert_eq!(t.row.interval_secs, 30 * 60);
    assert_eq!(t.row.ssh_port, Some(2222));
    assert_eq!(t.row.https_port, Some(443));
    assert_eq!(t.row.https_sni.as_deref(), Some("web.example"));
    assert!(t.row.https_get);
    assert_eq!(t.row.retry_delay_secs, Some(45));
    assert_eq!(t.row.retry_count, None);

    let events = h.store.events_between(0, i64::MAX, 10).await.unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.kind == EventKind::TargetChanged && e.target_id == Some(t.id)),
        "{events:?}"
    );
    // The page it redirects to exists.
    let (status, _) = super::dashboard::html(&h, &cookie, &location(&resp)).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn posts_without_the_csrf_token_change_nothing() {
    let h = harness();
    let (cookie, token) = session_for(&h);
    let fields = valid_fields("web", "192.0.2.7");
    // No token at all.
    let resp = send(&h.app, form_post("/targets/new", &cookie, &fields)).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // A wrong token.
    let resp = send(&h.app, post(&cookie, "wrong", "/targets/new", &fields)).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(target_named(&h, "web").await.is_none());

    // Same for edit, delete, settings and check-now of an existing target.
    let id = h
        .store
        .create_target(super::dashboard::target_row("keep"))
        .await
        .unwrap()
        .id;
    for path in [
        format!("/targets/{id}/edit"),
        format!("/targets/{id}/delete"),
        format!("/targets/{id}/check-now"),
        "/settings".to_owned(),
        "/check-all".to_owned(),
    ] {
        let resp = send(&h.app, form_post(&path, &cookie, &fields)).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{path}");
    }
    let kept = h.store.get_target(id).await.unwrap().unwrap();
    assert_eq!(kept.row.name, "keep");
    assert_eq!(kept.row.interval_secs, 3600);
    // And the right token works.
    let resp = send(&h.app, post(&cookie, &token, "/targets/new", &fields)).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn invalid_input_rerenders_the_form_with_messages_and_saves_nothing() {
    let h = harness();
    let (cookie, token) = session_for(&h);
    let fields = [
        ("name", ""),
        ("host", "not a host"),
        ("interval_minutes", "2"),
        ("ssh_enabled", "on"),
        ("ssh_port", "99999"),
        ("https_enabled", "on"),
        ("https_port", "0"),
        ("retry_count", "50"),
    ];
    let resp = send(&h.app, post(&cookie, &token, "/targets/new", &fields)).await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let page = body_text(resp).await;
    for msg in [
        "the name must not be empty",
        "enter an IP address or a host name",
        "the interval (minutes) must be between 5 and 10080",
        "the port must be between 1 and 65535",
        "the retry count must be between 0 and 10",
    ] {
        assert!(page.contains(msg), "missing {msg:?}");
    }
    // What was typed is kept.
    assert!(page.contains("value=\"not a host\""));
    assert!(page.contains("value=\"99999\""));
    assert!(h.store.list_targets().await.unwrap().is_empty());
}

#[tokio::test]
async fn markup_in_a_name_is_escaped_when_the_form_is_shown_again() {
    let h = harness();
    let (cookie, token) = session_for(&h);
    let fields = [("name", "<script>alert(1)</script>"), ("host", "")];
    let resp = send(&h.app, post(&cookie, &token, "/targets/new", &fields)).await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let page = body_text(resp).await;
    assert!(!page.contains("<script>alert(1)"));
}

#[tokio::test]
async fn a_duplicate_name_is_an_inline_error() {
    let h = harness();
    let (cookie, token) = session_for(&h);
    h.store
        .create_target(super::dashboard::target_row("Web"))
        .await
        .unwrap();
    let fields = valid_fields("web", "192.0.2.9");
    let resp = send(&h.app, post(&cookie, &token, "/targets/new", &fields)).await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body_text(resp).await.contains("already exists"));
    assert_eq!(h.store.list_targets().await.unwrap().len(), 1);
}

// ----------------------------------------------------------------- edit target

#[tokio::test]
async fn edit_form_is_filled_and_saving_changes_the_target() {
    let h = harness();
    let (cookie, token) = session_for(&h);
    let t = h
        .store
        .create_target(super::dashboard::target_row("web"))
        .await
        .unwrap();

    let (status, page) =
        super::dashboard::html(&h, &cookie, &format!("/targets/{}/edit", t.id)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("value=\"web\"") && page.contains("value=\"192.0.2.1\""));
    assert!(page.contains("value=\"60\""));

    // Unticked "enabled" pauses the target; ssh is switched off by leaving it out.
    let fields = [
        ("name", "web2"),
        ("host", "example.org"),
        ("interval_minutes", "15"),
    ];
    let path = format!("/targets/{}/edit", t.id);
    let resp = send(&h.app, post(&cookie, &token, &path, &fields)).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&resp), format!("/targets/{}", t.id));
    let saved = h.store.get_target(t.id).await.unwrap().unwrap();
    assert_eq!(saved.row.name, "web2");
    assert_eq!(saved.row.host, "example.org");
    assert_eq!(saved.row.interval_secs, 900);
    assert!(!saved.row.enabled);
    assert_eq!(saved.row.ssh_port, None);
    assert_eq!(
        saved.row.created_ms, t.row.created_ms,
        "creation time is kept"
    );

    // An invalid edit re-renders and changes nothing.
    let resp = send(
        &h.app,
        post(
            &cookie,
            &token,
            &path,
            &[
                ("name", "web2"),
                ("host", "x y"),
                ("interval_minutes", "15"),
            ],
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        h.store.get_target(t.id).await.unwrap().unwrap().row.host,
        "example.org"
    );

    // Renaming onto another target's name is refused.
    h.store
        .create_target(super::dashboard::target_row("other"))
        .await
        .unwrap();
    let resp = send(
        &h.app,
        post(
            &cookie,
            &token,
            &path,
            &[("name", "OTHER"), ("host", "h"), ("interval_minutes", "15")],
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn unknown_targets_give_404_pages() {
    let h = harness();
    let (cookie, token) = session_for(&h);
    for path in [
        "/targets/99/edit",
        "/targets/99/delete",
        "/targets/abc/edit",
        "/targets/99/export.csv",
    ] {
        let resp = send(&h.app, get_with_cookie(path, &cookie)).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{path}");
    }
    for path in ["/targets/99/edit", "/targets/99/delete"] {
        let resp = send(&h.app, post(&cookie, &token, path, &valid_fields("a", "h"))).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

// --------------------------------------------------------------- delete target

#[tokio::test]
async fn delete_asks_first_and_then_removes_the_history_too() {
    let h = harness();
    let (cookie, token) = session_for(&h);
    let t = h
        .store
        .create_target(super::dashboard::target_row("web"))
        .await
        .unwrap();
    let keep = h
        .store
        .create_target(super::dashboard::target_row("keep"))
        .await
        .unwrap();
    let now = now_ms();
    for i in 1..=3 {
        seed_run(&h.store, t.id, now - i * 60_000).await;
        seed_run(&h.store, keep.id, now - i * 60_000).await;
    }

    // The confirmation page changes nothing and names what is lost.
    let (status, page) =
        super::dashboard::html(&h, &cookie, &format!("/targets/{}/delete", t.id)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("web") && page.contains("all of its history"));
    assert!(page.contains(&format!("action=\"/targets/{}/delete\"", t.id)));
    assert!(h.store.get_target(t.id).await.unwrap().is_some());

    let resp = send(
        &h.app,
        post(&cookie, &token, &format!("/targets/{}/delete", t.id), &[]),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&resp), "/");
    assert!(h.store.get_target(t.id).await.unwrap().is_none());
    assert!(
        h.store
            .runs_between(t.id, i64::MIN, i64::MAX, 100)
            .await
            .unwrap()
            .is_empty()
    );
    // The other target is untouched.
    assert_eq!(
        h.store
            .runs_between(keep.id, i64::MIN, i64::MAX, 100)
            .await
            .unwrap()
            .len(),
        3
    );
    let events = h.store.events_between(0, i64::MAX, 10).await.unwrap();
    assert!(
        events.iter().any(|e| e.message.contains("deleted")),
        "{events:?}"
    );
    // Its page is gone.
    let (status, _) = super::dashboard::html(&h, &cookie, &format!("/targets/{}", t.id)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// -------------------------------------------------------------------- settings

#[tokio::test]
async fn settings_page_shows_defaults_and_saving_applies_them() {
    let h = harness();
    let (cookie, token) = session_for(&h);
    let (status, page) = super::dashboard::html(&h, &cookie, "/settings").await;
    assert_eq!(status, StatusCode::OK);
    for expected in [
        "value=\"180\"",
        "name=\"retention_days\"",
        "value=\"365\"",
        "value=\"UTC\"",
        "value=\"08:00\"",
    ] {
        assert!(page.contains(expected), "missing {expected:?}");
    }
    assert!(!page.contains("Settings saved"));

    let fields = [
        ("retry_delay_secs", "60"),
        ("retry_count", "2"),
        ("service_timeout_secs", "8"),
        ("retention_days", "90"),
        ("display_tz", "Europe/Dublin"),
        ("heartbeat_enabled", "on"),
        ("heartbeat_time", "7:30"),
    ];
    let resp = send(&h.app, post(&cookie, &token, "/settings", &fields)).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&resp), "/settings?saved=1");

    let s = h.store.load_settings().await.unwrap();
    assert_eq!(s.retry_delay, Duration::from_secs(60));
    assert_eq!(s.retry_count, 2);
    assert_eq!(s.service_timeout.get(), Duration::from_secs(8));
    assert_eq!(s.retention_days, 90);
    assert_eq!(
        h.store.get_setting("display_tz").await.unwrap().as_deref(),
        Some("Europe/Dublin")
    );
    assert_eq!(
        h.store
            .get_setting("notify.heartbeat.enabled")
            .await
            .unwrap()
            .as_deref(),
        Some("true")
    );
    assert_eq!(
        h.store
            .get_setting("notify.heartbeat.time")
            .await
            .unwrap()
            .as_deref(),
        Some("07:30")
    );

    // The page shows the saved values and the confirmation; the zone is in use.
    let (_, page) = super::dashboard::html(&h, &cookie, "/settings?saved=1").await;
    assert!(page.contains("Settings saved"));
    assert!(page.contains("value=\"Europe/Dublin\"") && page.contains("value=\"90\""));
    assert!(page.contains("value=\"07:30\""));
    assert!(page.contains("name=\"heartbeat_enabled\" value=\"on\" checked"));
    let (_, overview) = super::dashboard::html(&h, &cookie, "/fragments/overview").await;
    assert!(overview.contains("Europe/Dublin"));
}

#[tokio::test]
async fn invalid_settings_rerender_and_save_nothing() {
    let h = harness();
    let (cookie, token) = session_for(&h);
    let fields = [
        ("retry_delay_secs", "1"),
        ("retry_count", "lots"),
        ("service_timeout_secs", "61"),
        ("retention_days", "0"),
        ("display_tz", "Mars/Olympus"),
        ("heartbeat_enabled", "on"),
        ("heartbeat_time", "25:99"),
    ];
    let resp = send(&h.app, post(&cookie, &token, "/settings", &fields)).await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let page = body_text(resp).await;
    for msg in [
        "the retry delay (seconds) must be between 10 and 86400",
        "the retry count must be a whole number",
        "the service timeout (seconds) must be between 1 and 60",
        "the retention (days) must be between 1 and 3650",
        "unknown time zone",
        "expected HH:MM",
    ] {
        assert!(page.contains(msg), "missing {msg:?}");
    }
    assert!(page.contains("value=\"Mars/Olympus\""));
    assert_eq!(
        h.store.load_settings().await.unwrap(),
        crate::store::Settings::default()
    );
    assert_eq!(h.store.get_setting("display_tz").await.unwrap(), None);
}

// ------------------------------------------------------------------- check now

#[tokio::test]
async fn check_now_returns_the_fragment_and_runs_a_manual_check() {
    let (h, _scheduler) = with_scheduler().await;
    let (cookie, token) = session_for(&h);
    // Created through the page, so the scheduler learns about it (its first
    // regular check is a few seconds away, so a manual one comes first).
    let fields = valid_fields("web", "192.0.2.7");
    let resp = send(&h.app, post(&cookie, &token, "/targets/new", &fields)).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let id = target_named(&h, "web").await.unwrap().id;

    let resp = send(
        &h.app,
        htmx_post(&cookie, &token, &format!("/targets/{id}/check-now")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_text(resp).await;
    // A fragment, not a whole page: no layout, but the cards and a notice.
    assert!(!page.contains("<html"));
    assert!(page.contains("Check started."), "{page}");
    assert!(page.contains("web") && page.contains("/targets/"));

    let check = wait_for_check(&h.store, id).await;
    assert_eq!(check.trigger, Trigger::Manual);
}

#[tokio::test]
async fn plain_check_now_posts_redirect_back() {
    let (h, _scheduler) = with_scheduler().await;
    let (cookie, token) = session_for(&h);
    let fields = valid_fields("web", "192.0.2.7");
    send(&h.app, post(&cookie, &token, "/targets/new", &fields)).await;
    let id = target_named(&h, "web").await.unwrap().id;
    let resp = send(
        &h.app,
        post(&cookie, &token, &format!("/targets/{id}/check-now"), &[]),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&resp), format!("/targets/{id}"));
    wait_for_check(&h.store, id).await;
}

#[tokio::test]
async fn check_now_from_the_target_page_returns_the_state_fragment() {
    let (h, _scheduler) = with_scheduler().await;
    let (cookie, token) = session_for(&h);
    let fields = valid_fields("web", "192.0.2.7");
    send(&h.app, post(&cookie, &token, "/targets/new", &fields)).await;
    let id = target_named(&h, "web").await.unwrap().id;

    let uri = format!("/targets/{id}/check-now?from=target");
    let resp = send(&h.app, htmx_post(&cookie, &token, &uri)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_text(resp).await;
    // The state block with the notice, not the overview cards.
    assert!(!page.contains("<html"));
    assert!(page.contains("Check started."), "{page}");
    assert!(page.contains("Current state") && page.contains("Next check"));
    assert!(!page.contains("class=\"cards\""));

    let check = wait_for_check(&h.store, id).await;
    assert_eq!(check.trigger, Trigger::Manual);
}

#[tokio::test]
async fn htmx_check_now_from_the_target_page_of_a_deleted_target_redirects() {
    let (h, _scheduler) = with_scheduler().await;
    let (cookie, token) = session_for(&h);
    let uri = "/targets/999/check-now?from=target";
    let resp = send(&h.app, htmx_post(&cookie, &token, uri)).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(header_str(&resp, "hx-redirect"), "/");
}

#[tokio::test]
async fn unknown_check_now_origin_is_rejected() {
    let (h, _scheduler) = with_scheduler().await;
    let (cookie, token) = session_for(&h);
    let uri = "/targets/1/check-now?from=elsewhere";
    let resp = send(&h.app, htmx_post(&cookie, &token, uri)).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn plain_check_now_from_the_target_page_still_redirects() {
    let (h, _scheduler) = with_scheduler().await;
    let (cookie, token) = session_for(&h);
    let fields = valid_fields("web", "192.0.2.7");
    send(&h.app, post(&cookie, &token, "/targets/new", &fields)).await;
    let id = target_named(&h, "web").await.unwrap().id;
    let uri = format!("/targets/{id}/check-now?from=target");
    let resp = send(&h.app, post(&cookie, &token, &uri, &[])).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&resp), format!("/targets/{id}"));
    wait_for_check(&h.store, id).await;
}

#[tokio::test]
async fn check_all_starts_every_enabled_target() {
    let (h, _scheduler) = with_scheduler().await;
    let (cookie, token) = session_for(&h);
    for name in ["a", "b"] {
        send(
            &h.app,
            post(
                &cookie,
                &token,
                "/targets/new",
                &valid_fields(name, "192.0.2.7"),
            ),
        )
        .await;
    }
    // A paused one is not checked.
    let paused = [
        ("name", "c"),
        ("host", "192.0.2.8"),
        ("interval_minutes", "30"),
    ];
    send(&h.app, post(&cookie, &token, "/targets/new", &paused)).await;

    let resp = send(&h.app, htmx_post(&cookie, &token, "/check-all")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_text(resp).await.contains("Started 2 check(s)."));
    for name in ["a", "b"] {
        wait_for_check(&h.store, target_named(&h, name).await.unwrap().id).await;
    }
    let c = target_named(&h, "c").await.unwrap().id;
    assert!(h.store.last_check(c).await.unwrap().is_none());
}

#[tokio::test]
async fn the_scheduler_follows_edits_and_deletes_without_a_restart() {
    let (h, _scheduler) = with_scheduler().await;
    let (cookie, token) = session_for(&h);
    send(
        &h.app,
        post(
            &cookie,
            &token,
            "/targets/new",
            &valid_fields("web", "192.0.2.7"),
        ),
    )
    .await;
    let id = target_named(&h, "web").await.unwrap().id;
    let notice = |path: String| {
        let (app, cookie, token) = (h.app.clone(), cookie.clone(), token.clone());
        async move { body_text(send(&app, htmx_post(&cookie, &token, &path)).await).await }
    };

    // Added: the scheduler knows it.
    assert!(
        notice(format!("/targets/{id}/check-now"))
            .await
            .contains("Check started.")
    );
    wait_for_check(&h.store, id).await;

    // Edited to paused: the scheduler drops it from its schedule.
    let paused = [
        ("name", "web"),
        ("host", "192.0.2.7"),
        ("interval_minutes", "30"),
    ];
    send(
        &h.app,
        post(&cookie, &token, &format!("/targets/{id}/edit"), &paused),
    )
    .await;
    let page = notice(format!("/targets/{id}/check-now")).await;
    assert!(page.contains("This target is paused"), "{page}");

    // Deleted: unknown to the scheduler as well.
    send(
        &h.app,
        post(&cookie, &token, &format!("/targets/{id}/delete"), &[]),
    )
    .await;
    let page = notice(format!("/targets/{id}/check-now")).await;
    assert!(page.contains("No such target"), "{page}");
}

#[tokio::test]
async fn without_a_scheduler_check_now_says_so() {
    let h = harness();
    let (cookie, token) = session_for(&h);
    let resp = send(&h.app, htmx_post(&cookie, &token, "/targets/1/check-now")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_text(resp).await.contains("scheduler is not running"));
}

#[tokio::test]
async fn overview_and_detail_offer_the_buttons() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let t = h
        .store
        .create_target(super::dashboard::target_row("web"))
        .await
        .unwrap();
    let (_, page) = super::dashboard::html(&h, &cookie, "/").await;
    assert!(page.contains("href=\"/targets/new\""));
    let (_, frag) = super::dashboard::html(&h, &cookie, "/fragments/overview").await;
    assert!(frag.contains(&format!("hx-post=\"/targets/{}/check-now\"", t.id)));
    assert!(frag.contains("hx-post=\"/check-all\""));
    assert!(frag.contains("name=\"csrf_token\""));
    let (_, detail) = super::dashboard::html(&h, &cookie, &format!("/targets/{}", t.id)).await;
    for expected in ["/check-now\"", "/edit\"", "/delete\"", "Export CSV"] {
        assert!(detail.contains(expected), "missing {expected:?}");
    }
}

// ------------------------------------------------------------------ CSV export

#[tokio::test]
async fn csv_export_downloads_the_range_as_a_file() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let t = h
        .store
        .create_target(super::dashboard::target_row("web 1"))
        .await
        .unwrap();
    let now = now_ms();
    seed_run(&h.store, t.id, now - 60_000).await;
    seed_run(&h.store, t.id, now - 2 * 24 * 3_600_000).await; // outside 24 h

    let resp = send(
        &h.app,
        get_with_cookie(&format!("/targets/{}/export.csv?range=24h", t.id), &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(header_str(&resp, "content-type").starts_with("text/csv"));
    assert_eq!(
        header_str(&resp, "content-disposition"),
        "attachment; filename=\"pingwin-web_1-24h.csv\""
    );
    let text = body_text(resp).await;
    let mut lines = text.lines();
    assert!(
        lines
            .next()
            .unwrap()
            .starts_with("time_utc,time_local,target,")
    );
    // One run in range, two probe rows (ping and ssh).
    assert_eq!(lines.count(), 2, "{text}");

    let resp = send(
        &h.app,
        get_with_cookie(&format!("/targets/{}/export.csv?range=7d", t.id), &cookie),
    )
    .await;
    assert_eq!(body_text(resp).await.lines().count(), 1 + 4);
}
