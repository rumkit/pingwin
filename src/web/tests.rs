//! Router-level tests: requests go through the real router with
//! `tower::ServiceExt::oneshot`, no sockets involved.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use argon2::password_hash::PasswordHasher;
use argon2::{Algorithm, Argon2, Params, Version};
use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use tower::ServiceExt;

use super::rate_limit::LoginLimiter;
use super::session::{self, LOGIN_COOKIE, SESSION_COOKIE};
use super::{AppState, SharedState, router};
use crate::config::{self, Config};

const PASSWORD: &str = "correct horse battery";
const SESSION_SECRET: &str = "0123456789abcdef0123456789abcdef";
const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

/// An argon2id hash with tiny cost parameters so tests stay fast. Verification
/// reads the parameters from the hash, so the production code path is unchanged.
fn cheap_hash(password: &str) -> String {
    let params = Params::new(8, 1, 1, None).unwrap();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(password.as_bytes())
        .unwrap()
        .to_string()
}

fn config(cookie_secure: bool, hash: &str) -> Config {
    let env: HashMap<&str, String> = HashMap::from([
        (config::PASSWORD_HASH, hash.to_string()),
        (config::SESSION_SECRET, SESSION_SECRET.to_string()),
        (config::ENCRYPTION_KEY, KEY.to_string()),
        (config::COOKIE_SECURE, cookie_secure.to_string()),
    ]);
    Config::from_lookup(|n| env.get(n).cloned()).unwrap()
}

struct Harness {
    app: Router,
    state: SharedState,
    hash: String,
}

fn harness_with(cookie_secure: bool, limiter: Option<LoginLimiter>) -> Harness {
    let hash = cheap_hash(PASSWORD);
    let mut state = AppState::new(&config(cookie_secure, &hash));
    if let Some(l) = limiter {
        state.login_limiter = l;
    }
    let state = Arc::new(state);
    Harness {
        app: router(state.clone()),
        state,
        hash,
    }
}

fn harness() -> Harness {
    harness_with(false, None)
}

fn peer() -> SocketAddr {
    "192.0.2.10:5555".parse().unwrap()
}

fn request(method: &str, uri: &str) -> axum::http::request::Builder {
    Request::builder().method(method).uri(uri)
}

/// Finish a request: attach the peer address (normally done by `axum::serve`).
fn finish(b: axum::http::request::Builder, body: Body) -> Request<Body> {
    let mut req = b.body(body).unwrap();
    req.extensions_mut().insert(ConnectInfo(peer()));
    req
}

fn get(uri: &str) -> Request<Body> {
    finish(request("GET", uri), Body::empty())
}

fn get_with_cookie(uri: &str, cookie: &str) -> Request<Body> {
    finish(
        request("GET", uri).header(header::COOKIE, cookie),
        Body::empty(),
    )
}

fn form_post(uri: &str, cookie: &str, fields: &[(&str, &str)]) -> Request<Body> {
    finish(
        request("POST", uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, cookie),
        Body::from(serde_urlencoded::to_string(fields).unwrap()),
    )
}

async fn send(app: &Router, req: Request<Body>) -> Response<Body> {
    app.clone().oneshot(req).await.unwrap()
}

async fn body_text(resp: Response<Body>) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn header_str<'a>(resp: &'a Response<Body>, name: &str) -> &'a str {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

/// The full `Set-Cookie` line for cookie `name`.
fn set_cookie_line(resp: &Response<Body>, name: &str) -> Option<String> {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(&format!("{name}=")))
        .map(str::to_string)
}

/// `name=value` part of a `Set-Cookie` line, ready for a `Cookie` header.
fn cookie_pair(line: &str) -> String {
    line.split(';').next().unwrap().to_string()
}

fn token_in_html(html: &str) -> String {
    let marker = "name=\"csrf_token\" value=\"";
    let start = html.find(marker).unwrap() + marker.len();
    let end = html[start..].find('"').unwrap();
    html[start..start + end].to_string()
}

/// `GET /login`, returning the pre-login cookie pair and the form token.
async fn fetch_login_form(app: &Router) -> (String, String) {
    let resp = send(app, get("/login")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = cookie_pair(&set_cookie_line(&resp, LOGIN_COOKIE).unwrap());
    (cookie, token_in_html(&body_text(resp).await))
}

/// A login attempt with a valid form token. Returns the response.
async fn attempt_login(app: &Router, password: &str) -> Response<Body> {
    let (cookie, token) = fetch_login_form(app).await;
    send(
        app,
        form_post(
            "/login",
            &cookie,
            &[("password", password), ("csrf_token", &token)],
        ),
    )
    .await
}

/// A valid session made directly (skips the slow password check): the `Cookie`
/// header value and the session's CSRF token.
fn session_for(h: &Harness) -> (String, String) {
    let (s, v) = session::issue_session(
        h.state.session_secret.expose().as_bytes(),
        super::auth::now_unix(),
        3600,
    )
    .unwrap();
    (format!("{SESSION_COOKIE}={v}"), s.csrf_token)
}

#[tokio::test]
async fn health_needs_no_login() {
    let h = harness();
    let resp = send(&h.app, get("/health")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_text(resp).await, "ok");
}

#[tokio::test]
async fn unauthenticated_requests_are_redirected_to_login() {
    let h = harness();
    for path in [
        "/",
        "/events",
        "/settings",
        "/notifications",
        "/fragments/overview",
    ] {
        let resp = send(&h.app, get(path)).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{path}");
        assert_eq!(header_str(&resp, "location"), "/login", "{path}");
    }
}

#[tokio::test]
async fn unauthenticated_htmx_requests_get_401_and_hx_redirect() {
    let h = harness();
    let req = finish(
        request("GET", "/fragments/overview").header("hx-request", "true"),
        Body::empty(),
    );
    let resp = send(&h.app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(header_str(&resp, "hx-redirect"), "/login");
}

#[tokio::test]
async fn unknown_paths_are_plain_404() {
    let h = harness();
    let resp = send(&h.app, get("/nope")).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn wrong_password_fails_without_a_session() {
    let h = harness();
    let resp = attempt_login(&h.app, "not the password").await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(set_cookie_line(&resp, SESSION_COOKIE).is_none());
    assert!(body_text(resp).await.contains("Wrong password"));
}

#[tokio::test]
async fn right_password_sets_a_fully_flagged_session_cookie() {
    let h = harness_with(true, None);
    let resp = attempt_login(&h.app, PASSWORD).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(header_str(&resp, "location"), "/");
    let line = set_cookie_line(&resp, SESSION_COOKIE).unwrap();
    for flag in [
        "HttpOnly",
        "SameSite=Strict",
        "Path=/",
        "Secure",
        "Max-Age=604800",
    ] {
        assert!(line.contains(flag), "missing {flag} in {line}");
    }

    // The cookie works: the dashboard and the fragment load.
    let cookie = cookie_pair(&line);
    let page = send(&h.app, get_with_cookie("/", &cookie)).await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = body_text(page).await;
    assert!(html.contains("hx-get=\"/fragments/overview\""));
    assert!(html.contains("every 10s"));
    let frag = send(&h.app, get_with_cookie("/fragments/overview", &cookie)).await;
    assert_eq!(frag.status(), StatusCode::OK);
    assert!(body_text(frag).await.contains("No targets yet"));
}

#[tokio::test]
async fn session_cookie_omits_secure_when_disabled() {
    let h = harness_with(false, None);
    let resp = attempt_login(&h.app, PASSWORD).await;
    let line = set_cookie_line(&resp, SESSION_COOKIE).unwrap();
    assert!(line.contains("HttpOnly") && line.contains("SameSite=Strict"));
    assert!(!line.contains("Secure"), "{line}");
}

#[tokio::test]
async fn login_requires_the_pre_login_csrf_token() {
    let h = harness();
    let (cookie, token) = fetch_login_form(&h.app).await;
    // No cookie at all.
    let resp = send(
        &h.app,
        form_post(
            "/login",
            "x=y",
            &[("password", PASSWORD), ("csrf_token", &token)],
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // Token that does not match the cookie.
    let resp = send(
        &h.app,
        form_post(
            "/login",
            &cookie,
            &[("password", PASSWORD), ("csrf_token", "forged")],
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // Missing field entirely.
    let resp = send(
        &h.app,
        form_post("/login", &cookie, &[("password", PASSWORD)]),
    )
    .await;
    assert!(resp.status().is_client_error());
    assert!(set_cookie_line(&resp, SESSION_COOKIE).is_none());
}

#[tokio::test]
async fn expired_and_tampered_cookies_are_rejected() {
    let h = harness();
    let secret = h.state.session_secret.expose().as_bytes().to_vec();

    let (_, expired) = session::issue_session(&secret, super::auth::now_unix() - 1000, 10).unwrap();
    let resp = send(
        &h.app,
        get_with_cookie("/", &format!("{SESSION_COOKIE}={expired}")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let (_, valid) = session::issue_session(&secret, super::auth::now_unix(), 1000).unwrap();
    let mut tampered = valid.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    let resp = send(
        &h.app,
        get_with_cookie("/", &format!("{SESSION_COOKIE}={tampered}")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    // Signed with another secret (e.g. after rotating PINGWIN_SESSION_SECRET).
    let (_, foreign) = session::issue_session(
        b"another-secret-another-secret-xx",
        super::auth::now_unix(),
        1000,
    )
    .unwrap();
    let resp = send(
        &h.app,
        get_with_cookie("/", &format!("{SESSION_COOKIE}={foreign}")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    // And the untouched one is fine.
    let resp = send(
        &h.app,
        get_with_cookie("/", &format!("{SESSION_COOKIE}={valid}")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn post_needs_the_session_csrf_token() {
    let h = harness();
    let (cookie, token) = session_for(&h);

    // No token.
    let resp = send(&h.app, form_post("/logout", &cookie, &[])).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // Wrong token (form field and header).
    let resp = send(
        &h.app,
        form_post("/logout", &cookie, &[("csrf_token", "wrong")]),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let req = finish(
        request("POST", "/logout")
            .header(header::COOKIE, &cookie)
            .header("x-csrf-token", "wrong"),
        Body::empty(),
    );
    assert_eq!(send(&h.app, req).await.status(), StatusCode::FORBIDDEN);
    // The pre-login token is not a session token.
    let (_, login_token) = session::issue_login_token(SESSION_SECRET.as_bytes()).unwrap();
    let resp = send(
        &h.app,
        form_post("/logout", &cookie, &[("csrf_token", &login_token)]),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Right token as form field.
    let resp = send(
        &h.app,
        form_post("/logout", &cookie, &[("csrf_token", &token)]),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(header_str(&resp, "location"), "/login");
    let cleared = set_cookie_line(&resp, SESSION_COOKIE).unwrap();
    assert!(cleared.contains("Max-Age=0"), "{cleared}");

    // Right token as header.
    let req = finish(
        request("POST", "/logout")
            .header(header::COOKIE, &cookie)
            .header("x-csrf-token", &token),
        Body::empty(),
    );
    assert_eq!(send(&h.app, req).await.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn unauthenticated_post_is_redirected_not_processed() {
    let h = harness();
    let resp = send(&h.app, form_post("/logout", "a=b", &[("csrf_token", "x")])).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(header_str(&resp, "location"), "/login");
}

#[tokio::test]
async fn sixth_failed_login_in_a_minute_is_429_and_clears_after_the_window() {
    // A short window so the test can wait it out in real time.
    let limiter = LoginLimiter::with_limits(Duration::from_millis(400), 5, 100);
    let h = harness_with(false, Some(limiter));

    for i in 1..=5 {
        let resp = attempt_login(&h.app, "wrong").await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "attempt {i}");
    }
    let resp = attempt_login(&h.app, "wrong").await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resp.headers().contains_key(header::RETRY_AFTER));
    assert!(body_text(resp).await.contains("Too many failed attempts"));
    // Even the right password is refused while locked out.
    let resp = attempt_login(&h.app, PASSWORD).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

    tokio::time::sleep(Duration::from_millis(500)).await;
    let resp = attempt_login(&h.app, PASSWORD).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn forwarded_for_header_is_not_trusted() {
    let h = harness_with(
        false,
        Some(LoginLimiter::with_limits(Duration::from_secs(60), 2, 100)),
    );
    for spoof in ["198.51.100.1", "198.51.100.2"] {
        let (cookie, token) = fetch_login_form(&h.app).await;
        let mut req = form_post(
            "/login",
            &cookie,
            &[("password", "x"), ("csrf_token", &token)],
        );
        req.headers_mut()
            .insert("x-forwarded-for", spoof.parse().unwrap());
        assert_eq!(send(&h.app, req).await.status(), StatusCode::UNAUTHORIZED);
    }
    // Both attempts counted against the real peer despite different headers.
    let resp = attempt_login(&h.app, "x").await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn secrets_never_appear_in_rendered_html() {
    let h = harness();
    let (cookie, _) = session_for(&h);
    let (_, login_html) = {
        let resp = send(&h.app, get("/login")).await;
        (0, body_text(resp).await)
    };
    let mut pages = vec![login_html];
    for path in [
        "/",
        "/fragments/overview",
        "/events",
        "/settings",
        "/notifications",
    ] {
        pages.push(body_text(send(&h.app, get_with_cookie(path, &cookie)).await).await);
    }
    // An error page (404) and a failed-login page.
    pages.push(body_text(send(&h.app, get("/nope")).await).await);
    pages.push(body_text(attempt_login(&h.app, "wrong").await).await);
    // The 403 error page.
    pages.push(body_text(send(&h.app, form_post("/logout", &cookie, &[])).await).await);

    for html in pages {
        assert!(!html.is_empty());
        for secret in [h.hash.as_str(), SESSION_SECRET, KEY, PASSWORD] {
            assert!(!html.contains(secret), "secret leaked into HTML");
        }
    }
}

/// A `tracing` writer that appends into a shared buffer.
#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn secrets_and_passwords_never_appear_in_logs() {
    // A process-wide subscriber: a thread-local one would be flaky because
    // tracing caches, per call site, whether anyone listens. No other test
    // installs a global subscriber, and extra lines from tests running in
    // parallel only widen what is checked for leaks.
    static LOGS: std::sync::OnceLock<LogBuffer> = std::sync::OnceLock::new();
    let logs = LOGS
        .get_or_init(|| {
            let logs = LogBuffer::default();
            let writer = logs.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish();
            tracing::subscriber::set_global_default(subscriber).unwrap();
            logs
        })
        .clone();

    let h = harness_with(
        false,
        Some(LoginLimiter::with_limits(Duration::from_secs(60), 2, 100)),
    );
    let wrong = "hunter2-attempted-password";
    attempt_login(&h.app, wrong).await; // failed
    attempt_login(&h.app, wrong).await; // failed
    attempt_login(&h.app, wrong).await; // rate limited
    let (cookie, _) = session_for(&h);
    send(&h.app, form_post("/logout", &cookie, &[])).await; // csrf rejection

    let out = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(
        out.contains("login failed"),
        "test did not capture logs: {out}"
    );
    assert!(out.contains("rate limited"));
    for secret in [wrong, PASSWORD, h.hash.as_str(), SESSION_SECRET, KEY] {
        assert!(!out.contains(secret), "secret leaked into logs");
    }
    // Nor any cookie value.
    assert!(!out.contains(cookie.split('=').nth(1).unwrap()));
}

#[tokio::test]
async fn assets_have_content_types_and_cache_headers() {
    let h = harness();
    for (name, ctype) in [
        ("htmx.min.js", "text/javascript; charset=utf-8"),
        ("pingwin.js", "text/javascript; charset=utf-8"),
        ("pingwin.css", "text/css; charset=utf-8"),
    ] {
        let resp = send(&h.app, get(&format!("/assets/{name}"))).await;
        assert_eq!(resp.status(), StatusCode::OK, "{name}");
        assert_eq!(header_str(&resp, "content-type"), ctype);
        assert!(header_str(&resp, "cache-control").contains("max-age"));
        assert!(!body_text(resp).await.is_empty());
    }
    let resp = send(&h.app, get("/assets/nope.js")).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn vendored_htmx_looks_right() {
    let h = harness();
    let js = body_text(send(&h.app, get("/assets/htmx.min.js")).await).await;
    assert!(js.starts_with("var htmx=function()"));
    assert!(js.len() > 40_000);
}

#[tokio::test]
async fn pages_carry_security_headers_and_csrf_wiring() {
    let h = harness();
    let (cookie, token) = session_for(&h);
    let resp = send(&h.app, get_with_cookie("/", &cookie)).await;
    assert!(header_str(&resp, "content-security-policy").contains("default-src 'self'"));
    assert_eq!(header_str(&resp, "x-content-type-options"), "nosniff");
    let html = body_text(resp).await;
    assert!(html.contains(&format!("<meta name=\"csrf-token\" content=\"{token}\">")));
    assert!(html.contains("/assets/pingwin.js"));
    // The logout form carries the token too.
    assert!(html.contains(&format!("name=\"csrf_token\" value=\"{token}\"")));
    for item in ["Overview", "Events", "Settings", "Notifications"] {
        assert!(html.contains(item));
    }
}
