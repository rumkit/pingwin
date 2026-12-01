//! Login, logout and the "must be logged in" middleware.
//!
//! Flow: `GET /login` shows the form and sets a signed pre-login CSRF cookie.
//! `POST /login` checks, in this order: the rate limiter (which counts the
//! attempt), the CSRF token, a free argon2 slot, then the password. On success
//! it sets the signed session cookie (see `session.rs`) and redirects to `/`.

use std::net::SocketAddr;
use std::time::Duration;

use argon2::password_hash::phc::PasswordHash;
use argon2::{Argon2, PasswordVerifier};
use axum::Form;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::config::Secret;

use super::rate_limit::Refused;
use super::session::{self, LOGIN_COOKIE, SESSION_COOKIE};
use super::{SharedState, csrf, pages};

/// How long the login form stays valid (the pre-login cookie's lifetime).
const LOGIN_FORM_SECS: u64 = 10 * 60;

/// Current wall-clock time in Unix seconds (cookie expiry times are in seconds).
pub(super) fn now_unix() -> u64 {
    u64::try_from(crate::time::now_ms() / 1000).unwrap_or(0)
}

/// htmx marks its requests with `HX-Request: true`.
pub(super) fn is_htmx(headers: &HeaderMap) -> bool {
    headers.contains_key("hx-request")
}

fn append_cookie(resp: &mut Response, cookie: &str) {
    if let Ok(v) = HeaderValue::from_str(cookie) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
}

/// Middleware for every page that needs a login.
///
/// - No valid session: a normal request is redirected to `/login` (303). An htmx
///   request gets 401 plus `HX-Redirect: /login`, because htmx would otherwise
///   follow a redirect and swap the whole login page into a small fragment slot.
/// - Valid session and a POST: the CSRF token must match, else 403.
/// - Otherwise the [`Session`] is attached to the request for the handler.
pub async fn require_session(
    State(state): State<SharedState>,
    mut req: Request,
    next: Next,
) -> Response {
    let session = session::find_session(
        req.headers(),
        state.session_secret.expose().as_bytes(),
        now_unix(),
    );
    let Some(session) = session else {
        return if is_htmx(req.headers()) {
            (
                StatusCode::UNAUTHORIZED,
                [("hx-redirect", "/login")],
                "login required",
            )
                .into_response()
        } else {
            Redirect::to("/login").into_response()
        };
    };

    if !csrf::is_safe(req.method()) {
        match csrf::verify(req, &session.csrf_token).await {
            Ok(checked) => req = checked,
            Err(()) => {
                tracing::warn!("rejected POST with missing or wrong CSRF token");
                return pages::error_page(
                    StatusCode::FORBIDDEN,
                    "Request rejected",
                    "The security token is missing or wrong. Reload the page and try again.",
                );
            }
        }
    }
    req.extensions_mut().insert(session);
    next.run(req).await
}

/// `GET /login`
pub async fn login_page(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    // Already logged in: go to the dashboard.
    let logged_in = session::find_session(
        &headers,
        state.session_secret.expose().as_bytes(),
        now_unix(),
    )
    .is_some();
    if logged_in {
        return Redirect::to("/").into_response();
    }
    login_form(&state, StatusCode::OK, None, None)
}

/// Render the login form with a fresh pre-login CSRF token (and cookie).
fn login_form(
    state: &SharedState,
    status: StatusCode,
    error: Option<String>,
    retry_after_secs: Option<u64>,
) -> Response {
    let Some((token, cookie_value)) =
        session::issue_login_token(state.session_secret.expose().as_bytes())
    else {
        return pages::server_error();
    };
    let mut resp = pages::login(token, error);
    *resp.status_mut() = status;
    append_cookie(
        &mut resp,
        &session::set_cookie(
            LOGIN_COOKIE,
            &cookie_value,
            LOGIN_FORM_SECS,
            state.cookie_secure,
        ),
    );
    if let Some(secs) = retry_after_secs
        && let Ok(v) = HeaderValue::from_str(&secs.to_string())
    {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

/// Form fields of `POST /login`. No `Debug` derive on purpose: the password must
/// not end up in a log line by accident.
#[derive(Deserialize)]
pub struct LoginForm {
    password: String,
    csrf_token: String,
}

/// `Retry-After` value for a wait: whole seconds, rounded up, at least 1 (so
/// the client never retries a moment too early).
fn retry_after_secs(wait: Duration) -> u64 {
    (wait.as_secs() + u64::from(wait.subsec_nanos() > 0)).max(1)
}

/// Hash the dashboard password once at startup (argon2id, default parameters, random
/// salt). The hash only lives in memory: it is never stored or logged, and the plain
/// password is dropped by the caller right after. Blocking and CPU heavy, so call it
/// from `spawn_blocking`.
pub fn hash_password(password: &str) -> anyhow::Result<Secret<String>> {
    use argon2::password_hash::PasswordHasher;
    let hash = Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|e| anyhow::anyhow!("hashing the password failed: {e}"))?;
    Ok(Secret::new(hash.to_string()))
}

/// Check a password against the stored argon2 PHC hash. The parameters (cost,
/// salt) are read from the hash itself. Returns `false` for any problem.
fn verify_password(hash: &str, password: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// `POST /login`
pub async fn login_submit(
    State(state): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    // The peer address is the only client identity we trust: `X-Forwarded-For`
    // can be forged by the client, so it is ignored (behind a reverse proxy all
    // clients therefore share the proxy's address and one limiter bucket).
    let ip = peer.ip();

    // 1. Rate limit first, before spending CPU on argon2. `try_begin` checks and
    //    counts the attempt in one step; counting only after the password check
    //    would let many parallel requests all pass the check first.
    let began = state.clock.now();
    if let Err(refused) = state.login_limiter.try_begin(ip, began) {
        let secs = retry_after_secs(refused.wait());
        tracing::warn!(%ip, ?refused, "login rate limited");
        let message = match refused {
            Refused::Client(_) => format!("Too many failed attempts. Try again in {secs} s."),
            // This client may never have tried: do not blame it.
            Refused::Global(_) => {
                format!("Too many login attempts right now, try again in {secs} s.")
            }
        };
        return login_form(
            &state,
            StatusCode::TOO_MANY_REQUESTS,
            Some(message),
            Some(secs),
        );
    }

    // 2. Double-submit CSRF check: the signed cookie and the form field must agree.
    //    With several cookies of that name (see `session::cookie_values`) any
    //    validly signed one that matches the form field is enough.
    let secret = state.session_secret.expose().as_bytes();
    let csrf_ok = session::cookie_values(&headers, LOGIN_COOKIE)
        .filter_map(|v| session::read_login_token(secret, v))
        .any(|t| csrf::tokens_match(&t, &form.csrf_token));
    if !csrf_ok {
        tracing::warn!(%ip, "login rejected: missing or wrong CSRF token");
        return login_form(
            &state,
            StatusCode::FORBIDDEN,
            Some("The login form expired. Please try again.".into()),
            None,
        );
    }

    // 3. Take one of the few argon2 slots, or answer "busy" right away. Each
    //    verification uses ~19 MiB and a full CPU core for a while, so letting
    //    an unbounded number run at once would let a flood exhaust memory.
    //    The permit moves into the blocking task below, so the slot stays taken
    //    until the work is really finished (even if the client hangs up).
    let Ok(permit) = state.argon2_slots.clone().try_acquire_owned() else {
        tracing::warn!(%ip, "login busy: all argon2 slots in use");
        // Not the client's fault: give the counted attempt back.
        state.login_limiter.finish_aborted(ip, began);
        return login_form(
            &state,
            StatusCode::TOO_MANY_REQUESTS,
            Some("The server is busy checking other logins. Try again in a moment.".into()),
            Some(1),
        );
    };

    // 4. Verify the password. argon2 is deliberately slow and memory-hungry
    //    (tens of milliseconds of pure CPU). Run on an async worker thread it would
    //    stall every other request handled by that thread, so it goes to tokio's
    //    blocking pool via `spawn_blocking`.
    let hash = state.password_hash.clone();
    let password = form.password;
    let ok = tokio::task::spawn_blocking(move || {
        let ok = verify_password(hash.expose(), &password);
        drop(permit); // free the slot
        ok
    })
    .await
    .unwrap_or(false);

    if !ok {
        // The attempt was already counted by `try_begin`.
        tracing::warn!(%ip, "login failed");
        return login_form(
            &state,
            StatusCode::UNAUTHORIZED,
            Some("Wrong password.".into()),
            None,
        );
    }

    state.login_limiter.finish_success(ip);
    let lifetime = state.session_lifetime.as_secs();
    let Some((_, cookie_value)) = session::issue_session(
        state.session_secret.expose().as_bytes(),
        now_unix(),
        lifetime,
    ) else {
        return pages::server_error();
    };
    tracing::info!(%ip, "login succeeded");
    let mut resp = Redirect::to("/").into_response();
    append_cookie(
        &mut resp,
        &session::set_cookie(SESSION_COOKIE, &cookie_value, lifetime, state.cookie_secure),
    );
    // The pre-login cookie has done its job.
    append_cookie(
        &mut resp,
        &session::set_cookie(LOGIN_COOKIE, "", 0, state.cookie_secure),
    );
    resp
}

/// `POST /logout`: ask the browser to delete the cookie. The signed cookie is
/// stateless, so a copy of it stays valid until it expires or the session secret
/// changes; there is no server-side session to destroy.
pub async fn logout(State(state): State<SharedState>) -> Response {
    let mut resp = Redirect::to("/login").into_response();
    append_cookie(
        &mut resp,
        &session::set_cookie(SESSION_COOKIE, "", 0, state.cookie_secure),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_rounds_up_with_a_minimum_of_one() {
        assert_eq!(retry_after_secs(Duration::from_secs_f64(50.1)), 51);
        assert_eq!(retry_after_secs(Duration::from_secs(50)), 50);
        assert_eq!(retry_after_secs(Duration::from_millis(1)), 1);
        assert_eq!(retry_after_secs(Duration::ZERO), 1);
    }

    #[test]
    fn startup_hash_verifies_and_is_argon2id() {
        let h = hash_password("hunter42").unwrap();
        assert!(h.expose().starts_with("$argon2id$"));
        assert!(verify_password(h.expose(), "hunter42"));
        assert!(!verify_password(h.expose(), "wrong"));
        // Two hashes of the same password differ (random salt).
        assert_ne!(h.expose(), hash_password("hunter42").unwrap().expose());
    }
}
