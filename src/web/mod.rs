//! Password-protected web dashboard (axum + server-rendered HTML + htmx).
//!
//! Layout of this module:
//! - `auth`: login, logout, the "must be logged in" middleware
//! - `session`: signed cookies (how they work is explained there)
//! - `csrf`: the token check for POST requests
//! - `rate_limit`: failed-login limiter
//! - `pages`: the HTML pages and htmx fragments (askama templates in `templates/`)
//! - `assets`: CSS/JS embedded in the binary
//!
//! Only `/health`, `/login` and `/assets/*` are reachable without a session.

mod assets;
mod auth;
mod csrf;
mod pages;
mod rate_limit;
mod session;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::http::{HeaderValue, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};

use crate::config::{Config, Secret};
use rate_limit::LoginLimiter;

/// Everything the request handlers share, behind an `Arc` (see [`SharedState`]).
///
/// Handlers receive it with `State(state): State<SharedState>`. Fields that
/// change at runtime (like the limiter) use interior mutability (a `Mutex`
/// inside), so handlers only ever need `&AppState`.
///
/// # Adding the store and the scheduler (later milestones)
///
/// Add the handles here and fill them in [`AppState::new`] (give it extra
/// parameters). Nothing else needs restructuring, because `router` and the
/// middleware already take the whole state:
///
/// ```text
/// // TODO(m5b): pub store: crate::store::Store,   // Clone handle; call it from handlers
/// // TODO(m6):  pub scheduler: tokio::sync::mpsc::Sender<SchedulerCommand>, // "check now"
/// ```
#[derive(Debug)]
pub struct AppState {
    /// argon2 PHC string of the dashboard password.
    pub password_hash: Secret<String>,
    /// Key that signs the cookies.
    pub session_secret: Secret<String>,
    /// Whether cookies get the `Secure` flag.
    pub cookie_secure: bool,
    /// How long a new session stays valid.
    pub session_lifetime: Duration,
    /// Failed-login limiter, per client IP.
    pub login_limiter: LoginLimiter,
}

pub type SharedState = Arc<AppState>;

impl AppState {
    pub fn new(config: &Config) -> Self {
        Self {
            password_hash: config.password_hash.clone(),
            session_secret: config.session_secret.clone(),
            cookie_secure: config.cookie_secure,
            session_lifetime: Duration::from_secs(u64::from(config.session_days) * 24 * 60 * 60),
            login_limiter: LoginLimiter::new(),
        }
    }
}

/// Only the unauthenticated liveness endpoint (used by `pingwin healthcheck`).
pub fn health_router() -> Router {
    Router::new().route("/health", get(health))
}

/// All HTTP routes.
pub fn router(state: SharedState) -> Router {
    // Everything here needs a valid session; POSTs also need the CSRF token.
    // `route_layer` applies the middleware to these routes only, so unknown
    // paths still get a plain 404 instead of a redirect to the login page.
    let protected = Router::new()
        .route("/", get(pages::overview))
        .route("/fragments/overview", get(pages::overview_fragment))
        .route("/events", get(pages::events))
        .route("/settings", get(pages::settings))
        .route("/notifications", get(pages::notifications))
        .route("/logout", post(auth::logout))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_session,
        ));

    Router::new()
        .route("/login", get(auth::login_page).post(auth::login_submit))
        .route("/assets/{name}", get(assets::serve))
        .merge(protected)
        .fallback(pages::not_found)
        .with_state(state)
        .merge(health_router())
        .layer(middleware::from_fn(security_headers))
}

/// Liveness probe: 200 "ok" while the server is running.
async fn health() -> &'static str {
    "ok"
}

/// Browser hardening headers on every response. The CSP only allows our own
/// scripts and styles (no inline code), which is why the CSRF token is handed to
/// htmx by `assets/pingwin.js` rather than an inline script.
async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    for (name, value) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
    resp
}

/// Bind `listen` and serve until `shutdown` completes. In-flight requests are
/// allowed to finish ("graceful shutdown").
pub async fn serve(
    config: &Config,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let listen = config.listen;
    let state = Arc::new(AppState::new(config));
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| anyhow::anyhow!("cannot listen on {listen}: {e}"))?;
    tracing::info!(%listen, "web server listening");
    // `ConnectInfo` makes the peer's socket address available to handlers; the
    // login rate limiter keys on it.
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await?;
    Ok(())
}
