//! Password-protected web dashboard (axum + server-rendered HTML + htmx).
//!
//! Layout of this module:
//! - `auth`: login, logout, the "must be logged in" middleware
//! - `session`: signed cookies (how they work is explained there)
//! - `csrf`: the token check for POST requests
//! - `rate_limit`: failed-login limiter
//! - `pages`: shared page plumbing (askama templates live in `templates/`)
//! - `overview`, `target`, `events`: the read-only pages; `target_form`, `settings`:
//!   the pages that change data; `notifications`: channel setup, tests and the
//!   queue; `csv_export`: the CSV download
//! - `assets`: CSS/JS embedded in the binary
//!
//! Only `/health`, `/login`, `/favicon.ico` and `/assets/*` are reachable without a session.

mod assets;
mod auth;
mod chart;
mod csrf;
mod csv_export;
mod events;
mod labels;
mod notifications;
mod overview;
mod pages;
mod rate_limit;
mod session;
mod settings;
mod target;
mod target_form;
mod timefmt;
mod timeline;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::Request;
use axum::http::{HeaderValue, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use tokio::sync::Semaphore;

use crate::config::{Config, Secret};
use crate::notify::Notifier;
use crate::scheduler::SchedulerHandle;
use crate::store::Store;
pub use auth::hash_password;
use rate_limit::LoginLimiter;

/// Everything the request handlers share, behind an `Arc` (see [`SharedState`]).
///
/// Handlers receive it with `State(state): State<SharedState>`. Fields that
/// change at runtime (like the limiter) use interior mutability (a `Mutex`
/// inside), so handlers only ever need `&AppState`.
///
/// # The backend handles
///
/// `store`, `scheduler` and `notifier` are cheap-to-clone handles. The scheduler
/// and notifier are `Option`s so router tests can build a state with just a
/// temporary store; in production (`serve`) both are always `Some`. Pages treat
/// `None` as "no information" (no next-check times, no notification warning).
pub struct AppState {
    /// The database (all calls are async and run on the blocking pool).
    pub store: Store,
    /// Scheduler handle: next-run times today, "check now" and target changes later.
    pub scheduler: Option<SchedulerHandle>,
    /// Notifier: channel status for the warning banner.
    pub notifier: Option<Notifier>,
    /// argon2 PHC string of the dashboard password.
    pub password_hash: Secret<String>,
    /// Key that signs the cookies.
    pub session_secret: Secret<String>,
    /// Whether cookies get the `Secure` flag.
    pub cookie_secure: bool,
    /// How long a new session stays valid.
    pub session_lifetime: Duration,
    /// Login attempt limiter (per client IP, plus a global budget).
    pub login_limiter: LoginLimiter,
    /// Free password-verification slots (see [`ARGON2_SLOTS`]). A `Semaphore`
    /// hands out a fixed number of permits; the `Arc` lets a permit move into
    /// the blocking task that does the work.
    pub argon2_slots: Arc<Semaphore>,
    /// Source of "now" for the limiter; replaced in tests (see [`Clock`]).
    pub clock: Clock,
}

/// Maximum concurrent argon2 verifications. Each one uses about 19 MiB of memory
/// and a full CPU core while it runs, so an unbounded number (one per incoming
/// request) would let a flood of login attempts exhaust memory. Requests that
/// find no free slot get `429` and `Retry-After: 1`. Two is plenty for a
/// single-user dashboard.
pub const ARGON2_SLOTS: usize = 2;

/// A replaceable clock. Production uses [`Instant::now`]; tests install one they
/// can advance by hand, so rate-limit windows can be tested without sleeping.
#[derive(Clone)]
pub struct Clock(Arc<dyn Fn() -> Instant + Send + Sync>);

impl Clock {
    pub fn system() -> Self {
        Self(Arc::new(Instant::now))
    }

    #[cfg(test)]
    pub fn new(now: impl Fn() -> Instant + Send + Sync + 'static) -> Self {
        Self(Arc::new(now))
    }

    pub fn now(&self) -> Instant {
        (self.0)()
    }
}

impl std::fmt::Debug for Clock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Clock")
    }
}

pub type SharedState = Arc<AppState>;

/// The two secrets the login flow needs, both produced at startup (see `main`):
/// the argon2 hash of `PINGWIN_PASSWORD` and the session signing key from the database.
#[derive(Clone)]
pub struct AuthSecrets {
    pub password_hash: Secret<String>,
    pub session_secret: Secret<String>,
}

impl AppState {
    pub fn new(
        config: &Config,
        auth: AuthSecrets,
        store: Store,
        scheduler: Option<SchedulerHandle>,
        notifier: Option<Notifier>,
    ) -> Self {
        Self {
            store,
            scheduler,
            notifier,
            password_hash: auth.password_hash,
            session_secret: auth.session_secret,
            // `PINGWIN_ALLOW_HTTP=true` drops the `Secure` flag.
            cookie_secure: !config.allow_http,
            session_lifetime: Duration::from_secs(u64::from(config.session_days) * 24 * 60 * 60),
            login_limiter: LoginLimiter::new(),
            argon2_slots: Arc::new(Semaphore::new(ARGON2_SLOTS)),
            clock: Clock::system(),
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
        .route("/", get(overview::page))
        .route("/fragments/overview", get(overview::fragment))
        .route("/check-all", post(overview::check_all))
        .route(
            "/targets/new",
            get(target_form::new_page).post(target_form::create),
        )
        .route("/targets/{id}", get(target::page))
        .route(
            "/targets/{id}/edit",
            get(target_form::edit_page).post(target_form::update),
        )
        .route(
            "/targets/{id}/delete",
            get(target_form::delete_page).post(target_form::delete),
        )
        .route("/targets/{id}/fragments/state", get(target::state_fragment))
        .route("/targets/{id}/check-now", post(overview::check_now))
        .route("/targets/{id}/export.csv", get(csv_export::export))
        .route("/events", get(events::page))
        .route("/settings", get(settings::page).post(settings::save))
        .route("/notifications", get(notifications::page))
        .route(
            "/notifications/telegram",
            post(notifications::save_telegram),
        )
        .route("/notifications/smtp", post(notifications::save_smtp))
        .route(
            "/notifications/telegram/test",
            post(notifications::test_telegram),
        )
        .route(
            "/notifications/telegram/chats",
            post(notifications::detect_chats),
        )
        .route(
            "/notifications/{channel}/clear/{field}",
            post(notifications::clear_secret),
        )
        .route("/notifications/smtp/test", post(notifications::test_smtp))
        .route(
            "/notifications/smtp/failover-test",
            post(notifications::test_failover),
        )
        .route(
            "/notifications/queue/retry",
            post(notifications::retry_queue),
        )
        .route(
            "/notifications/queue/{id}/discard",
            post(notifications::discard),
        )
        .route("/logout", post(auth::logout))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_session,
        ));

    // SAFETY RULE for the routes below: they get NO session check and NO CSRF
    // check, because only `protected` above has those layers. Never add a
    // state-changing route (POST/PUT/PATCH/DELETE) here; it belongs in
    // `protected`. The one exception is `POST /login`, which does its own
    // double-submit CSRF check. A test (`post_to_every_route_is_never_a_success`)
    // fails if a route here accepts an anonymous POST, but axum cannot list
    // routes: that test's path list is maintained by hand, so every route added
    // to this router must also be added there.
    Router::new()
        .route("/login", get(auth::login_page).post(auth::login_submit))
        .route("/assets/{name}", get(assets::serve))
        .route("/favicon.ico", get(assets::favicon))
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
    // An SVG file (the favicon) carries its own `<style>` for light/dark colours,
    // which the page policy would block. Standard policy for serving SVG files:
    // nothing is allowed except that inline style.
    let is_svg = h
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v == "image/svg+xml");
    let csp = if is_svg {
        "default-src 'none'; style-src 'unsafe-inline'"
    } else {
        "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
    };
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, csp),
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
    auth: AuthSecrets,
    store: Store,
    scheduler: SchedulerHandle,
    notifier: Notifier,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let listen = config.listen;
    let state = Arc::new(AppState::new(
        config,
        auth,
        store,
        Some(scheduler),
        Some(notifier),
    ));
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
