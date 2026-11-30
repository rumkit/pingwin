//! HTML pages and htmx fragments. Each page is an askama template struct; the
//! HTML lives in `templates/`. Templates are compiled into the binary and
//! checked at build time (a typo in a field name is a compile error).

use askama::Template;
use axum::Extension;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};

use super::session::Session;

/// Data every page needs for the shared layout (`templates/base.html`).
pub struct Layout {
    /// Show the navigation and the logout button.
    pub authed: bool,
    /// CSRF token for this session ("" when logged out).
    pub csrf_token: String,
    /// Which nav entry to highlight.
    pub active: &'static str,
}

impl Layout {
    fn logged_in(session: &Session, active: &'static str) -> Self {
        Self {
            authed: true,
            csrf_token: session.csrf_token.clone(),
            active,
        }
    }

    fn anonymous() -> Self {
        Self {
            authed: false,
            csrf_token: String::new(),
            active: "",
        }
    }
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    layout: Layout,
    /// Pre-login CSRF token for the hidden field.
    form_token: String,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "overview.html")]
struct OverviewTemplate {
    layout: Layout,
}

#[derive(Template)]
#[template(path = "overview_fragment.html")]
struct OverviewFragmentTemplate;

#[derive(Template)]
#[template(path = "coming_soon.html")]
struct ComingSoonTemplate {
    layout: Layout,
    section: &'static str,
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorTemplate {
    layout: Layout,
    title: String,
    message: String,
}

/// Render a template to an HTML response (500 if rendering fails).
fn render(template: &impl Template) -> Response {
    match template.render() {
        Ok(body) => Html(body).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "template rendering failed");
            server_error()
        }
    }
}

pub fn server_error() -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
}

/// The login form (status 200; callers change the status for errors).
pub fn login(form_token: String, error: Option<String>) -> Response {
    render(&LoginTemplate {
        layout: Layout::anonymous(),
        form_token,
        error,
    })
}

/// A simple error page with the given status.
pub fn error_page(status: StatusCode, title: &str, message: &str) -> Response {
    let mut resp = render(&ErrorTemplate {
        layout: Layout::anonymous(),
        title: title.to_string(),
        message: message.to_string(),
    });
    *resp.status_mut() = status;
    resp
}

pub async fn not_found() -> Response {
    error_page(
        StatusCode::NOT_FOUND,
        "Not found",
        "There is nothing at this address.",
    )
}

/// `GET /`: the page shell. The target list is a fragment that htmx reloads every
/// 10 seconds; it goes through the same login check as any page, so an expired
/// session ends in `HX-Redirect: /login` (see `auth::require_session`).
pub async fn overview(Extension(session): Extension<Session>) -> Response {
    render(&OverviewTemplate {
        layout: Layout::logged_in(&session, "overview"),
    })
}

/// `GET /fragments/overview`: placeholder until the store queries land.
pub async fn overview_fragment() -> Response {
    render(&OverviewFragmentTemplate)
}

fn coming_soon(session: &Session, section: &'static str) -> Response {
    render(&ComingSoonTemplate {
        layout: Layout::logged_in(session, section),
        section,
    })
}

pub async fn events(Extension(session): Extension<Session>) -> Response {
    coming_soon(&session, "events")
}

pub async fn settings(Extension(session): Extension<Session>) -> Response {
    coming_soon(&session, "settings")
}

pub async fn notifications(Extension(session): Extension<Session>) -> Response {
    coming_soon(&session, "notifications")
}
