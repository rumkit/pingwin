//! Shared page plumbing: the layout data, template rendering and error pages. The
//! real pages live in `overview`, `target`, `events`, `target_form`, `settings` and
//! `notifications`.
//! Each page is an askama template struct; the HTML is in `templates/`. Templates
//! are compiled into the binary and checked at build time (a typo in a field name
//! is a compile error).

use askama::Template;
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
    pub fn logged_in(session: &Session, active: &'static str) -> Self {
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
#[template(path = "error.html")]
struct ErrorTemplate {
    layout: Layout,
    title: String,
    message: String,
}

/// Render a template to an HTML response (500 if rendering fails).
pub fn render(template: &impl Template) -> Response {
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

/// Log a store failure and answer with a plain 500 (details stay in the log).
pub fn store_error(e: &crate::store::StoreError) -> Response {
    tracing::error!(error = %e, "database read failed");
    server_error()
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
    error_page_with(Layout::anonymous(), status, title, message)
}

/// An error page inside a given layout (the logged-in navigation, for example).
pub fn error_page_with(layout: Layout, status: StatusCode, title: &str, message: &str) -> Response {
    let mut resp = render(&ErrorTemplate {
        layout,
        title: title.to_string(),
        message: message.to_string(),
    });
    *resp.status_mut() = status;
    resp
}

/// The 404 page for a target id that does not exist (any more).
pub fn target_not_found(layout: Layout) -> Response {
    error_page_with(
        layout,
        StatusCode::NOT_FOUND,
        "Target not found",
        "There is no target with this id. It may have been deleted.",
    )
}

/// Like [`target_not_found`], but an htmx request also gets `HX-Redirect: /`.
/// htmx does not swap error responses, so without it a page polling a deleted
/// target (deleted in another tab) would fail silently every 10 s; with it the
/// browser navigates to the overview.
pub fn target_gone(layout: Layout, htmx: bool) -> Response {
    let mut resp = target_not_found(layout);
    if htmx {
        resp.headers_mut()
            .insert("hx-redirect", axum::http::HeaderValue::from_static("/"));
    }
    resp
}

pub async fn not_found() -> Response {
    error_page(
        StatusCode::NOT_FOUND,
        "Not found",
        "There is nothing at this address.",
    )
}
