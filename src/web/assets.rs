//! Static files compiled into the binary (`include_bytes!`), served under
//! `/assets/<name>`. A scratch image has no file system to read them from.
//! `assets/README.md` records where the vendored htmx file comes from.

use axum::extract::Path;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

struct Asset {
    name: &'static str,
    content_type: &'static str,
    body: &'static [u8],
}

const ASSETS: &[Asset] = &[
    Asset {
        name: "htmx.min.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_bytes!("../../assets/htmx.min.js"),
    },
    Asset {
        name: "pingwin.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_bytes!("../../assets/pingwin.js"),
    },
    Asset {
        name: "dashboard.css",
        content_type: "text/css; charset=utf-8",
        body: include_bytes!("../../assets/dashboard.css"),
    },
    Asset {
        name: "pingwin.css",
        content_type: "text/css; charset=utf-8",
        body: include_bytes!("../../assets/pingwin.css"),
    },
];

/// Browsers may reuse a file for an hour without asking. File names carry no
/// version, so a long lifetime would leave users on stale CSS after an upgrade.
const CACHE_CONTROL: &str = "public, max-age=3600";

/// `GET /assets/{name}`
pub async fn serve(Path(name): Path<String>) -> Response {
    match ASSETS.iter().find(|a| a.name == name) {
        Some(a) => (
            [
                (header::CONTENT_TYPE, a.content_type),
                (header::CACHE_CONTROL, CACHE_CONTROL),
            ],
            a.body,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
