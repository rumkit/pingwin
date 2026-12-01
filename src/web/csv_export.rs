//! `GET /targets/{id}/export.csv?range=24h|7d|30d|1y`: the "Export CSV" button of
//! the target detail page. The format and the paging live in [`crate::export`]
//! (shared with `pingwin dump`); this file only turns it into an HTTP download.
//!
//! The file is **streamed**: the builder reads one page of runs at a time and a
//! small task hands each chunk to the response body through a channel, so a year of
//! history never sits in memory. See [`RunsCsv::next_chunk`] for why the first
//! chunk is fetched before the response starts.

use axum::Extension;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use tokio_stream::wrappers::ReceiverStream;

use super::SharedState;
use super::pages::{Layout, server_error, target_not_found};
use super::session::Session;
use super::target::Range;
use super::timefmt::now_ms;
use crate::export::RunsCsv;
use crate::notify::config::load_display_tz;

#[derive(Debug, Deserialize)]
pub struct ExportQuery {
    range: Option<String>,
}

/// A file name that is safe inside a `Content-Disposition` header: ASCII letters,
/// digits, `-` and `_` only.
fn file_name(target: &str, range: Range) -> String {
    let safe: String = target
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("pingwin-{safe}-{}.csv", range.slug())
}

pub async fn export(
    State(state): State<SharedState>,
    Extension(session): Extension<Session>,
    Path(id): Path<String>,
    Query(query): Query<ExportQuery>,
) -> Response {
    let not_found = || target_not_found(Layout::logged_in(&session, "overview"));
    let Ok(id) = id.parse::<u32>() else {
        return not_found();
    };
    let target = match state.store.get_target(id).await {
        Ok(Some(t)) => t,
        Ok(None) => return not_found(),
        Err(e) => return super::pages::store_error(&e),
    };

    let range = Range::parse(query.range.as_deref());
    let to = now_ms();
    let tz = load_display_tz(&state.store).await;
    let disposition = format!(
        "attachment; filename=\"{}\"",
        file_name(&target.row.name, range)
    );
    let mut csv = RunsCsv::new(
        state.store.clone(),
        target.id,
        target.row.name,
        to - range.millis(),
        to,
        tz,
    );

    // The first chunk (the header plus the first page of runs) is read before the
    // response starts, so a database error at the beginning is still a clean 500.
    let first = match csv.next_chunk().await {
        Ok(chunk) => chunk,
        Err(e) => {
            tracing::error!(error = %e, "CSV export failed before it started");
            return server_error();
        }
    };

    // Later chunks come from a task. After the headers are sent an error can no
    // longer change the status, so it is sent as an `Err` item: that aborts the
    // connection, and the client does not mistake a cut-off file for a complete one.
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, std::io::Error>>(2);
    tokio::spawn(async move {
        let mut next = first;
        while let Some(chunk) = next {
            // A closed channel means the client went away.
            if tx.send(Ok(chunk)).await.is_err() {
                return;
            }
            next = match csv.next_chunk().await {
                Ok(chunk) => chunk,
                Err(e) => {
                    tracing::error!(error = %e, "CSV export failed part way");
                    let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                    return;
                }
            };
        }
    });

    let mut resp = Body::from_stream(ReceiverStream::new(rx)).into_response();
    *resp.status_mut() = StatusCode::OK;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(&disposition) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_are_header_safe() {
        assert_eq!(file_name("web 1", Range::Week), "pingwin-web_1-7d.csv");
        assert_eq!(
            file_name("a\"b\r\nc/é", Range::Day),
            "pingwin-a_b__c__-24h.csv"
        );
    }
}
