//! Password-protected web dashboard (axum + server-rendered HTML + htmx).
//!
//! Milestone 1 only has the health endpoint used by `pingwin healthcheck`.

use std::net::SocketAddr;

use axum::Router;
use axum::routing::get;

/// All HTTP routes.
pub fn router() -> Router {
    Router::new().route("/healthz", get(healthz))
}

/// Liveness probe: 200 "ok" while the server is running.
async fn healthz() -> &'static str {
    "ok"
}

/// Bind `listen` and serve until `shutdown` completes. In-flight requests are
/// allowed to finish ("graceful shutdown").
pub async fn serve(
    listen: SocketAddr,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| anyhow::anyhow!("cannot listen on {listen}: {e}"))?;
    tracing::info!(%listen, "web server listening");
    axum::serve(listener, router())
        .with_graceful_shutdown(shutdown)
        .await?;
    Ok(())
}
