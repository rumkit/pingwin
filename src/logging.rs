//! `tracing` setup: human-readable text by default, JSON lines when
//! `PINGWIN_LOG_FORMAT=json`. Output goes to stdout, where Docker collects it.

use tracing_subscriber::EnvFilter;

use crate::config::LogFormat;

/// Install the global subscriber. Call once, early in `serve`.
///
/// The level filter comes from `RUST_LOG` (e.g. `RUST_LOG=debug` or
/// `RUST_LOG=pingwin=debug,info`); without it we log `info` and above.
pub fn init(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    match format {
        LogFormat::Text => builder.init(),
        LogFormat::Json => builder.json().init(),
    }
}
