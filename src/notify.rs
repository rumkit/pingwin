//! Notification channels (Telegram, SMTP), failover and the persistent delivery queue
//! (SOW §4.5).
//!
//! - [`config`]: channel settings, validation, encrypted storage in the settings table.
//! - [`telegram`], [`smtp`]: the two channel clients.
//! - [`message`]: one aggregated message per target, times in the display zone.
//! - [`dispatch`]: [`Notifier`], failover, queue, status, test sends.
//! - [`heartbeat`]: optional daily summary over Telegram.
//! - [`cli`]: the temporary `notify-config` / `notify-test` subcommands.
//!
//! # Wiring (done by the scheduler milestone)
//!
//! ```text
//! let notifier = Notifier::new(store.clone(), config.encryption_key.clone());
//! notifier.spawn_background(my_summary_source);          // retries + heartbeat
//! // after each check run, from RunReport { target_id, target_name, started_ms, transitions }:
//! notifier.handle(TargetChange::from_transitions(
//!     report.target_id, &report.target_name, report.started_ms, &report.transitions)).await?;
//! ```

pub mod cli;
pub mod config;
pub mod dispatch;
pub mod heartbeat;
pub mod message;
pub mod smtp;
pub mod telegram;
#[cfg(test)]
pub(crate) mod test_support;

#[allow(unused_imports)]
pub use dispatch::{Notifier, NotifyStatus, TestChannel, TestOutcome};
#[allow(unused_imports)]
pub use message::TargetChange;
