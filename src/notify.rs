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
//! - [`wiring`]: the scheduler-to-notifier hand-over (`NotifySink`, one consumer
//!   task) and the heartbeat's data source.
//!
//! # Wiring (in `serve`, see `main.rs`)
//!
//! ```text
//! scheduler loop --RunReport--> NotifySink --TargetChange (try_send)--> consumer task
//!                                   |                                       |
//!                         channel full: enqueue()                   Notifier::handle()
//!                         (write-ahead row only)                    (render, send, queue)
//! Notifier::spawn_background(StoreSummary)  -> queue retries + daily heartbeat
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
pub mod wiring;

pub use dispatch::Notifier;
#[allow(unused_imports, reason = "used by the dashboard (milestone 6)")]
pub use dispatch::{NotifyStatus, TestChannel, TestOutcome};
