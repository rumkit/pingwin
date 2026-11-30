//! Notification channels (Telegram, SMTP), failover and the persistent delivery queue.

pub mod config;
pub mod dispatch;
pub mod heartbeat;
pub mod message;
pub mod smtp;
pub mod telegram;
#[cfg(test)]
pub(crate) mod test_support;
