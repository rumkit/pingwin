//! Daily heartbeat (SOW §4.5, optional, off by default).
//!
//! Once a day, at a configured `HH:MM` in the display time zone, a summary goes out
//! over **Telegram only**: the state of every target and the number of state changes
//! in the last 24 hours. It deliberately has no email failover and no queue. Its
//! purpose is the *absence* of the message: if the daily summary stops arriving, the
//! monitor or its route to Telegram is in trouble.
//!
//! # Timing
//!
//! [`due_date`] is a pure function: given "now", the zone, the configured time and
//! the date of the last heartbeat, it says whether one is due and for which local
//! date. A heartbeat is due once the configured time of the day has passed and none
//! was sent for that date yet. So after a restart at 15:00 a missed 08:00 heartbeat is
//! sent right away (once), and it is never sent twice for the same date. The last
//! sent date is stored in the settings table (`notify.heartbeat.last_sent`).
//!
//! The heartbeat is also a Telegram send: if it is the first message to get through
//! after an outage it carries the "Telegram restored" header and then flushes the
//! queued backlog.
//!
//! If sending fails, it is retried every [`RETRY_AFTER_FAILURE`] until it works or the
//! next day begins.
//!
//! # Data
//!
//! The notifier does not read targets or states itself; it asks a [`SummarySource`].
//! The scheduler/store wiring implements that trait later. Tests use a fake.

use std::future::Future;
use std::time::Duration;

use jiff::tz::TimeZone;

use super::config::{keys, load_display_tz, validate_hhmm};
use super::dispatch::{Channel, Notifier, NotifyError, restored_header};
use super::markup;
use super::message::format_time_full;
use crate::state::State;
use crate::store::codes::{EventKind, SubjectKind};

/// Pause between attempts when a heartbeat could not be sent.
pub const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(10 * 60);

const LAST_SENT_KEY: &str = "notify.heartbeat.last_sent";

/// Current state of one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetSummary {
    pub name: String,
    pub subjects: Vec<(SubjectKind, State)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub targets: Vec<TargetSummary>,
    /// State changes (events) in the last 24 hours.
    pub state_changes_24h: u32,
}

/// Where the heartbeat gets its data. Implemented by the store wiring later.
pub trait SummarySource: Send + Sync + 'static {
    fn summary(&self, now_ms: i64) -> impl Future<Output = Result<Summary, String>> + Send;
}

/// Is a heartbeat due? Returns the local date (`YYYY-MM-DD`) it is due for.
///
/// `last_sent` is the date string of the previous heartbeat, if any.
pub fn due_date(
    now_ms: i64,
    tz: &TimeZone,
    hour: u8,
    minute: u8,
    last_sent: Option<&str>,
) -> Option<String> {
    let now = jiff::Timestamp::from_millisecond(now_ms)
        .ok()?
        .to_zoned_datetime(tz.clone());
    let today = now.date();
    let scheduled = today
        .at(i8::try_from(hour).ok()?, i8::try_from(minute).ok()?, 0, 0)
        .to_zoned_datetime(tz.clone())
        .ok()?;
    let today_text = today.to_string();
    (now >= scheduled && last_sent != Some(today_text.as_str())).then_some(today_text)
}

/// The heartbeat text.
pub fn render_summary(summary: &Summary, now_ms: i64, tz: &TimeZone) -> String {
    // Title line bold; one line per target, name and states bold as in an alert.
    let mut out = format!(
        "{}\n",
        markup::bold(&format!(
            "pingwin daily summary, {}",
            format_time_full(now_ms, tz)
        ))
    );
    if summary.targets.is_empty() {
        out.push_str("No targets configured.\n");
    }
    for target in &summary.targets {
        let parts: Vec<String> = target
            .subjects
            .iter()
            .enumerate()
            .map(|(i, (kind, state))| {
                let word = match state {
                    State::Online => "OK",
                    State::Degraded => "degraded",
                    State::Offline => "OFFLINE",
                    State::Unchecked => "unchecked",
                };
                let status = format!("{} {word}", kind.label());
                if i == 0 {
                    markup::bold(&format!("{}: {status}", target.name))
                } else {
                    markup::bold(&status)
                }
            })
            .collect();
        if parts.is_empty() {
            out.push_str(&format!("{}\n", markup::bold(&target.name)));
        } else {
            out.push_str(&format!("{}\n", parts.join(", ")));
        }
    }
    out.push_str(&format!(
        "State changes in the last 24 h: {}",
        summary.state_changes_24h
    ));
    out
}

impl Notifier {
    /// Send the daily heartbeat if it is enabled and due. Called from the background
    /// task every few seconds; cheap when there is nothing to do.
    pub async fn heartbeat_tick<S: SummarySource>(&self, source: &S) -> Result<(), NotifyError> {
        let store = &self.inner.store;
        if store.get_setting(keys::HEARTBEAT_ENABLED).await?.as_deref() != Some("true") {
            return Ok(());
        }
        let time = store
            .get_setting(keys::HEARTBEAT_TIME)
            .await?
            .unwrap_or_else(|| "08:00".to_owned());
        let Ok((hour, minute)) = validate_hhmm(&time) else {
            tracing::warn!("heartbeat time is invalid, heartbeat skipped");
            return Ok(());
        };
        let tz = load_display_tz(store).await;
        let now = self.inner.clock.now_ms();
        let last_sent = store.get_setting(LAST_SENT_KEY).await?;
        let Some(date) = due_date(now, &tz, hour, minute, last_sent.as_deref()) else {
            return Ok(());
        };

        let _guard = self.inner.lock.lock().await;
        // Throttle retries after a failed attempt.
        {
            let mut last_attempt = self
                .inner
                .heartbeat_attempt
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let retry_ms = crate::time::duration_ms(RETRY_AFTER_FAILURE);
            if last_attempt.is_some_and(|t| now < t.saturating_add(retry_ms)) {
                return Ok(());
            }
            *last_attempt = Some(now);
        }

        let cfg = match self.telegram_config().await {
            Ok(cfg) if cfg.enabled && cfg.is_complete() => cfg,
            _ => {
                tracing::debug!("heartbeat due but Telegram is not enabled");
                return Ok(());
            }
        };
        let summary = match source.summary(now).await {
            Ok(summary) => summary,
            Err(e) => {
                tracing::warn!(error = %e, "heartbeat: cannot collect the summary");
                return Ok(());
            }
        };
        let mut text = render_summary(&summary, now, &tz);
        let health = self.health(Channel::Telegram).await;
        // If an outage is recorded, "restored" goes out inside this very message: the
        // header is computed now, because the success below clears the outage.
        let header = restored_header(&health, now, &tz);
        if let Some(header) = &header {
            text = format!("{header}\n\n{text}");
        }
        match self.send_telegram(&cfg, &text).await {
            Ok(()) => {
                // A heartbeat that got through proves Telegram works again, so it ends
                // an outage like any other successful send.
                self.record_success(Channel::Telegram).await;
                store.set_setting(LAST_SENT_KEY, &date).await?;
                self.event(EventKind::NotificationSent, None, "heartbeat sent".into())
                    .await;
                if header.is_some() {
                    // The queued backlog is next (bounded; the tick continues).
                    self.flush_telegram(&cfg, &tz).await?;
                }
            }
            Err(error) => {
                tracing::warn!(error = %error, "heartbeat could not be sent");
                self.event(
                    EventKind::NotificationFailed,
                    None,
                    format!("heartbeat failed: {error}"),
                )
                .await;
            }
        }
        Ok(())
    }

    /// Start the background task: every 15 s it retries queued messages whose backoff
    /// has elapsed and sends the heartbeat when due. Abort the returned handle (or
    /// drop the runtime) to stop it.
    pub fn spawn_background<S: SummarySource>(&self, source: S) -> tokio::task::JoinHandle<()> {
        let notifier = self.clone();
        tokio::spawn(async move {
            // Right at startup: a wrong key should be in the log.
            notifier.check_settings().await;
            let mut interval = tokio::time::interval(Duration::from_secs(15));
            loop {
                interval.tick().await;
                if let Err(e) = notifier.tick().await {
                    tracing::error!(error = %e, "notification queue processing failed");
                }
                if let Err(e) = notifier.heartbeat_tick(&source).await {
                    tracing::error!(error = %e, "heartbeat failed");
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> i64 {
        s.parse::<jiff::Timestamp>().unwrap().as_millisecond()
    }

    #[test]
    fn not_due_before_the_configured_time() {
        let tz = TimeZone::UTC;
        assert_eq!(due_date(ts("2026-11-30T07:59:59Z"), &tz, 8, 0, None), None);
    }

    #[test]
    fn due_at_and_after_the_configured_time_once_per_day() {
        let tz = TimeZone::UTC;
        assert_eq!(
            due_date(ts("2026-11-30T08:00:00Z"), &tz, 8, 0, None).as_deref(),
            Some("2026-11-30")
        );
        // A restart in the afternoon still sends the missed heartbeat...
        assert_eq!(
            due_date(ts("2026-11-30T15:00:00Z"), &tz, 8, 0, Some("2026-11-29")).as_deref(),
            Some("2026-11-30")
        );
        // ...but never twice for the same date.
        assert_eq!(
            due_date(ts("2026-11-30T15:00:00Z"), &tz, 8, 0, Some("2026-11-30")),
            None
        );
        // The next day it is due again.
        assert_eq!(
            due_date(ts("2026-12-01T08:01:00Z"), &tz, 8, 0, Some("2026-11-30")).as_deref(),
            Some("2026-12-01")
        );
    }

    #[test]
    fn time_is_interpreted_in_the_display_zone() {
        let tokyo = TimeZone::get("Asia/Tokyo").unwrap();
        // 08:00 in Tokyo (UTC+9) is 23:00 UTC the day before.
        assert_eq!(
            due_date(ts("2026-11-29T22:59:00Z"), &tokyo, 8, 0, None),
            None
        );
        assert_eq!(
            due_date(ts("2026-11-29T23:00:00Z"), &tokyo, 8, 0, None).as_deref(),
            Some("2026-11-30")
        );
    }

    #[test]
    fn summary_text() {
        let summary = Summary {
            targets: vec![
                TargetSummary {
                    name: "ie-node".into(),
                    subjects: vec![
                        (SubjectKind::Ping, State::Online),
                        (SubjectKind::Https, State::Offline),
                    ],
                },
                TargetSummary {
                    name: "de-node".into(),
                    subjects: vec![(SubjectKind::Ping, State::Online)],
                },
            ],
            state_changes_24h: 3,
        };
        let text = render_summary(&summary, ts("2026-11-30T08:00:00Z"), &TimeZone::UTC);
        assert_eq!(
            markup::html(&text),
            "<b>pingwin daily summary, 2026-11-30 08:00 UTC</b>\n\
             <b>ie-node: ping OK</b>, <b>https OFFLINE</b>\n\
             <b>de-node: ping OK</b>\n\
             State changes in the last 24 h: 3"
        );
        assert_eq!(
            markup::plain(&text),
            "pingwin daily summary, 2026-11-30 08:00 UTC\n\
             ie-node: ping OK, https OFFLINE\n\
             de-node: ping OK\n\
             State changes in the last 24 h: 3"
        );
    }
}
