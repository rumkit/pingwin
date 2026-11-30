//! The notifier: sends messages, fails over from Telegram to email, and keeps the
//! persistent queue.
//!
//! # Failover flow (SOW §4.5)
//!
//! ```text
//! handle(TargetChange)
//!   |  render one message (message.rs); nothing notifiable -> stop
//!   v
//! Telegram enabled and not marked "unreachable"?
//!   |-- yes: send (10 s timeout, one retry)
//!   |         |-- ok:     row {telegram: Delivered, email: NotUsed}            done
//!   |         `-- failed: mark Telegram "unreachable since <now>", write a
//!   |                     ChannelDown event, continue below
//!   `-- no / already unreachable: continue below
//!   v
//! Email enabled?  send the SAME message plus the note
//!                 "Telegram unreachable since <time>: <error>"
//!   |-- ok:     row {telegram: Pending, email: Delivered}
//!   `-- failed: row {telegram: Pending, email: Pending}   ("both failing")
//! ```
//!
//! While Telegram is marked unreachable, new messages skip the Telegram attempt and go
//! straight to email plus the queue. Trying again for every message would stall each
//! alert for up to 20 s and produce nothing; the background task probes Telegram on
//! its own schedule instead.
//!
//! # Queue lifecycle
//!
//! A row in `notifications_v1` is **open** while a channel is `Pending`.
//!
//! 1. Telegram failed: `telegram = Pending`. The background [`Notifier::tick`] retries
//!    Telegram with backoff 1, 2, 4, 8, 16, 30, 30, ... minutes ([`backoff`]).
//! 2. The first successful Telegram send is the message
//!    `Telegram restored after <outage>`, followed by every pending row, oldest
//!    first, each prefixed `[delayed (originally <time>)]`. Each delivered row
//!    becomes `Delivered`, and a still-pending email for it becomes `NotUsed`.
//!    A `ChannelRestored` event is written. If Telegram dies again mid-flush, it is
//!    marked unreachable again and the rest stays queued.
//! 3. Email `Pending` rows (both channels were down) are retried on the same kind
//!    of schedule, then become `Delivered`, or `Failed` after [`MAX_EMAIL_ATTEMPTS`].
//! 4. The owner can *retry now* ([`Notifier::retry_now`], ignores the backoff clock)
//!    or *discard* ([`Notifier::discard`]).
//!
//! If both channels are failing, [`NotifyStatus::both_failing`] is `true`; the
//! dashboard shows a prominent warning.
//!
//! # Concurrency
//!
//! `handle`, `tick`, `retry_now` and `discard` take one async mutex, so a message
//! arriving while the queue is being flushed waits instead of racing it. Test sends
//! do not take it and never touch health state or the queue.
//!
//! # Where the scheduler plugs in
//!
//! After each check run the scheduler calls
//! `notifier.handle(TargetChange::from_transitions(...))`; see
//! [`super::message::TargetChange::from_transitions`]. `main` creates the
//! [`Notifier`] once and calls [`Notifier::spawn_background`].

use std::sync::Arc;
use std::time::{Duration, Instant};

use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use super::config::{
    self, ConfigStoreError, SmtpConfig, TelegramConfig, load_display_tz, load_telegram,
};
use super::message::{self, TargetChange, format_time_full, human_duration};
use super::smtp::{self, SmtpError};
use super::telegram::{ChatInfo, DEFAULT_BASE_URL, TelegramClient, TelegramError};
use crate::config::Secret;
use crate::store::codes::{ChannelStatus, EventKind};
use crate::store::schema::NotificationV1;
use crate::store::{Store, StoreError};

/// After this many failed email retries a queued email is marked `Failed`.
pub const MAX_EMAIL_ATTEMPTS: u32 = 12;
const MAX_BACKOFF: Duration = Duration::from_secs(30 * 60);

/// Wait before retry number `attempt` (0 = first retry): 1, 2, 4, 8, 16, then 30 min.
pub fn backoff(attempt: u32) -> Duration {
    let secs = 60u64.saturating_mul(1u64 << attempt.min(20));
    Duration::from_secs(secs).min(MAX_BACKOFF)
}

/// Source of "now", replaceable in tests.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> i64;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        jiff::Timestamp::now().as_millisecond()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Config(#[from] ConfigStoreError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Telegram,
    Email,
}

impl Channel {
    pub fn label(self) -> &'static str {
        match self {
            Channel::Telegram => "Telegram",
            Channel::Email => "Email",
        }
    }

    fn health_key(self) -> &'static str {
        match self {
            Channel::Telegram => "notify.telegram.health",
            Channel::Email => "notify.email.health",
        }
    }
}

/// What the notifier remembers about a channel between messages. Stored as one JSON
/// value in the settings table, so an update is a single write.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    /// Set while the channel is failing; the start of the current outage.
    pub unreachable_since_ms: Option<i64>,
    pub last_success_ms: Option<i64>,
    pub last_error: Option<String>,
    pub last_error_ms: Option<i64>,
    /// Failed retries since the outage began; selects the backoff step.
    pub retry_attempt: u32,
    /// Earliest time of the next background retry.
    pub next_retry_ms: Option<i64>,
}

impl Health {
    fn due(&self, now_ms: i64) -> bool {
        self.next_retry_ms.is_none_or(|t| now_ms >= t)
    }
}

/// Channel status for the dashboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelView {
    pub enabled: bool,
    /// All required fields are filled in.
    pub configured: bool,
    /// `Some` = "unreachable since <time>"; `None` = healthy.
    pub unreachable_since_ms: Option<i64>,
    pub last_success_ms: Option<i64>,
    pub last_error: Option<String>,
    pub last_error_ms: Option<i64>,
    pub next_retry_ms: Option<i64>,
    /// Messages waiting for this channel.
    pub queued: usize,
}

impl ChannelView {
    pub fn is_healthy(&self) -> bool {
        self.enabled && self.unreachable_since_ms.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyStatus {
    pub telegram: ChannelView,
    pub email: ChannelView,
    /// No working channel is left although one is failing: show a warning.
    pub both_failing: bool,
}

/// One row of the queue / history list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueEntry {
    pub id: u64,
    pub row: NotificationV1,
}

/// A channel configuration to test; may be unsaved form values.
#[derive(Debug, Clone)]
pub enum TestChannel {
    Telegram(TelegramConfig),
    Email(SmtpConfig),
}

/// Result of a test send, ready to show inline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestOutcome {
    pub ok: bool,
    /// The exact error when `ok` is false.
    pub error: Option<String>,
    pub elapsed: Duration,
}

pub(super) struct Inner {
    pub(super) store: Store,
    pub(super) key: Secret<[u8; 32]>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) telegram_base_url: String,
    pub(super) telegram_retry_delay: Duration,
    /// Serialises everything that changes queue or health state.
    pub(super) lock: Mutex<()>,
    /// Time of the last heartbeat attempt (throttles retries after a failure).
    pub(super) heartbeat_attempt: std::sync::Mutex<Option<i64>>,
}

/// Cheap to clone; all clones share one state.
#[derive(Clone)]
pub struct Notifier {
    pub(super) inner: Arc<Inner>,
}

impl Notifier {
    pub fn new(store: Store, encryption_key: Secret<[u8; 32]>) -> Self {
        Self::build(store, encryption_key, Arc::new(SystemClock))
    }

    pub fn with_clock(
        store: Store,
        encryption_key: Secret<[u8; 32]>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::build(store, encryption_key, clock)
    }

    fn build(store: Store, key: Secret<[u8; 32]>, clock: Arc<dyn Clock>) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                key,
                clock,
                telegram_base_url: DEFAULT_BASE_URL.to_owned(),
                telegram_retry_delay: super::telegram::RETRY_DELAY,
                lock: Mutex::new(()),
                heartbeat_attempt: std::sync::Mutex::new(None),
            }),
        }
    }

    /// Point the Telegram client at another server (tests). Call before sharing clones.
    pub fn with_telegram_base_url(self, base_url: &str, retry_delay: Duration) -> Self {
        let old = &self.inner;
        Self {
            inner: Arc::new(Inner {
                store: old.store.clone(),
                key: old.key.clone(),
                clock: Arc::clone(&old.clock),
                telegram_base_url: base_url.to_owned(),
                telegram_retry_delay: retry_delay,
                lock: Mutex::new(()),
                heartbeat_attempt: std::sync::Mutex::new(None),
            }),
        }
    }

    fn store(&self) -> &Store {
        &self.inner.store
    }

    fn now(&self) -> i64 {
        self.inner.clock.now_ms()
    }

    // ------------------------------------------------------------ entry point

    /// Notify about one target's state changes: render, send with failover, queue.
    /// Does nothing if nothing notifiable changed. Delivery failures are not errors
    /// (they are recorded in the queue); `Err` means storage is broken.
    pub async fn handle(&self, change: TargetChange) -> Result<(), NotifyError> {
        let tz = load_display_tz(self.store()).await;
        let Some(text) = message::render(&change, &tz) else {
            return Ok(());
        };
        let _guard = self.inner.lock.lock().await;
        self.deliver_new(Some(change.target_id), &text, change.at_ms)
            .await?;
        Ok(())
    }

    /// Send an already rendered text through the failover logic. `created_ms` is the
    /// time shown as "originally" if the message is delayed. Returns the queue id.
    pub async fn send_text(&self, text: &str) -> Result<u64, NotifyError> {
        let _guard = self.inner.lock.lock().await;
        self.deliver_new(None, text, self.now()).await
    }

    async fn deliver_new(
        &self,
        target_id: Option<u32>,
        text: &str,
        created_ms: i64,
    ) -> Result<u64, NotifyError> {
        let tz = load_display_tz(self.store()).await;
        let tg_cfg = self.telegram_config().await;
        let smtp_cfg = self.smtp_config().await;
        let tg_enabled = tg_cfg.as_ref().is_ok_and(|c| c.enabled) || tg_cfg.is_err();
        let email_enabled = smtp_cfg.as_ref().is_ok_and(|c| c.enabled);

        let mut row = NotificationV1 {
            message: text.to_owned(),
            created_ms,
            telegram_status: ChannelStatus::NotUsed.code(),
            email_status: ChannelStatus::NotUsed.code(),
            attempts: 0,
            last_error: None,
            delivered_ms: None,
        };
        // Events are written after the row exists, so they can name its id.
        let mut events: Vec<(EventKind, String)> = Vec::new();

        // 1. Telegram first, unless it is already known to be down.
        let mut tg_down = tg_enabled
            && self
                .health(Channel::Telegram)
                .await
                .unreachable_since_ms
                .is_some();
        if tg_enabled && !tg_down {
            row.attempts += 1;
            let result = match &tg_cfg {
                Ok(cfg) => self.send_telegram(cfg, text).await,
                Err(e) => Err(e.clone()),
            };
            match result {
                Ok(()) => {
                    self.record_success(Channel::Telegram).await?;
                    row.telegram_status = ChannelStatus::Delivered.code();
                    row.delivered_ms = Some(self.now());
                    let id = self.store().insert_notification(row).await?;
                    self.event(
                        EventKind::NotificationSent,
                        target_id,
                        format!("notification #{id} delivered via Telegram"),
                    )
                    .await;
                    return Ok(id);
                }
                Err(error) => {
                    self.record_failure(Channel::Telegram, &error).await?;
                    row.last_error = Some(format!("telegram: {error}"));
                    tg_down = true;
                }
            }
        }
        if tg_enabled {
            row.telegram_status = ChannelStatus::Pending.code();
        }

        // 2. Email: the backup if Telegram is down, the main channel if Telegram is off.
        match &smtp_cfg {
            Ok(cfg) if cfg.enabled => {
                row.attempts += 1;
                let note = if tg_down {
                    Some(self.telegram_note(&tz).await)
                } else {
                    None
                };
                let body = email_body(text, note.as_deref());
                match self.send_email(cfg, text, &body).await {
                    Ok(()) => {
                        self.record_success(Channel::Email).await?;
                        row.email_status = ChannelStatus::Delivered.code();
                        row.delivered_ms.get_or_insert(self.now());
                        events.push((
                            EventKind::NotificationSent,
                            "delivered via email".to_owned(),
                        ));
                    }
                    Err(error) => {
                        self.record_failure(Channel::Email, &error).await?;
                        row.email_status = ChannelStatus::Pending.code();
                        row.last_error = Some(format!("email: {error}"));
                        events.push((
                            EventKind::NotificationFailed,
                            format!("email delivery failed: {error}"),
                        ));
                    }
                }
            }
            Ok(_) => {}
            Err(error) if email_enabled || tg_down => {
                row.last_error = Some(format!("email: {error}"));
            }
            Err(_) => {}
        }
        if !tg_enabled && !email_enabled {
            row.last_error = Some("no notification channel is enabled".to_owned());
            tracing::warn!("notification not sent: no channel is enabled");
        }

        let id = self.store().insert_notification(row).await?;
        for (kind, msg) in events {
            self.event(kind, target_id, format!("notification #{id}: {msg}"))
                .await;
        }
        Ok(id)
    }

    // ------------------------------------------------------- background work

    /// One round of background work: retry queued messages whose backoff has elapsed.
    pub async fn tick(&self) -> Result<(), NotifyError> {
        let _guard = self.inner.lock.lock().await;
        self.process_queue(false).await
    }

    /// "Retry now": process the queue immediately, ignoring the backoff clock.
    pub async fn retry_now(&self) -> Result<(), NotifyError> {
        let _guard = self.inner.lock.lock().await;
        self.process_queue(true).await
    }

    async fn process_queue(&self, force: bool) -> Result<(), NotifyError> {
        let tz = load_display_tz(self.store()).await;
        let tg_health = self.health(Channel::Telegram).await;
        let rows = self.store().open_notifications().await?;
        let tg_pending = rows
            .iter()
            .any(|(_, r)| r.telegram() == ChannelStatus::Pending);
        if tg_health.unreachable_since_ms.is_some() || tg_pending {
            let now = self.now();
            if force || tg_health.due(now) {
                self.retry_telegram(&tz).await?;
            }
        }

        // Email retries (only needed when both channels failed at some point).
        let rows = self.store().open_notifications().await?;
        if rows
            .iter()
            .any(|(_, r)| r.email() == ChannelStatus::Pending)
        {
            let email_health = self.health(Channel::Email).await;
            if force || email_health.due(self.now()) {
                self.retry_email(&tz).await?;
            }
        }
        Ok(())
    }

    /// Probe Telegram with the "restored" message, then flush the queue.
    async fn retry_telegram(&self, tz: &TimeZone) -> Result<(), NotifyError> {
        let cfg = match self.telegram_config().await {
            Ok(cfg) if cfg.enabled => cfg,
            Ok(_) => {
                // Telegram was switched off: nothing will ever deliver these.
                self.discard_channel_rows(Channel::Telegram).await?;
                self.reset_health(Channel::Telegram).await?;
                return Ok(());
            }
            Err(error) => {
                self.record_failure(Channel::Telegram, &error).await?;
                return Ok(());
            }
        };
        let rows: Vec<_> = self
            .store()
            .open_notifications()
            .await?
            .into_iter()
            .filter(|(_, r)| r.telegram() == ChannelStatus::Pending)
            .collect();

        let health = self.health(Channel::Telegram).await;
        if let Some(since) = health.unreachable_since_ms {
            let now = self.now();
            let outage = elapsed(since, now);
            let mut text = format!(
                "Telegram restored after {} (unreachable since {})",
                human_duration(outage),
                format_time_full(since, tz)
            );
            if !rows.is_empty() {
                text.push_str(&format!(
                    "\n{} queued message(s) follow, marked as delayed.",
                    rows.len()
                ));
            }
            if let Err(error) = self.send_telegram(&cfg, &text).await {
                self.record_failure(Channel::Telegram, &error).await?;
                tracing::info!(error = %error, "Telegram still unreachable");
                return Ok(());
            }
            self.record_success(Channel::Telegram).await?;
        }

        for (id, mut row) in rows {
            let text = format!(
                "[delayed (originally {})] {}",
                format_time_full(row.created_ms, tz),
                row.message
            );
            row.attempts += 1;
            match self.send_telegram(&cfg, &text).await {
                Ok(()) => {
                    row.telegram_status = ChannelStatus::Delivered.code();
                    if row.email() == ChannelStatus::Pending {
                        row.email_status = ChannelStatus::NotUsed.code();
                    }
                    row.delivered_ms.get_or_insert(self.now());
                    self.store().update_notification(id, row).await?;
                    self.event(
                        EventKind::NotificationSent,
                        None,
                        format!("notification #{id} delivered via Telegram (delayed)"),
                    )
                    .await;
                }
                Err(error) => {
                    row.last_error = Some(format!("telegram: {error}"));
                    self.store().update_notification(id, row).await?;
                    self.record_failure(Channel::Telegram, &error).await?;
                    break;
                }
            }
        }
        Ok(())
    }

    async fn retry_email(&self, tz: &TimeZone) -> Result<(), NotifyError> {
        let cfg = match self.smtp_config().await {
            Ok(cfg) if cfg.enabled => cfg,
            Ok(_) => {
                self.discard_channel_rows(Channel::Email).await?;
                return Ok(());
            }
            Err(error) => {
                self.record_failure(Channel::Email, &error).await?;
                return Ok(());
            }
        };
        let rows: Vec<_> = self
            .store()
            .open_notifications()
            .await?
            .into_iter()
            .filter(|(_, r)| r.email() == ChannelStatus::Pending)
            .collect();
        for (id, mut row) in rows {
            let note = if self
                .health(Channel::Telegram)
                .await
                .unreachable_since_ms
                .is_some()
            {
                Some(self.telegram_note(tz).await)
            } else {
                None
            };
            let text = format!(
                "[delayed (originally {})] {}",
                format_time_full(row.created_ms, tz),
                row.message
            );
            row.attempts += 1;
            match self
                .send_email(&cfg, &row.message, &email_body(&text, note.as_deref()))
                .await
            {
                Ok(()) => {
                    row.email_status = ChannelStatus::Delivered.code();
                    row.delivered_ms.get_or_insert(self.now());
                    self.store().update_notification(id, row).await?;
                    self.record_success(Channel::Email).await?;
                    self.event(
                        EventKind::NotificationSent,
                        None,
                        format!("notification #{id} delivered via email (delayed)"),
                    )
                    .await;
                }
                Err(error) => {
                    row.last_error = Some(format!("email: {error}"));
                    if row.attempts >= MAX_EMAIL_ATTEMPTS {
                        row.email_status = ChannelStatus::Failed.code();
                    }
                    self.store().update_notification(id, row).await?;
                    self.record_failure(Channel::Email, &error).await?;
                    break;
                }
            }
        }
        Ok(())
    }

    /// Mark every pending row of `channel` as `Discarded` (channel was disabled).
    async fn discard_channel_rows(&self, channel: Channel) -> Result<(), NotifyError> {
        for (id, mut row) in self.store().open_notifications().await? {
            let status = match channel {
                Channel::Telegram => &mut row.telegram_status,
                Channel::Email => &mut row.email_status,
            };
            if *status == ChannelStatus::Pending.code() {
                *status = ChannelStatus::Discarded.code();
                self.store().update_notification(id, row).await?;
            }
        }
        Ok(())
    }

    // ------------------------------------------------------- queue operations

    /// Newest notifications first, any status (the dashboard filters for open ones).
    pub async fn queue(&self, limit: usize) -> Result<Vec<QueueEntry>, NotifyError> {
        Ok(self
            .store()
            .recent_notifications(limit)
            .await?
            .into_iter()
            .map(|(id, row)| QueueEntry { id, row })
            .collect())
    }

    /// Give up on a queued message: its pending channels become `Discarded`.
    /// Returns `false` if the id does not exist or nothing was pending.
    pub async fn discard(&self, id: u64) -> Result<bool, NotifyError> {
        let _guard = self.inner.lock.lock().await;
        let Some(mut row) = self.store().get_notification(id).await? else {
            return Ok(false);
        };
        if !row.is_open() {
            return Ok(false);
        }
        for status in [&mut row.telegram_status, &mut row.email_status] {
            if *status == ChannelStatus::Pending.code() {
                *status = ChannelStatus::Discarded.code();
            }
        }
        self.store().update_notification(id, row).await?;
        self.event(
            EventKind::NotificationFailed,
            None,
            format!("notification #{id} discarded by the owner"),
        )
        .await;
        Ok(true)
    }

    // ---------------------------------------------------------------- status

    pub async fn status(&self) -> Result<NotifyStatus, NotifyError> {
        let open = self.store().open_notifications().await?;
        let queued = |wanted: fn(&NotificationV1) -> ChannelStatus| {
            open.iter()
                .filter(|(_, r)| wanted(r) == ChannelStatus::Pending)
                .count()
        };
        let tg_cfg = self.telegram_config().await.unwrap_or_default();
        let smtp_cfg = self.smtp_config().await.unwrap_or_default();
        let view = |enabled: bool, configured: bool, h: Health, queued: usize| ChannelView {
            enabled,
            configured,
            unreachable_since_ms: h.unreachable_since_ms,
            last_success_ms: h.last_success_ms,
            last_error: h.last_error,
            last_error_ms: h.last_error_ms,
            next_retry_ms: h.next_retry_ms,
            queued,
        };
        let telegram = view(
            tg_cfg.enabled,
            tg_cfg.is_complete(),
            self.health(Channel::Telegram).await,
            queued(NotificationV1::telegram),
        );
        let email = view(
            smtp_cfg.enabled,
            smtp_cfg.is_complete(),
            self.health(Channel::Email).await,
            queued(NotificationV1::email),
        );
        let tg_bad = telegram.enabled && telegram.unreachable_since_ms.is_some();
        let email_bad = email.enabled && email.unreachable_since_ms.is_some();
        let both_failing =
            (tg_bad || email_bad) && (tg_bad || !telegram.enabled) && (email_bad || !email.enabled);
        Ok(NotifyStatus {
            telegram,
            email,
            both_failing,
        })
    }

    // ----------------------------------------------------------------- tests

    /// "Send test": straight to one channel with the given (possibly unsaved)
    /// configuration. Bypasses failover, the queue and the health state; the result
    /// is logged as a `TestMessage` event. The `enabled` flag is ignored.
    ///
    /// A form that leaves a secret field empty ("keep the saved one") should be
    /// passed through [`Notifier::merge_saved_telegram`] / [`Notifier::merge_saved_smtp`] first.
    pub async fn send_test(&self, channel: TestChannel) -> TestOutcome {
        let started = Instant::now();
        let tz = load_display_tz(self.store()).await;
        let now = format_time_full(self.now(), &tz);
        let (name, result) = match &channel {
            TestChannel::Telegram(cfg) => (
                "Telegram",
                self.send_telegram(cfg, &format!("pingwin test message ({now})"))
                    .await,
            ),
            TestChannel::Email(cfg) => {
                let text = format!("pingwin test message ({now})");
                ("Email", self.send_email(cfg, &text, &text).await)
            }
        };
        let outcome = TestOutcome {
            ok: result.is_ok(),
            error: result.err(),
            elapsed: started.elapsed(),
        };
        self.log_test(name, &outcome).await;
        outcome
    }

    /// "Test failover": send a sample alert by email with the Telegram-outage note,
    /// as if Telegram had failed. Nothing is queued and no channel state changes.
    /// `smtp` may be unsaved form values; `None` uses the saved configuration.
    pub async fn test_failover(&self, smtp: Option<SmtpConfig>) -> TestOutcome {
        let started = Instant::now();
        let tz = load_display_tz(self.store()).await;
        let cfg = match smtp {
            Some(cfg) => Ok(cfg),
            None => self.smtp_config().await,
        };
        let now_ms = self.now();
        let sample = format!(
            "pingwin failover test: sample-node: ping OK, ssh OK, https OFFLINE (timeout) since {}",
            message::format_time(now_ms, now_ms, &tz)
        );
        let note = format!(
            "Telegram unreachable since {}: simulated failure (failover test)",
            format_time_full(now_ms, &tz)
        );
        let result = match cfg {
            Ok(cfg) => {
                self.send_email(&cfg, &sample, &email_body(&sample, Some(&note)))
                    .await
            }
            Err(e) => Err(e),
        };
        let outcome = TestOutcome {
            ok: result.is_ok(),
            error: result.err(),
            elapsed: started.elapsed(),
        };
        self.log_test("Failover test (email)", &outcome).await;
        outcome
    }

    /// "Detect chat ID": recent chats that messaged the bot, using the form's token.
    pub async fn detect_chats(&self, cfg: &TelegramConfig) -> Result<Vec<ChatInfo>, String> {
        let client = TelegramClient::new(cfg, &self.inner.telegram_base_url)
            .map_err(|e| e.to_string())?
            .with_retry_delay(self.inner.telegram_retry_delay);
        client.recent_chats().await.map_err(|e| e.to_string())
    }

    /// Fill a form's empty bot token with the saved one (secrets are write-only in the UI).
    pub async fn merge_saved_telegram(&self, mut form: TelegramConfig) -> TelegramConfig {
        if form.bot_token.is_none()
            && let Ok(saved) = self.telegram_config().await
        {
            form.bot_token = saved.bot_token;
        }
        form
    }

    /// Fill a form's empty SMTP password with the saved one.
    pub async fn merge_saved_smtp(&self, mut form: SmtpConfig) -> SmtpConfig {
        if form.password.is_none()
            && let Ok(saved) = self.smtp_config().await
        {
            form.password = saved.password;
        }
        form
    }

    async fn log_test(&self, channel: &str, outcome: &TestOutcome) {
        let ms = outcome.elapsed.as_millis();
        let text = match &outcome.error {
            None => format!("{channel} test message sent in {ms} ms"),
            Some(e) => format!("{channel} test message failed after {ms} ms: {e}"),
        };
        self.event(EventKind::TestMessage, None, text).await;
    }

    // ------------------------------------------------------- sending helpers

    pub(super) async fn send_telegram(
        &self,
        cfg: &TelegramConfig,
        text: &str,
    ) -> Result<(), String> {
        let client = TelegramClient::new(cfg, &self.inner.telegram_base_url)
            .map_err(|e| e.to_string())?
            .with_retry_delay(self.inner.telegram_retry_delay);
        client
            .send_message(text)
            .await
            .map_err(|e: TelegramError| e.to_string())
    }

    async fn send_email(&self, cfg: &SmtpConfig, text: &str, body: &str) -> Result<(), String> {
        let first_line = text.lines().next().unwrap_or("");
        let subject: String = format!("[pingwin] {first_line}")
            .chars()
            .take(150)
            .collect();
        smtp::send_email(cfg, &subject, body)
            .await
            .map_err(|e: SmtpError| e.to_string())
    }

    async fn telegram_note(&self, tz: &TimeZone) -> String {
        let h = self.health(Channel::Telegram).await;
        format!(
            "Telegram unreachable since {}: {}",
            h.unreachable_since_ms
                .map_or_else(|| "unknown".to_owned(), |t| format_time_full(t, tz)),
            h.last_error.as_deref().unwrap_or("unknown error")
        )
    }

    /// Loaded config, or the error text if stored settings cannot be read (for
    /// example after a key change). Never contains secrets.
    pub(super) async fn telegram_config(&self) -> Result<TelegramConfig, String> {
        load_telegram(self.store(), &self.inner.key)
            .await
            .map_err(|e| format!("cannot read Telegram settings: {e}"))
    }

    async fn smtp_config(&self) -> Result<SmtpConfig, String> {
        config::load_smtp(self.store(), &self.inner.key)
            .await
            .map_err(|e| format!("cannot read email settings: {e}"))
    }

    // ---------------------------------------------------------- health state

    async fn health(&self, channel: Channel) -> Health {
        match self.store().get_setting(channel.health_key()).await {
            Ok(Some(json)) => serde_json::from_str(&json).unwrap_or_default(),
            _ => Health::default(),
        }
    }

    async fn save_health(&self, channel: Channel, health: &Health) -> Result<(), NotifyError> {
        // Serialising plain data cannot fail; an empty string would read back as default.
        let json = serde_json::to_string(health).unwrap_or_default();
        self.store()
            .set_setting(channel.health_key(), &json)
            .await?;
        Ok(())
    }

    async fn reset_health(&self, channel: Channel) -> Result<(), NotifyError> {
        self.save_health(channel, &Health::default()).await
    }

    /// A send succeeded. If the channel was down, this ends the outage and writes a
    /// `ChannelRestored` event.
    async fn record_success(&self, channel: Channel) -> Result<(), NotifyError> {
        let now = self.now();
        let mut h = self.health(channel).await;
        let was_down = h.unreachable_since_ms.take();
        h.last_success_ms = Some(now);
        h.last_error = None;
        h.last_error_ms = None;
        h.retry_attempt = 0;
        h.next_retry_ms = None;
        self.save_health(channel, &h).await?;
        if let Some(since) = was_down {
            let outage = human_duration(elapsed(since, now));
            self.event(
                EventKind::ChannelRestored,
                None,
                format!("{} restored after {outage}", channel.label()),
            )
            .await;
        }
        Ok(())
    }

    /// A send failed. The first failure of an outage marks the channel unreachable
    /// and writes a `ChannelDown` event; later ones advance the backoff.
    async fn record_failure(&self, channel: Channel, error: &str) -> Result<(), NotifyError> {
        let now = self.now();
        let mut h = self.health(channel).await;
        let first = h.unreachable_since_ms.is_none();
        if first {
            h.unreachable_since_ms = Some(now);
            h.retry_attempt = 0;
        } else {
            h.retry_attempt = h.retry_attempt.saturating_add(1);
        }
        h.last_error = Some(error.to_owned());
        h.last_error_ms = Some(now);
        let wait = i64::try_from(backoff(h.retry_attempt).as_millis()).unwrap_or(i64::MAX);
        h.next_retry_ms = Some(now.saturating_add(wait));
        self.save_health(channel, &h).await?;
        if first {
            let tz = load_display_tz(self.store()).await;
            self.event(
                EventKind::ChannelDown,
                None,
                format!(
                    "{} unreachable since {}: {error}",
                    channel.label(),
                    format_time_full(now, &tz)
                ),
            )
            .await;
        }
        Ok(())
    }

    /// Write an event; a failure to write it is logged, never propagated, so the
    /// event log cannot block a notification.
    pub(super) async fn event(&self, kind: EventKind, target_id: Option<u32>, text: String) {
        if let Err(e) = self
            .store()
            .append_event(self.now(), target_id, kind, &text)
            .await
        {
            tracing::error!(error = %e, "could not write event");
        }
    }
}

/// Email body: the message, plus the Telegram-outage note when failing over.
fn email_body(text: &str, note: Option<&str>) -> String {
    match note {
        Some(note) => format!("{text}\n\n--\n{note}\n"),
        None => format!("{text}\n"),
    }
}

fn elapsed(start_ms: i64, end_ms: i64) -> Duration {
    Duration::from_millis(u64::try_from(end_ms.saturating_sub(start_ms)).unwrap_or(0))
}

#[cfg(test)]
mod tests;
