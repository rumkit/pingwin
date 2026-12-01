//! The notifier: sends messages, fails over from Telegram to email, and keeps the
//! persistent queue.
//!
//! # Write-ahead queue and at-least-once delivery
//!
//! Every alert is written to the queue **before** any send is attempted, then the row
//! is updated as attempts finish:
//!
//! ```text
//! insert row {telegram: Pending, email: NotUsed}     <- the alert is now safe
//! send via Telegram ... update row                    <- may crash anywhere in here
//! ```
//!
//! If the process dies while a send is in flight, the row is still `Pending`, and the
//! background task delivers it after the restart. The price is **at-least-once**
//! delivery: a crash in the short window *after* a message was sent but *before* the
//! row was updated delivers it a second time, marked `delayed`. A duplicate alert is
//! better than a lost one.
//!
//! # Failover flow (SOW §4.5)
//!
//! ```text
//! handle(TargetChange)
//!   |  render one message (message.rs); nothing notifiable -> stop
//!   |  insert the queue row (write-ahead)
//!   v
//! Telegram enabled, and not marked "unreachable" (or its next retry is due)?
//!   |-- yes: send (10 s timeout, one retry)
//!   |         |-- ok:     row {telegram: Delivered, email: NotUsed}            done
//!   |         |           (if it ended an outage, the backlog is flushed too)
//!   |         |-- 429:    NOT an outage; Telegram stays Pending, retried after
//!   |         |           `retry_after`; continue below
//!   |         `-- failed: mark Telegram "unreachable since <now>", write a
//!   |                     ChannelDown event, continue below
//!   `-- no: continue below
//!   v
//! Email enabled?  mark the row email: Pending, then send the SAME message plus a note
//!                 ("Telegram unreachable since <time>: <error>")
//!   |-- ok:     row {telegram: Pending, email: Delivered}
//!   `-- failed: row {telegram: Pending, email: Pending}   ("both failing")
//! ```
//!
//! While Telegram is marked unreachable, new messages skip the Telegram attempt and go
//! straight to email, until the backoff clock says a retry is due: then the new alert
//! itself is the probe (no waiting for the background tick).
//!
//! # Queue lifecycle
//!
//! A row in `notifications_v1` is **open** while a channel is `Pending`.
//!
//! 1. Telegram failed: `telegram = Pending`. The background [`Notifier::tick`] retries
//!    Telegram with backoff 1, 2, 4, 8, 16, 30, 30, ... minutes ([`backoff`]).
//! 2. **"Telegram restored" travels in the first message that gets through**
//!    ([`restored_header`]). Whoever sends first after an outage computes the header
//!    *while the outage is still recorded* (a successful send clears it) and puts it
//!    at the top of its own text: the probe alert in `deliver_new`, the first group
//!    of a backlog flush, or the daily heartbeat. So the header is in the very
//!    message that proves Telegram works again, exactly once, and always before the
//!    delayed rows. The pending rows follow, oldest first, each prefixed
//!    `[delayed (originally <time>)]`. To spare the chat (and Telegram's rate limits)
//!    they are **merged** into as few messages as fit in
//!    [`telegram::MAX_TEXT_CHARS`](super::telegram::MAX_TEXT_CHARS) characters, sent
//!    about one per [`FLUSH_PACE`]. Each delivered row becomes `Delivered`, and a
//!    still-pending email for it becomes `NotUsed`.
//! 3. **Bounded work per call.** One flush sends at most [`MAX_FLUSH_GROUPS`]
//!    Telegram messages and one email retry round at most [`MAX_EMAIL_RETRIES`]
//!    emails; the rest continues on the next tick (15 s). A new alert (`handle`) never
//!    flushes the backlog itself: after a probe success it leaves the backlog to the
//!    tick.
//! 4. HTTP 429 from Telegram is not an outage. The notifier never sleeps through a
//!    429 (the client is told not to wait inline): it records the pause
//!    (`Health::rate_limited_until_ms`) via `defer_telegram` and moves on.
//!    No Telegram send (flush, probe, heartbeat) happens before the pause ends; no
//!    `ChannelDown` event, no second "restored" message. A *new alert* during a pause
//!    is still emailed at once (with a note) and queued for Telegram.
//! 5. Telegram rows older than [`TELEGRAM_QUEUE_MAX_AGE`] **that have been attempted
//!    at least once** are marked `Failed` (with an event) and not resent: after a
//!    week an alert is history, and the queue must not grow without bound while
//!    Telegram stays unconfigured or blocked. Rows created "in the future" (clock
//!    stepped backwards) never expire; the attempt condition keeps a clock stepped far
//!    forward from wiping rows that were never tried.
//! 6. Email `Pending` rows (both channels were down) are retried on the same kind
//!    of schedule, then become `Delivered`, or `Failed` after [`MAX_EMAIL_ATTEMPTS`].
//! 7. The owner can *retry now* ([`Notifier::retry_now`], ignores the backoff clock
//!    but not a 429 pause: it then reports "rate limited, retry in N s") or *discard*
//!    ([`Notifier::discard`]).
//!
//! # Wall-clock jumps
//!
//! Retry times are wall-clock milliseconds. Whenever health is read, `next_retry_ms`
//! is clamped to at most `now + backoff(retry_attempt)` (or the rate-limit pause,
//! itself capped at [`MAX_RATE_LIMIT_PAUSE`]) and the clamped value is saved, so a clock stepped backwards cannot
//! postpone retries for longer than one backoff step.
//!
//! If both channels are failing, [`NotifyStatus::both_failing`] is `true`; the
//! dashboard shows a prominent warning. A channel whose stored secrets cannot be
//! decrypted (wrong key file) counts as failing and carries a
//! [`ChannelView::config_error`].
//!
//! # Best effort vs. must succeed
//!
//! On the send path only the **queue-row writes** propagate errors (without the row
//! there is nothing to retry). Health bookkeeping and event-log writes are best effort:
//! a failure is logged and the failover continues, because a broken event log must
//! never stop an alert from reaching the owner.
//!
//! # Concurrency
//!
//! `handle`, `tick`, `retry_now`, `discard` and the heartbeat take one async mutex, so
//! a message arriving while the queue is being flushed waits instead of racing it.
//! Test sends do not take it and never touch health state or the queue.
//!
//! The lock is held only for **bounded work**: at most one Telegram send with its
//! single retry (about 2 x 10 s), one email (at most 60 s), or one flush of at most
//! [`MAX_FLUSH_GROUPS`] messages / [`MAX_EMAIL_RETRIES`] emails. Nothing sleeps
//! through a 429 under the lock. So `handle` returns after the channel timeouts even
//! when a huge backlog is queued. The scheduler calls `handle` through a channel and a
//! consumer task, so a slow send never blocks a check run directly either.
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
    self, ConfigStoreError, SmtpConfig, TelegramConfig, keys, load_display_tz, load_telegram,
};
use super::message::{self, TargetChange, format_time_full, human_duration};
use super::smtp::{self, SMTP_OVERALL_TIMEOUT, SmtpError};
use super::telegram::{ChatInfo, DEFAULT_BASE_URL, MAX_TEXT_CHARS, TelegramClient, TelegramError};
use crate::config::Secret;
use crate::store::codes::{ChannelStatus, EventKind};
use crate::store::events::NewEvent;
use crate::store::schema::NotificationV1;
use crate::store::{Store, StoreError};

/// After this many email attempts (the first one included) a queued email is marked
/// `Failed`.
pub const MAX_EMAIL_ATTEMPTS: u32 = 12;
/// A message still waiting for Telegram after this long is marked `Failed` and not
/// sent any more. Keeps the queue bounded and avoids flooding the chat with
/// week-old alerts.
pub const TELEGRAM_QUEUE_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);
/// Pause between two messages of a backlog flush (Telegram allows about one message
/// per second to the same chat).
pub const FLUSH_PACE: Duration = Duration::from_secs(1);
/// One flush call sends at most this many (merged) Telegram messages.
pub const MAX_FLUSH_GROUPS: usize = 5;
/// One email retry round sends at most this many emails.
pub const MAX_EMAIL_RETRIES: usize = 5;
/// A 429 pause is never trusted for longer than this (also bounds clock-jump stalls).
pub const MAX_RATE_LIMIT_PAUSE: Duration = Duration::from_secs(3600);
const MAX_BACKOFF: Duration = Duration::from_secs(30 * 60);
/// Separator between merged messages.
const MERGE_SEPARATOR: &str = "\n\n";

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
///
/// `#[serde(default)]` makes every missing field fall back to its default when
/// reading, so a later version that adds a field does not reset the stored state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Health {
    /// Set while the channel is failing; the start of the current outage.
    pub unreachable_since_ms: Option<i64>,
    pub last_success_ms: Option<i64>,
    pub last_error: Option<String>,
    pub last_error_ms: Option<i64>,
    /// Failed retries since the outage began; selects the backoff step.
    pub retry_attempt: u32,
    /// Earliest time of the next attempt (backoff after a failure, or the end of a
    /// rate-limit pause).
    pub next_retry_ms: Option<i64>,
    /// End of a Telegram 429 pause. Unlike a backoff, it also holds back the
    /// heartbeat and a forced retry, and a successful send does not clear it early.
    pub rate_limited_until_ms: Option<i64>,
}

impl Health {
    fn due(&self, now_ms: i64) -> bool {
        self.next_retry_ms.is_none_or(|t| now_ms >= t)
    }

    /// Time left of a 429 pause, if one is active.
    pub(super) fn rate_limit_left(&self, now_ms: i64) -> Option<Duration> {
        self.rate_limited_until_ms
            .filter(|&t| t > now_ms)
            .map(|t| elapsed(now_ms, t))
    }

    /// Bound the stored times by what is plausible from `now_ms`, so a wall clock that
    /// was stepped backwards cannot stall retries.
    fn clamped(mut self, now_ms: i64) -> Self {
        let pause_cap = i64::try_from(MAX_RATE_LIMIT_PAUSE.as_millis()).unwrap_or(i64::MAX);
        self.rate_limited_until_ms = self
            .rate_limited_until_ms
            .map(|t| t.min(now_ms.saturating_add(pause_cap)));
        let backoff_ms = i64::try_from(backoff(self.retry_attempt).as_millis()).unwrap_or(i64::MAX);
        let cap = now_ms
            .saturating_add(backoff_ms)
            .max(self.rate_limited_until_ms.unwrap_or(i64::MIN));
        self.next_retry_ms = self.next_retry_ms.map(|t| t.min(cap));
        self
    }
}

/// Channel status for the dashboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelView {
    pub enabled: bool,
    /// All required fields are filled in.
    pub configured: bool,
    /// Set when the stored settings cannot be read, typically because
    /// the key file differs from the key the secrets were saved with (`serve` refuses to
    /// start in that case, so this is a backstop for other callers).
    /// Never contains a secret.
    pub config_error: Option<String>,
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
    /// Enabled and working as far as we know.
    pub fn is_healthy(&self) -> bool {
        self.enabled && !self.is_failing()
    }

    /// Unreachable, or its settings cannot be read.
    pub fn is_failing(&self) -> bool {
        self.unreachable_since_ms.is_some() || self.config_error.is_some()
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

/// Why a Telegram send failed, as far as the failover logic cares.
pub(super) enum TgFailure {
    /// HTTP 429: Telegram works but wants us to slow down. Not an outage.
    RateLimited { retry_after: Duration, text: String },
    /// Anything else: treat the channel as failing.
    Down(String),
}

impl TgFailure {
    pub(super) fn text(&self) -> &str {
        match self {
            TgFailure::RateLimited { text, .. } | TgFailure::Down(text) => text,
        }
    }
}

/// Failures injected by tests, to prove that bookkeeping errors do not stop failover.
#[cfg(test)]
#[derive(Default)]
pub(super) struct Faults {
    pub(super) health_writes: std::sync::atomic::AtomicBool,
    pub(super) event_writes: std::sync::atomic::AtomicBool,
}

pub(super) struct Inner {
    pub(super) store: Store,
    pub(super) key: Secret<[u8; 32]>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) telegram_base_url: String,
    pub(super) telegram_retry_delay: Duration,
    /// Pause between messages of a backlog flush (zero in tests).
    pub(super) flush_pace: Duration,
    /// Overall limit for one email send (short in tests).
    pub(super) smtp_timeout: Duration,
    /// Serialises everything that changes queue or health state.
    pub(super) lock: Mutex<()>,
    /// Time of the last heartbeat attempt (throttles retries after a failure).
    pub(super) heartbeat_attempt: std::sync::Mutex<Option<i64>>,
    #[cfg(test)]
    pub(super) faults: Faults,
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
                flush_pace: FLUSH_PACE,
                smtp_timeout: SMTP_OVERALL_TIMEOUT,
                lock: Mutex::new(()),
                heartbeat_attempt: std::sync::Mutex::new(None),
                #[cfg(test)]
                faults: Faults::default(),
            }),
        }
    }

    /// Change a setting of a freshly built notifier. The `with_*` methods below are
    /// for tests and must be called before the notifier is cloned or shared.
    fn tweak(mut self, change: impl FnOnce(&mut Inner)) -> Self {
        match Arc::get_mut(&mut self.inner) {
            Some(inner) => change(inner),
            None => tracing::error!("Notifier settings must be changed before it is shared"),
        }
        self
    }

    /// Point the Telegram client at another server (tests).
    pub fn with_telegram_base_url(self, base_url: &str, retry_delay: Duration) -> Self {
        self.tweak(|i| {
            i.telegram_base_url = base_url.to_owned();
            i.telegram_retry_delay = retry_delay;
        })
    }

    /// Change the pause between messages of a backlog flush (tests use zero).
    pub fn with_flush_pace(self, pace: Duration) -> Self {
        self.tweak(|i| i.flush_pace = pace)
    }

    /// Change the overall time limit of one email send (tests).
    pub fn with_smtp_timeout(self, timeout: Duration) -> Self {
        self.tweak(|i| i.smtp_timeout = timeout)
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
    /// (they are recorded in the queue); `Err` means the queue itself is broken.
    ///
    /// Waits for the notifier lock, which is only ever held for bounded work (see the
    /// module docs), and itself never waits through a 429 or flushes the backlog: it
    /// returns within the channel timeouts. The scheduler is meant to call it through
    /// a channel and a consumer task.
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

    /// Put the alert into the persistent queue **without sending it now**; the
    /// background task delivers it on its next tick (marked `delayed`).
    ///
    /// Used when the in-memory hand-over to the notifier is full (see
    /// `NotifySink` in `main.rs`): the alert is not lost, only late. Takes no
    /// notifier lock, because it does no sending: inserting one row is atomic.
    pub async fn enqueue(&self, change: TargetChange) -> Result<(), NotifyError> {
        let tz = load_display_tz(self.store()).await;
        let Some(text) = message::render(&change, &tz) else {
            return Ok(());
        };
        let tg_enabled = {
            let cfg = self.telegram_config().await;
            self.enabled(&cfg, keys::TELEGRAM_ENABLED, |c| c.enabled)
                .await
        };
        let email_enabled = {
            let cfg = self.smtp_config().await;
            self.enabled(&cfg, keys::SMTP_ENABLED, |c| c.enabled).await
        };
        let row = new_row(&text, change.at_ms, tg_enabled, email_enabled);
        self.store().insert_notification(row).await?;
        Ok(())
    }

    /// Send an already rendered text through the failover logic, stamped with the
    /// current time (shown as "originally" if the message is delayed). Returns the
    /// queue id.
    pub async fn send_text(&self, text: &str) -> Result<u64, NotifyError> {
        let _guard = self.inner.lock.lock().await;
        self.deliver_new(None, text, self.now()).await
    }

    /// Whether a channel is enabled. When its settings cannot be decrypted we read
    /// the plain `enabled` flag directly, so a broken key still counts as "enabled".
    async fn enabled<T>(
        &self,
        cfg: &Result<T, String>,
        key: &str,
        flag: impl Fn(&T) -> bool,
    ) -> bool {
        match cfg {
            Ok(c) => flag(c),
            Err(_) => self
                .store()
                .get_setting(key)
                .await
                .ok()
                .flatten()
                .is_some_and(|v| v == "true"),
        }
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
        let tg_enabled = self
            .enabled(&tg_cfg, keys::TELEGRAM_ENABLED, |c| c.enabled)
            .await;
        let email_enabled = self
            .enabled(&smtp_cfg, keys::SMTP_ENABLED, |c| c.enabled)
            .await;

        // 0. Write ahead: the alert is in the queue before anything is sent. If the
        //    process dies from here on, the background task delivers it later.
        let mut row = new_row(text, created_ms, tg_enabled, email_enabled);
        if !tg_enabled && !email_enabled {
            tracing::warn!("notification not sent: no channel is enabled");
            return Ok(self.store().insert_notification(row).await?);
        }
        let id = self.store().insert_notification(row.clone()).await?;

        // 1. Telegram first, unless it is down and its next retry is not due yet. When
        //    the retry *is* due, this alert is the probe: no need to wait for the tick.
        let mut tg_note: Option<String> = None; // set when email must step in
        if tg_enabled {
            let health = self.health(Channel::Telegram).await;
            let was_down = health.unreachable_since_ms.is_some();
            if health.due(self.now()) {
                row.telegram_attempts += 1;
                // "Restored" is computed now, while the outage is still recorded, and
                // sent as part of this very message.
                let outgoing = match restored_header(&health, self.now(), &tz) {
                    Some(header) => format!("{header}{MERGE_SEPARATOR}{text}"),
                    None => text.to_owned(),
                };
                let result = match &tg_cfg {
                    Ok(cfg) => self.send_telegram_typed(cfg, &outgoing).await,
                    Err(e) => Err(TgFailure::Down(e.clone())),
                };
                match result {
                    Ok(()) => {
                        self.record_success(Channel::Telegram).await;
                        row.telegram_status = ChannelStatus::Delivered.code();
                        row.email_status = ChannelStatus::NotUsed.code();
                        row.delivered_ms = Some(self.now());
                        self.store().update_notification(id, row).await?;
                        self.event(
                            EventKind::NotificationSent,
                            target_id,
                            format!("notification #{id} delivered via Telegram"),
                        )
                        .await;
                        // If this ended an outage, the backlog is left to the next
                        // tick: a new alert must not wait for it.
                        return Ok(id);
                    }
                    Err(TgFailure::RateLimited { retry_after, text }) => {
                        self.defer_telegram(retry_after, &text).await;
                        row.last_error = Some(format!("telegram: {text}"));
                        tg_note = Some(rate_limit_note(&text));
                    }
                    Err(TgFailure::Down(error)) => {
                        self.record_failure(Channel::Telegram, &error).await;
                        row.last_error = Some(format!("telegram: {error}"));
                        tg_note = Some(self.telegram_note(&tz).await);
                    }
                }
            } else if was_down {
                tg_note = Some(self.telegram_note(&tz).await);
            } else {
                tg_note = Some(rate_limit_note("waiting for the rate limit to end"));
            }
        }

        // 2. Email: the backup if Telegram could not be used, the main channel if
        //    Telegram is off. The row says "email: Pending" before the send starts.
        if email_enabled && (!tg_enabled || tg_note.is_some()) {
            row.email_status = ChannelStatus::Pending.code();
            row.email_attempts += 1;
            self.store().update_notification(id, row.clone()).await?;

            let body = email_body(text, tg_note.as_deref());
            let result = match &smtp_cfg {
                Ok(cfg) => self.send_email(cfg, text, &body).await,
                Err(e) => Err(e.clone()),
            };
            match result {
                Ok(()) => {
                    self.record_success(Channel::Email).await;
                    row.email_status = ChannelStatus::Delivered.code();
                    row.delivered_ms.get_or_insert(self.now());
                    self.store().update_notification(id, row).await?;
                    self.event(
                        EventKind::NotificationSent,
                        target_id,
                        format!("notification #{id}: delivered via email"),
                    )
                    .await;
                }
                Err(error) => {
                    self.record_failure(Channel::Email, &error).await;
                    row.last_error = Some(format!("email: {error}"));
                    self.store().update_notification(id, row).await?;
                    self.event(
                        EventKind::NotificationFailed,
                        target_id,
                        format!("notification #{id}: email delivery failed: {error}"),
                    )
                    .await;
                }
            }
        } else {
            // Only Telegram was involved and it failed: remember the error and the
            // attempt count (the row stays `Pending` for the retry task).
            self.store().update_notification(id, row).await?;
        }
        Ok(id)
    }

    // ------------------------------------------------------- background work

    /// What is wrong with the stored channel settings (empty = nothing). Logs a
    /// warning for each problem. Called when the background task starts, so a wrong
    /// key is visible in the log right after startup.
    pub async fn check_settings(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if let Err(e) = self.telegram_config().await {
            problems.push(e);
        }
        if let Err(e) = self.smtp_config().await {
            problems.push(e);
        }
        for problem in &problems {
            tracing::warn!(
                "{problem}; notifications cannot be sent until the right \
                 key file is restored or the secrets are reset and entered again"
            );
        }
        problems
    }

    /// One round of background work: retry queued messages whose backoff has elapsed.
    /// Bounded: see [`MAX_FLUSH_GROUPS`] and [`MAX_EMAIL_RETRIES`].
    pub async fn tick(&self) -> Result<(), NotifyError> {
        let _guard = self.inner.lock.lock().await;
        self.process_queue(false).await?;
        Ok(())
    }

    /// "Retry now": process the queue immediately, ignoring the backoff clock (but
    /// not a Telegram 429 pause: then Telegram is skipped and the outcome says for how
    /// long). Bounded like [`Notifier::tick`]; press again for the rest.
    pub async fn retry_now(&self) -> Result<RetryOutcome, NotifyError> {
        let _guard = self.inner.lock.lock().await;
        self.process_queue(true).await
    }

    async fn process_queue(&self, force: bool) -> Result<RetryOutcome, NotifyError> {
        let tz = load_display_tz(self.store()).await;
        self.expire_old_telegram_rows().await?;
        let mut outcome = RetryOutcome::Done;
        let tg_health = self.health(Channel::Telegram).await;
        let rows = self.store().open_notifications().await?;
        let tg_pending = rows
            .iter()
            .any(|(_, r)| r.telegram() == ChannelStatus::Pending);
        if tg_health.unreachable_since_ms.is_some() || tg_pending {
            if let Some(left) = tg_health.rate_limit_left(self.now()) {
                // Not even "retry now" overrides what Telegram asked for.
                if force {
                    outcome = RetryOutcome::RateLimited { retry_in: left };
                }
            } else if force || tg_health.due(self.now()) {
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
        Ok(outcome)
    }

    /// Mark Telegram rows older than [`TELEGRAM_QUEUE_MAX_AGE`] as `Failed`.
    async fn expire_old_telegram_rows(&self) -> Result<(), NotifyError> {
        let now = self.now();
        let max_age_ms = i64::try_from(TELEGRAM_QUEUE_MAX_AGE.as_millis()).unwrap_or(i64::MAX);
        for (id, mut row) in self.store().open_notifications().await? {
            // Old enough AND attempted at least once (see the module docs on clock
            // jumps). `created_ms > now` gives a negative age, so it never expires.
            if row.telegram() != ChannelStatus::Pending
                || row.telegram_attempts == 0
                || now.saturating_sub(row.created_ms) <= max_age_ms
            {
                continue;
            }
            row.telegram_status = ChannelStatus::Failed.code();
            row.last_error = Some(format!(
                "telegram: not delivered within {} days, gave up",
                TELEGRAM_QUEUE_MAX_AGE.as_secs() / 86_400
            ));
            self.store().update_notification(id, row).await?;
            tracing::warn!(id, "queued Telegram message expired");
            self.event(
                EventKind::NotificationFailed,
                None,
                format!("notification #{id} expired: not delivered to Telegram in time"),
            )
            .await;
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
                self.reset_health(Channel::Telegram).await;
                return Ok(());
            }
            Err(error) => {
                self.record_failure(Channel::Telegram, &error).await;
                return Ok(());
            }
        };
        self.flush_telegram(&cfg, tz).await
    }

    /// Send the "restored" header (if an outage is being ended) and the pending
    /// Telegram rows, merged into as few messages as possible and paced. At most
    /// [`MAX_FLUSH_GROUPS`] messages per call; the rest waits for the next tick.
    pub(super) async fn flush_telegram(
        &self,
        cfg: &TelegramConfig,
        tz: &TimeZone,
    ) -> Result<(), NotifyError> {
        let mut rows: Vec<_> = self
            .store()
            .open_notifications()
            .await?
            .into_iter()
            .filter(|(_, r)| r.telegram() == ChannelStatus::Pending)
            .collect();

        // The parts to send, in order; `owner[i]` is the row a part belongs to
        // (`None` for the "restored" header).
        let mut parts: Vec<String> = Vec::new();
        let mut owner: Vec<Option<usize>> = Vec::new();
        let health = self.health(Channel::Telegram).await;
        // Computed before the first send: the first successful send clears the outage.
        if let Some(mut text) = restored_header(&health, self.now(), tz) {
            if !rows.is_empty() {
                text.push_str(&format!(
                    "\n{} queued message(s) follow, marked as delayed.",
                    rows.len()
                ));
            }
            parts.push(text);
            owner.push(None);
        }
        for (index, (_, row)) in rows.iter().enumerate() {
            parts.push(format!(
                "[delayed (originally {})] {}",
                format_time_full(row.created_ms, tz),
                row.message
            ));
            owner.push(Some(index));
        }

        let lengths: Vec<usize> = parts.iter().map(|p| p.chars().count()).collect();
        for (n, group) in merge_groups(&lengths, MAX_TEXT_CHARS)
            .iter()
            .take(MAX_FLUSH_GROUPS)
            .enumerate()
        {
            if n > 0 {
                tokio::time::sleep(self.inner.flush_pace).await;
            }
            let text = group
                .iter()
                .map(|&i| parts[i].as_str())
                .collect::<Vec<_>>()
                .join(MERGE_SEPARATOR);
            let batch: Vec<usize> = group.iter().filter_map(|&i| owner[i]).collect();
            for &r in &batch {
                rows[r].1.telegram_attempts += 1;
            }
            match self.send_telegram_typed(cfg, &text).await {
                Ok(()) => {
                    self.record_success(Channel::Telegram).await;
                    for &r in &batch {
                        let (id, row) = &mut rows[r];
                        row.telegram_status = ChannelStatus::Delivered.code();
                        if row.email() == ChannelStatus::Pending {
                            row.email_status = ChannelStatus::NotUsed.code();
                        }
                        row.delivered_ms.get_or_insert(self.now());
                        self.store().update_notification(*id, row.clone()).await?;
                        self.event(
                            EventKind::NotificationSent,
                            None,
                            format!("notification #{id} delivered via Telegram (delayed)"),
                        )
                        .await;
                    }
                }
                Err(failure) => {
                    for &r in &batch {
                        let (id, row) = &mut rows[r];
                        row.last_error = Some(format!("telegram: {}", failure.text()));
                        self.store().update_notification(*id, row.clone()).await?;
                    }
                    match failure {
                        TgFailure::RateLimited { retry_after, text } => {
                            // Not an outage: pause, keep the rest queued.
                            tracing::info!(error = %text, "Telegram rate limit during flush");
                            self.defer_telegram(retry_after, &text).await;
                        }
                        TgFailure::Down(error) => {
                            tracing::info!(error = %error, "Telegram still unreachable");
                            self.record_failure(Channel::Telegram, &error).await;
                        }
                    }
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Retry up to [`MAX_EMAIL_RETRIES`] queued emails, oldest first; stops at the
    /// first failure.
    async fn retry_email(&self, tz: &TimeZone) -> Result<(), NotifyError> {
        let cfg = match self.smtp_config().await {
            Ok(cfg) if cfg.enabled => cfg,
            Ok(_) => {
                self.discard_channel_rows(Channel::Email).await?;
                return Ok(());
            }
            Err(error) => {
                self.record_failure(Channel::Email, &error).await;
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
        for (id, mut row) in rows.into_iter().take(MAX_EMAIL_RETRIES) {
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
            row.email_attempts += 1;
            match self
                .send_email(&cfg, &row.message, &email_body(&text, note.as_deref()))
                .await
            {
                Ok(()) => {
                    row.email_status = ChannelStatus::Delivered.code();
                    row.delivered_ms.get_or_insert(self.now());
                    self.store().update_notification(id, row).await?;
                    self.record_success(Channel::Email).await;
                    self.event(
                        EventKind::NotificationSent,
                        None,
                        format!("notification #{id} delivered via email (delayed)"),
                    )
                    .await;
                }
                Err(error) => {
                    row.last_error = Some(format!("email: {error}"));
                    let gave_up = row.email_attempts >= MAX_EMAIL_ATTEMPTS;
                    if gave_up {
                        row.email_status = ChannelStatus::Failed.code();
                    }
                    let attempts = row.email_attempts;
                    self.store().update_notification(id, row).await?;
                    self.record_failure(Channel::Email, &error).await;
                    if gave_up {
                        self.event(
                            EventKind::NotificationFailed,
                            None,
                            format!(
                                "notification #{id}: email given up after {attempts} attempts: {error}"
                            ),
                        )
                        .await;
                    }
                    break;
                }
            }
        }
        Ok(())
    }

    /// Mark every pending row of `channel` as `Discarded` (channel was disabled),
    /// logging each one.
    async fn discard_channel_rows(&self, channel: Channel) -> Result<(), NotifyError> {
        for (id, mut row) in self.store().open_notifications().await? {
            let status = match channel {
                Channel::Telegram => &mut row.telegram_status,
                Channel::Email => &mut row.email_status,
            };
            if *status == ChannelStatus::Pending.code() {
                *status = ChannelStatus::Discarded.code();
                self.store().update_notification(id, row).await?;
                tracing::warn!(
                    id,
                    channel = channel.label(),
                    "queued message discarded: channel disabled"
                );
                self.event(
                    EventKind::NotificationDiscarded,
                    None,
                    format!(
                        "notification #{id} discarded: {} was disabled",
                        channel.label()
                    ),
                )
                .await;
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
            EventKind::NotificationDiscarded,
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
        let tg_res = self.telegram_config().await;
        let smtp_res = self.smtp_config().await;
        let tg_enabled = self
            .enabled(&tg_res, keys::TELEGRAM_ENABLED, |c| c.enabled)
            .await;
        let smtp_enabled = self
            .enabled(&smtp_res, keys::SMTP_ENABLED, |c| c.enabled)
            .await;
        // An unreadable config means a secret *was* stored, so it counts as configured.
        let tg_configured = tg_res.as_ref().map_or(true, TelegramConfig::is_complete);
        let smtp_configured = smtp_res.as_ref().map_or(true, SmtpConfig::is_complete);

        let view = |enabled: bool,
                    configured: bool,
                    config_error: Option<String>,
                    h: Health,
                    queued: usize| ChannelView {
            enabled,
            configured,
            config_error,
            unreachable_since_ms: h.unreachable_since_ms,
            last_success_ms: h.last_success_ms,
            last_error: h.last_error,
            last_error_ms: h.last_error_ms,
            next_retry_ms: h.next_retry_ms,
            queued,
        };
        let telegram = view(
            tg_enabled,
            tg_configured,
            tg_res.err(),
            self.health(Channel::Telegram).await,
            queued(NotificationV1::telegram),
        );
        let email = view(
            smtp_enabled,
            smtp_configured,
            smtp_res.err(),
            self.health(Channel::Email).await,
            queued(NotificationV1::email),
        );
        let tg_bad = telegram.enabled && telegram.is_failing();
        let email_bad = email.enabled && email.is_failing();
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

    /// Send through Telegram; the error is a plain string (for test sends, heartbeat).
    pub(super) async fn send_telegram(
        &self,
        cfg: &TelegramConfig,
        text: &str,
    ) -> Result<(), String> {
        self.send_telegram_typed(cfg, text)
            .await
            .map_err(|f| f.text().to_owned())
    }

    /// Send through Telegram, keeping the difference between "rate limited" and
    /// "failed" that the failover logic needs.
    pub(super) async fn send_telegram_typed(
        &self,
        cfg: &TelegramConfig,
        text: &str,
    ) -> Result<(), TgFailure> {
        let client = TelegramClient::new(cfg, &self.inner.telegram_base_url)
            .map_err(|e| TgFailure::Down(e.to_string()))?
            .with_retry_delay(self.inner.telegram_retry_delay)
            // Never sleep through a 429 under the notifier lock: defer instead.
            .with_max_inline_wait(Duration::ZERO);
        client
            .send_message(text)
            .await
            .map_err(|e: TelegramError| match e {
                TelegramError::RateLimited { retry_after } => TgFailure::RateLimited {
                    retry_after,
                    text: e.to_string(),
                },
                other => TgFailure::Down(other.to_string()),
            })
    }

    async fn send_email(&self, cfg: &SmtpConfig, text: &str, body: &str) -> Result<(), String> {
        let first_line = text.lines().next().unwrap_or("");
        let subject: String = format!("[pingwin] {first_line}")
            .chars()
            .take(150)
            .collect();
        smtp::send_email_with_timeout(cfg, &subject, body, self.inner.smtp_timeout)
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

    pub(super) async fn health(&self, channel: Channel) -> Health {
        let health = match self.store().get_setting(channel.health_key()).await {
            Ok(Some(json)) => serde_json::from_str(&json).unwrap_or_else(|e| {
                tracing::warn!(error = %e, "unreadable channel health, starting fresh");
                Health::default()
            }),
            _ => Health::default(),
        };
        // Stored retry times from the "future" are pulled back and the fix is saved, so
        // the clamped time stays put while the clock catches up (a clamp relative to
        // `now` alone would move away with every read).
        let clamped = health.clone().clamped(self.now());
        if clamped != health {
            self.save_health_logged(channel, &clamped).await;
        }
        clamped
    }

    async fn save_health(&self, channel: Channel, health: &Health) -> Result<(), NotifyError> {
        #[cfg(test)]
        if self
            .inner
            .faults
            .health_writes
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StoreError::Migration("injected health write failure".into()).into());
        }
        // Serialising plain data cannot fail; an empty string would read back as default.
        let json = serde_json::to_string(health).unwrap_or_default();
        self.store()
            .set_setting(channel.health_key(), &json)
            .await?;
        Ok(())
    }

    /// Best effort, like all health bookkeeping.
    async fn reset_health(&self, channel: Channel) {
        self.save_health_logged(channel, &Health::default()).await;
    }

    async fn save_health_logged(&self, channel: Channel, health: &Health) {
        if let Err(e) = self.save_health(channel, health).await {
            tracing::error!(error = %e, channel = channel.label(), "could not save channel health");
        }
    }

    /// A send succeeded. If the channel was down, this ends the outage and writes a
    /// `ChannelRestored` event. Best effort: a storage error is logged, not returned,
    /// so it cannot stop a failover.
    pub(super) async fn record_success(&self, channel: Channel) {
        let now = self.now();
        let mut h = self.health(channel).await;
        let was_down = h.unreachable_since_ms.take();
        h.last_success_ms = Some(now);
        h.last_error = None;
        h.last_error_ms = None;
        h.retry_attempt = 0;
        // A 429 pause that is still running survives a success (it is Telegram's
        // request, not our backoff).
        h.rate_limited_until_ms = h.rate_limited_until_ms.filter(|&t| t > now);
        h.next_retry_ms = h.rate_limited_until_ms;
        if let Err(e) = self.save_health(channel, &h).await {
            tracing::error!(error = %e, channel = channel.label(), "could not save channel health");
            return;
        }
        if let Some(since) = was_down {
            let outage = human_duration(elapsed(since, now));
            self.event(
                EventKind::ChannelRestored,
                None,
                format!("{} restored after {outage}", channel.label()),
            )
            .await;
        }
    }

    /// A send failed. The first failure of an outage marks the channel unreachable
    /// and writes a `ChannelDown` event; later ones advance the backoff. Best effort.
    async fn record_failure(&self, channel: Channel, error: &str) {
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
        if let Err(e) = self.save_health(channel, &h).await {
            tracing::error!(error = %e, channel = channel.label(), "could not save channel health");
            return;
        }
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
    }

    /// Telegram answered 429: it is alive but wants a pause. Remember when to try
    /// again, **without** marking the channel unreachable (no `ChannelDown` event, no
    /// "restored" message later).
    pub(super) async fn defer_telegram(&self, retry_after: Duration, error: &str) {
        let now = self.now();
        let mut h = self.health(Channel::Telegram).await;
        let wait =
            i64::try_from(retry_after.min(MAX_RATE_LIMIT_PAUSE).as_millis()).unwrap_or(i64::MAX);
        h.next_retry_ms = Some(now.saturating_add(wait));
        h.rate_limited_until_ms = h.next_retry_ms;
        h.last_error = Some(error.to_owned());
        h.last_error_ms = Some(now);
        self.save_health_logged(Channel::Telegram, &h).await;
    }

    /// Write an event; a failure to write it is logged, never propagated, so the
    /// event log cannot block a notification.
    pub(super) async fn event(&self, kind: EventKind, target_id: Option<u32>, text: String) {
        #[cfg(test)]
        if self
            .inner
            .faults
            .event_writes
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            tracing::error!("could not write event: injected failure");
            return;
        }
        if let Err(e) = self
            .store()
            .append_event(NewEvent::plain(self.now(), target_id, kind, text))
            .await
        {
            tracing::error!(error = %e, "could not write event");
        }
    }
}

/// A fresh queue row with nothing attempted yet. Telegram is the first channel;
/// email takes over as the main channel only when Telegram is off.
fn new_row(text: &str, created_ms: i64, tg_enabled: bool, email_enabled: bool) -> NotificationV1 {
    let status = |pending: bool| {
        if pending {
            ChannelStatus::Pending
        } else {
            ChannelStatus::NotUsed
        }
        .code()
    };
    NotificationV1 {
        message: text.to_owned(),
        created_ms,
        telegram_status: status(tg_enabled),
        email_status: status(!tg_enabled && email_enabled),
        telegram_attempts: 0,
        email_attempts: 0,
        last_error: (!tg_enabled && !email_enabled)
            .then(|| "no notification channel is enabled".to_owned()),
        delivered_ms: None,
    }
}

/// Result of [`Notifier::retry_now`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryOutcome {
    Done,
    /// Telegram asked us to pause (HTTP 429); it was not tried.
    RateLimited {
        retry_in: Duration,
    },
}

impl std::fmt::Display for RetryOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RetryOutcome::Done => write!(f, "done"),
            RetryOutcome::RateLimited { retry_in } => {
                write!(f, "rate limited, retry in {} s", retry_in.as_secs().max(1))
            }
        }
    }
}

/// `Telegram restored after 2h 13m (unreachable since 14:02 UTC)`, if `health` still
/// records an outage. Must be computed **before** the send that ends the outage, and
/// sent inside that send's text (a successful send clears the outage).
pub(super) fn restored_header(health: &Health, now_ms: i64, tz: &TimeZone) -> Option<String> {
    let since = health.unreachable_since_ms?;
    Some(format!(
        "Telegram restored after {} (unreachable since {})",
        human_duration(elapsed(since, now_ms)),
        format_time_full(since, tz)
    ))
}

/// Email body: the message, plus the Telegram note when failing over.
fn email_body(text: &str, note: Option<&str>) -> String {
    match note {
        Some(note) => format!("{text}\n\n--\n{note}\n"),
        None => format!("{text}\n"),
    }
}

fn rate_limit_note(detail: &str) -> String {
    format!("Telegram is rate limiting requests ({detail}); this alert is queued for Telegram")
}

/// Greedy grouping of messages (given by their lengths in characters) into as few
/// Telegram messages as possible: each group, joined with [`MERGE_SEPARATOR`], stays
/// within `limit` characters. A single part longer than the limit gets a group of its
/// own (the Telegram client truncates it). Returns the part indexes of each group.
fn merge_groups(lengths: &[usize], limit: usize) -> Vec<Vec<usize>> {
    let separator = MERGE_SEPARATOR.chars().count();
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut current_len = 0;
    for (index, &len) in lengths.iter().enumerate() {
        match groups.last_mut() {
            Some(group) if current_len + separator + len <= limit => {
                group.push(index);
                current_len += separator + len;
            }
            _ => {
                groups.push(vec![index]);
                current_len = len;
            }
        }
    }
    groups
}

fn elapsed(start_ms: i64, end_ms: i64) -> Duration {
    Duration::from_millis(u64::try_from(end_ms.saturating_sub(start_ms)).unwrap_or(0))
}

#[cfg(test)]
mod tests;
