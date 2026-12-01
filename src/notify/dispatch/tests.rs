//! End-to-end tests of the notifier against a mock Telegram server (wiremock) and a
//! tiny in-process SMTP server.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use wiremock::matchers::{method, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::notify::config::{TlsMode, save_smtp, save_telegram};
use crate::notify::heartbeat::{Summary, SummarySource, TargetSummary};
use crate::notify::message::{Change, SubjectChange};
use crate::notify::test_support::{Behavior, FakeSmtp};
use crate::state::State;
use crate::store::codes::{FailureReason, SubjectKind};

const TOKEN: &str = "123456:SECRET-bot-token";
/// The leak test's own token. The `log` capture is process-global, so lines of
/// other tests running in parallel land in it; a token unique to the leak test
/// means those lines can never be mistaken for a leak.
const LEAK_TOKEN: &str = "987654:LEAKCHECK-only-in-secrets-test";
const SMTP_PASSWORD: &str = "smtp-secret-pw";
/// 2026-11-30 14:00:00 UTC
const T0: i64 = 1_796_047_200_000;

struct FakeClock(AtomicI64);

impl FakeClock {
    fn advance_secs(&self, secs: i64) {
        self.0.fetch_add(secs * 1000, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Fx {
    _dir: tempfile::TempDir,
    store: Store,
    notifier: Notifier,
    tg: MockServer,
    smtp: FakeSmtp,
    clock: Arc<FakeClock>,
}

fn key() -> Secret<[u8; 32]> {
    Secret::new([7; 32])
}

fn tg_config(enabled: bool) -> TelegramConfig {
    tg_config_with(enabled, TOKEN)
}

fn tg_config_with(enabled: bool, token: &str) -> TelegramConfig {
    TelegramConfig {
        enabled,
        bot_token: Some(Secret::new(token.into())),
        chat_id: "42".into(),
        proxy_url: None,
    }
}

fn smtp_config(enabled: bool, port: u16) -> SmtpConfig {
    SmtpConfig {
        enabled,
        host: "127.0.0.1".into(),
        port,
        tls: TlsMode::None,
        username: "user".into(),
        password: Some(Secret::new(SMTP_PASSWORD.into())),
        from: "pingwin@example.org".into(),
        to: "owner@example.org".into(),
    }
}

async fn fixture(tg_enabled: bool, email_enabled: bool) -> Fx {
    fixture_with_token(tg_enabled, email_enabled, TOKEN).await
}

async fn fixture_with_token(tg_enabled: bool, email_enabled: bool, token: &str) -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("pingwin.redb")).unwrap();
    let tg = MockServer::start().await;
    let smtp = FakeSmtp::start(Behavior::Accept).await;
    save_telegram(&store, &key(), &tg_config_with(tg_enabled, token))
        .await
        .unwrap();
    save_smtp(&store, &key(), &smtp_config(email_enabled, smtp.port()))
        .await
        .unwrap();
    let clock = Arc::new(FakeClock(AtomicI64::new(T0)));
    let notifier = Notifier::with_clock(store.clone(), key(), clock.clone())
        .with_telegram_base_url(&tg.uri(), Duration::ZERO)
        .with_flush_pace(Duration::ZERO);
    let fx = Fx {
        _dir: dir,
        store,
        notifier,
        tg,
        smtp,
        clock,
    };
    fx.tg_up().await;
    fx
}

/// Telegram HTML back to plain text (bold tags dropped, entities decoded), so the
/// older tests can keep comparing against the plain wording.
fn unhtml(html: &str) -> String {
    html.replace("<b>", "")
        .replace("</b>", "")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

impl Fx {
    async fn tg_up(&self) {
        self.tg.reset().await;
        Mock::given(method("POST"))
            .and(path_regex(r"/bot.*/sendMessage"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"ok": true, "result": {"message_id": 1}})),
            )
            .mount(&self.tg)
            .await;
    }

    async fn tg_down(&self) {
        self.tg.reset().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(502).set_body_string("bad gateway"))
            .mount(&self.tg)
            .await;
    }

    /// Texts of the `sendMessage` requests the mock server received since the last
    /// `tg_up` / `tg_down`.
    /// Telegram message texts as the bot API received them, penguin prefix removed
    /// (see `tg_raw_texts` and `every_message_carries_the_penguin_prefix`).
    async fn tg_texts(&self) -> Vec<String> {
        self.tg_raw_texts()
            .await
            .into_iter()
            .map(|t| unhtml(t.strip_prefix(PREFIX).unwrap_or(&t)))
            .collect()
    }

    /// `sendMessage` bodies as the bot API received them (HTML, prefix included).
    async fn tg_raw_texts(&self) -> Vec<String> {
        self.tg
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| {
                let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
                body["text"].as_str().unwrap().to_owned()
            })
            .collect()
    }

    async fn rows(&self) -> Vec<(u64, NotificationV1)> {
        let mut rows = self.store.recent_notifications(100).await.unwrap();
        rows.reverse();
        rows
    }

    async fn events(&self) -> Vec<(EventKind, String)> {
        // `events_between` is newest first; tests read oldest first.
        let mut events = self
            .store
            .events_between(0, i64::MAX, usize::MAX)
            .await
            .unwrap();
        events.reverse();
        events.into_iter().map(|e| (e.kind, e.message)).collect()
    }

    fn change(&self, name: &str) -> TargetChange {
        let at = self.clock.now_ms();
        TargetChange {
            target_id: 1,
            target_name: name.into(),
            at_ms: at,
            subjects: vec![
                SubjectChange {
                    kind: SubjectKind::Ping,
                    change: Change::Current(State::Online),
                },
                SubjectChange {
                    kind: SubjectKind::Https,
                    change: Change::Offline {
                        reason: FailureReason::HandshakeReset,
                        failing_since_ms: at,
                        offline_since_ms: at,
                    },
                },
            ],
        }
    }
}

#[test]
fn backoff_schedule() {
    let mins: Vec<u64> = (0..8).map(|n| backoff(n).as_secs() / 60).collect();
    assert_eq!(mins, vec![1, 2, 4, 8, 16, 30, 30, 30]);
    // Huge attempt counts neither overflow nor exceed the cap.
    assert_eq!(backoff(u32::MAX), Duration::from_secs(30 * 60));
}

#[tokio::test]
async fn telegram_ok() {
    let fx = fixture(true, true).await;
    fx.notifier.handle(fx.change("ie-node")).await.unwrap();

    assert_eq!(
        fx.tg_texts().await,
        vec!["ie-node: ping OK, https OFFLINE (handshake_reset) since 14:00 UTC"]
    );
    assert!(fx.smtp.messages().is_empty());
    let rows = fx.rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1.telegram(), ChannelStatus::Delivered);
    assert_eq!(rows[0].1.email(), ChannelStatus::NotUsed);
    assert!(!rows[0].1.is_open());

    let status = fx.notifier.status().await.unwrap();
    assert!(status.telegram.is_healthy());
    assert_eq!(status.telegram.last_success_ms, Some(T0));
    assert!(!status.both_failing);
}

#[tokio::test]
async fn nothing_notifiable_sends_nothing() {
    let fx = fixture(true, true).await;
    let mut change = fx.change("n");
    change
        .subjects
        .retain(|s| matches!(s.change, Change::Current(_)));
    fx.notifier.handle(change).await.unwrap();
    assert!(fx.tg_texts().await.is_empty());
    assert!(fx.rows().await.is_empty());
}

#[tokio::test]
async fn telegram_down_sends_email_with_outage_note_and_queues() {
    let fx = fixture(true, true).await;
    fx.tg_down().await;
    fx.notifier.handle(fx.change("ie-node")).await.unwrap();

    // The same message went out by email, with the Telegram outage note.
    let mails = fx.smtp.messages();
    assert_eq!(mails.len(), 1);
    assert!(mails[0].contains("ie-node: ping OK, https OFFLINE (handshake_reset)"));
    assert!(
        mails[0].contains("Telegram unreachable since 2026-11-30 14:00 UTC: "),
        "{}",
        mails[0]
    );
    assert!(mails[0].contains("502"), "{}", mails[0]);
    assert!(!mails[0].contains(TOKEN));
    // Telegram was tried twice (initial try plus one retry).
    assert_eq!(fx.tg_texts().await.len(), 2);

    // Queue row: telegram pending, email delivered.
    let rows = fx.rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1.telegram(), ChannelStatus::Pending);
    assert_eq!(rows[0].1.email(), ChannelStatus::Delivered);
    assert!(rows[0].1.is_open());

    // Channel marked unreachable, event written.
    let status = fx.notifier.status().await.unwrap();
    assert_eq!(status.telegram.unreachable_since_ms, Some(T0));
    assert_eq!(status.telegram.queued, 1);
    assert!(status.email.is_healthy());
    assert!(!status.both_failing);
    let events = fx.events().await;
    assert!(
        events
            .iter()
            .any(|(k, m)| *k == EventKind::ChannelDown && m.contains("Telegram unreachable since")),
        "{events:?}"
    );
}

#[tokio::test]
async fn telegram_recovery_flushes_queue_with_restored_message_first() {
    let fx = fixture(true, true).await;
    fx.tg_down().await;
    fx.notifier.handle(fx.change("alpha")).await.unwrap();
    fx.clock.advance_secs(30);
    fx.notifier.handle(fx.change("beta")).await.unwrap();
    // While marked unreachable, Telegram is not tried again for each new message.
    assert_eq!(fx.tg_texts().await.len(), 2);
    assert_eq!(fx.smtp.messages().len(), 2);

    // Telegram is back, but the 1 minute backoff has not elapsed: nothing happens.
    fx.tg_up().await;
    fx.notifier.tick().await.unwrap();
    assert!(fx.tg_texts().await.is_empty());

    fx.clock.advance_secs(90);
    fx.notifier.tick().await.unwrap();
    // One message per queued alert, oldest first; the restored notice tops the first.
    let texts = fx.tg_texts().await;
    assert_eq!(texts.len(), 2, "{texts:?}");
    assert!(
        texts[0].starts_with("Telegram restored after 2m"),
        "{texts:?}"
    );
    assert!(texts[0].contains("unreachable since 2026-11-30 14:00 UTC"));
    assert!(texts[0].contains("2 queued message(s) follow"));
    assert!(
        texts[0].ends_with("[delayed (originally 2026-11-30 14:00 UTC)] alpha: ping OK, https OFFLINE (handshake_reset) since 14:00 UTC"),
        "{}",
        texts[0]
    );
    assert!(
        texts[1].starts_with("[delayed (originally 2026-11-30 14:00 UTC)] beta:"),
        "{}",
        texts[1]
    );

    for (_, row) in fx.rows().await {
        assert_eq!(row.telegram(), ChannelStatus::Delivered);
        assert!(!row.is_open());
    }
    let status = fx.notifier.status().await.unwrap();
    assert!(status.telegram.is_healthy());
    assert_eq!(status.telegram.queued, 0);
    let events = fx.events().await;
    assert!(
        events
            .iter()
            .any(|(k, m)| *k == EventKind::ChannelRestored && m.contains("restored after 2m")),
        "{events:?}"
    );

    // A second tick has nothing left to do.
    fx.notifier.tick().await.unwrap();
    assert_eq!(fx.tg_texts().await.len(), 2);
}

#[tokio::test]
async fn failed_retry_backs_off_further() {
    let fx = fixture(true, true).await;
    fx.tg_down().await;
    fx.notifier.handle(fx.change("alpha")).await.unwrap();

    fx.clock.advance_secs(61);
    fx.notifier.tick().await.unwrap();
    let status = fx.notifier.status().await.unwrap();
    assert_eq!(status.telegram.unreachable_since_ms, Some(T0));
    // First retry waited 1 min, the next waits 2 min.
    assert_eq!(status.telegram.next_retry_ms, Some(T0 + 61_000 + 120_000));
    assert_eq!(status.telegram.queued, 1);

    // retry_now ignores the backoff clock.
    fx.tg_up().await;
    fx.notifier.retry_now().await.unwrap();
    assert_eq!(fx.tg_texts().await.len(), 1); // restored line on top of the delayed row
    assert!(fx.notifier.status().await.unwrap().telegram.is_healthy());
}

#[tokio::test]
async fn both_channels_down_keeps_message_queued_for_both() {
    let fx = fixture(true, true).await;
    fx.tg_down().await;
    fx.smtp.set_behavior(Behavior::RejectAuth);
    fx.notifier.handle(fx.change("ie-node")).await.unwrap();

    let rows = fx.rows().await;
    assert_eq!(rows[0].1.telegram(), ChannelStatus::Pending);
    assert_eq!(rows[0].1.email(), ChannelStatus::Pending);
    let last_error = rows[0].1.last_error.clone().unwrap();
    assert!(
        last_error.starts_with("email: SMTP auth failed"),
        "{last_error}"
    );

    let status = fx.notifier.status().await.unwrap();
    assert!(status.both_failing);
    assert_eq!(status.telegram.queued, 1);
    assert_eq!(status.email.queued, 1);
    assert!(status.email.unreachable_since_ms.is_some());

    // Email comes back first: the queued message goes out by email, marked delayed,
    // still with the Telegram note. Telegram stays pending.
    fx.smtp.set_behavior(Behavior::Accept);
    fx.clock.advance_secs(61);
    fx.notifier.tick().await.unwrap();
    let mails = fx.smtp.messages();
    assert_eq!(mails.len(), 1);
    assert!(mails[0].contains("[delayed (originally 2026-11-30 14:00 UTC)] ie-node:"));
    assert!(mails[0].contains("Telegram unreachable since"));
    let rows = fx.rows().await;
    assert_eq!(rows[0].1.email(), ChannelStatus::Delivered);
    assert_eq!(rows[0].1.telegram(), ChannelStatus::Pending);
    assert!(!fx.notifier.status().await.unwrap().both_failing);
}

#[tokio::test]
async fn telegram_delivery_cancels_pending_email() {
    let fx = fixture(true, true).await;
    fx.tg_down().await;
    fx.smtp.set_behavior(Behavior::RejectAuth);
    fx.notifier.handle(fx.change("ie-node")).await.unwrap();

    fx.tg_up().await;
    fx.clock.advance_secs(61);
    fx.notifier.tick().await.unwrap();
    let rows = fx.rows().await;
    assert_eq!(rows[0].1.telegram(), ChannelStatus::Delivered);
    assert_eq!(rows[0].1.email(), ChannelStatus::NotUsed);
    assert!(!rows[0].1.is_open());
}

#[tokio::test]
async fn email_only_setup() {
    let fx = fixture(false, true).await;
    fx.notifier.handle(fx.change("ie-node")).await.unwrap();
    assert!(fx.tg_texts().await.is_empty());
    assert_eq!(fx.smtp.messages().len(), 1);
    assert!(!fx.smtp.messages()[0].contains("Telegram unreachable"));
    let rows = fx.rows().await;
    assert_eq!(rows[0].1.telegram(), ChannelStatus::NotUsed);
    assert_eq!(rows[0].1.email(), ChannelStatus::Delivered);
}

#[tokio::test]
async fn no_channel_enabled_is_recorded() {
    let fx = fixture(false, false).await;
    fx.notifier.handle(fx.change("ie-node")).await.unwrap();
    let rows = fx.rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].1.last_error.as_deref(),
        Some("no notification channel is enabled")
    );
    assert!(!rows[0].1.is_open());
}

#[tokio::test]
async fn discard_removes_message_from_queue() {
    let fx = fixture(true, false).await;
    fx.tg_down().await;
    fx.notifier.handle(fx.change("ie-node")).await.unwrap();
    let id = fx.rows().await[0].0;
    assert!(fx.notifier.discard(id).await.unwrap());
    assert!(!fx.notifier.discard(id).await.unwrap(), "already closed");
    assert!(!fx.notifier.discard(999).await.unwrap());
    let rows = fx.rows().await;
    assert_eq!(rows[0].1.telegram(), ChannelStatus::Discarded);
    assert_eq!(fx.notifier.status().await.unwrap().telegram.queued, 0);
    assert_eq!(rows.len(), 1, "a discarded message stays in the history");

    // Recovery now sends only the "restored" message.
    fx.tg_up().await;
    fx.notifier.retry_now().await.unwrap();
    let texts = fx.tg_texts().await;
    assert_eq!(texts.len(), 1);
    assert!(texts[0].starts_with("Telegram restored"));
}

#[tokio::test]
async fn disabling_telegram_discards_its_queue() {
    let fx = fixture(true, false).await;
    fx.tg_down().await;
    fx.notifier.handle(fx.change("ie-node")).await.unwrap();
    save_telegram(&fx.store, &key(), &tg_config(false))
        .await
        .unwrap();
    fx.notifier.retry_now().await.unwrap();
    let rows = fx.rows().await;
    assert_eq!(rows[0].1.telegram(), ChannelStatus::Discarded);
    assert!(
        fx.notifier
            .status()
            .await
            .unwrap()
            .telegram
            .unreachable_since_ms
            .is_none()
    );
}

// ---------------------------------------------------------------- test sends

#[tokio::test]
async fn test_messages_bypass_failover_and_queue() {
    let fx = fixture(false, false).await;

    // Unsaved config: not stored anywhere, channel even disabled.
    let outcome = fx
        .notifier
        .send_test(TestChannel::Telegram(tg_config(false)))
        .await;
    assert!(outcome.ok, "{outcome:?}");
    assert_eq!(fx.tg_texts().await.len(), 1);
    assert!(fx.tg_texts().await[0].starts_with("pingwin test message"));

    let outcome = fx
        .notifier
        .send_test(TestChannel::Email(smtp_config(false, fx.smtp.port())))
        .await;
    assert!(outcome.ok, "{outcome:?}");
    assert_eq!(fx.smtp.messages().len(), 1);

    // A failing test reports the exact error, sends no email, queues nothing and does
    // not mark the channel unreachable.
    fx.tg_down().await;
    let outcome = fx
        .notifier
        .send_test(TestChannel::Telegram(tg_config(true)))
        .await;
    assert!(!outcome.ok);
    assert!(outcome.error.unwrap().contains("502"));
    assert_eq!(fx.smtp.messages().len(), 1);

    fx.smtp.set_behavior(Behavior::RejectAuth);
    let outcome = fx
        .notifier
        .send_test(TestChannel::Email(smtp_config(true, fx.smtp.port())))
        .await;
    assert!(outcome.error.unwrap().starts_with("SMTP auth failed"));

    assert!(fx.rows().await.is_empty());
    let status = fx.notifier.status().await.unwrap();
    assert!(status.telegram.unreachable_since_ms.is_none());
    assert!(status.email.unreachable_since_ms.is_none());
    let tests = fx
        .events()
        .await
        .into_iter()
        .filter(|(k, _)| *k == EventKind::TestMessage)
        .count();
    assert_eq!(tests, 4);
}

/// The decoded `Subject:` of a received mail (non-ASCII subjects are sent as
/// RFC 2047 base64 "encoded words", possibly folded over several lines).
fn mail_subject(mail: &str) -> String {
    use base64::prelude::*;
    let mut subject = String::new();
    let mut in_subject = false;
    for line in mail.lines() {
        if let Some(rest) = line.strip_prefix("Subject:") {
            in_subject = true;
            subject.push_str(rest.trim());
        } else if in_subject && line.starts_with(char::is_whitespace) {
            subject.push(' ');
            subject.push_str(line.trim());
        } else {
            in_subject = false;
        }
    }
    subject
        .split(' ')
        .map(|word| {
            word.strip_prefix("=?utf-8?b?")
                .and_then(|w| w.strip_suffix("?="))
                .and_then(|b| BASE64_STANDARD.decode(b).ok())
                .map_or_else(
                    || format!("{word} "),
                    |bytes| String::from_utf8_lossy(&bytes).into_owned(),
                )
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

#[tokio::test]
async fn every_message_carries_the_penguin_prefix() {
    let fx = fixture(true, true).await;
    // Telegram: a test message and an alert, both through the one send path.
    let outcome = fx
        .notifier
        .send_test(TestChannel::Telegram(tg_config(true)))
        .await;
    assert!(outcome.ok, "{outcome:?}");
    fx.notifier.handle(fx.change("ie-node")).await.unwrap();
    let raw = fx.tg_raw_texts().await;
    assert_eq!(raw.len(), 2);
    assert!(raw.iter().all(|t| t.starts_with("🐧 ")), "{raw:?}");
    // The limit still holds with the prefix.
    assert!(raw.iter().all(|t| t.chars().count() <= 4096));

    // Email: only the subject gets the prefix.
    let outcome = fx.notifier.test_failover(None).await;
    assert!(outcome.ok, "{outcome:?}");
    let mails = fx.smtp.messages();
    let subject = mail_subject(&mails[0]);
    // (Whitespace between encoded words is not significant, so only the order is checked.)
    assert!(
        subject.starts_with('🐧') && subject[4..].trim_start().starts_with("[pingwin]"),
        "{subject}"
    );
}

#[tokio::test]
async fn test_failover_sends_email_with_note_only() {
    let fx = fixture(true, true).await;
    let outcome = fx.notifier.test_failover(None).await;
    assert!(outcome.ok, "{outcome:?}");
    let mails = fx.smtp.messages();
    assert_eq!(mails.len(), 1);
    assert!(mails[0].contains("failover test"));
    assert!(
        mails[0].contains("Telegram unreachable since 2026-11-30 14:00 UTC: simulated failure")
    );
    assert!(fx.tg_texts().await.is_empty());
    assert!(fx.rows().await.is_empty());
    assert!(fx.notifier.status().await.unwrap().telegram.is_healthy());
}

#[tokio::test]
async fn wrong_encryption_key_does_not_lose_the_alert() {
    let fx = fixture(true, true).await;
    // Same database, different key: secrets cannot be decrypted.
    let other = Notifier::with_clock(
        fx.store.clone(),
        Secret::new([9; 32]),
        fx.clock.clone() as Arc<dyn Clock>,
    );
    other.handle(fx.change("ie-node")).await.unwrap();
    let rows = fx.rows().await;
    assert_eq!(rows.len(), 1, "the message is still queued");
    assert!(rows[0].1.is_open());
    let error = rows[0].1.last_error.clone().unwrap();
    assert!(error.contains("encryption key"), "{error}");

    // The dashboard sees the problem instead of a silently "healthy" channel.
    let status = other.status().await.unwrap();
    for view in [&status.telegram, &status.email] {
        let e = view.config_error.as_deref().expect("config error is shown");
        assert!(e.contains("encryption key"), "{e}");
        assert!(view.is_failing());
    }
    assert!(status.both_failing);
    // The right key shows no error.
    let ok = fx.notifier.status().await.unwrap();
    assert!(ok.telegram.config_error.is_none() && ok.email.config_error.is_none());
    // The startup check reports it (and logs a warning).
    let problems = other.check_settings().await;
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(fx.notifier.check_settings().await.is_empty());
}

// ----------------------------------------------------------------- secrets

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Capture {
        self.clone()
    }
}

/// Collects records of the `log` crate (used by reqwest, hyper and friends), which
/// `logging::init` forwards into tracing.
struct LogCapture;
static LOG_LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

impl log::Log for LogCapture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        // wiremock logs "Got unexpected request ... /bot<TOKEN>/..." for requests that
        // other tests' mock servers received. That is the mock servers' business, not
        // the code under test.
        if record.target().starts_with("wiremock") {
            return;
        }
        LOG_LINES
            .lock()
            .unwrap()
            .push(format!("{} {}", record.target(), record.args()));
    }
    fn flush(&self) {}
}

#[tokio::test]
async fn secrets_never_reach_logs_events_rows_or_error_strings() {
    let captured = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(captured.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    // Other tests running in parallel may have registered callsites before this
    // subscriber existed; make tracing re-evaluate them.
    tracing::callsite::rebuild_interest_cache();
    let _ = log::set_logger(&LogCapture);
    log::set_max_level(log::LevelFilter::Trace);
    // Drop what parallel tests logged before this test installed (or reused) the logger.
    LOG_LINES.lock().unwrap().clear();

    let fx = fixture_with_token(true, true, LEAK_TOKEN).await;
    // Tracing decides per call site (and caches) whether anyone listens. Until the
    // first scoped subscriber exists, a call site first reached by a parallel test
    // thread is cached as "nobody listens". Once ours is registered, one more
    // rebuild repairs everything registered in the meantime, and later call sites
    // are evaluated against all subscribers.
    tracing::callsite::rebuild_interest_cache();

    // 1. Telegram failures of several kinds, plus an email failure.
    fx.tg_down().await;
    fx.smtp.set_behavior(Behavior::RejectAuth);
    fx.notifier.handle(fx.change("ie-node")).await.unwrap();
    // 2. Connection refused: the URL (with the token) is in reqwest's error.
    let refused = tg_config_with(true, LEAK_TOKEN);
    let dead = Notifier::with_clock(fx.store.clone(), key(), fx.clock.clone() as Arc<dyn Clock>)
        .with_telegram_base_url("http://127.0.0.1:1", Duration::ZERO);
    let outcome = dead.send_test(TestChannel::Telegram(refused)).await;
    let error = outcome.error.clone().unwrap();
    // 3. Wrong token as seen by a real Bot API.
    fx.tg.reset().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!(
            {"ok": false, "error_code": 401, "description": "Unauthorized"}
        )))
        .mount(&fx.tg)
        .await;
    let unauthorized = fx
        .notifier
        .send_test(TestChannel::Telegram(tg_config_with(true, LEAK_TOKEN)))
        .await
        .error
        .unwrap();
    assert!(unauthorized.starts_with("401 Unauthorized"));
    fx.clock.advance_secs(61);
    fx.notifier.tick().await.unwrap();

    // Parallel tests can still leave one call site cached as "nobody listens" (see the
    // note above). If the notifier's retry warning is missing, repair the cache and
    // provoke it again; the capture then keeps watching the new messages for leaks.
    for _ in 0..5 {
        let logged = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        if logged.contains("Telegram request failed, retrying once") {
            break;
        }
        tracing::callsite::rebuild_interest_cache();
        fx.tg_down().await;
        let _ = fx
            .notifier
            .send_test(TestChannel::Telegram(tg_config_with(true, LEAK_TOKEN)))
            .await;
    }

    // Everything we can observe, in one pile.
    let mut observed = vec![error, unauthorized];
    observed.push(String::from_utf8(captured.0.lock().unwrap().clone()).unwrap());
    observed.extend(LOG_LINES.lock().unwrap().iter().cloned());
    observed.extend(fx.events().await.into_iter().map(|(_, m)| m));
    observed.extend(
        fx.rows()
            .await
            .into_iter()
            .filter_map(|(_, r)| r.last_error),
    );
    observed.extend(fx.smtp.messages());
    observed.push(format!("{:?}", fx.notifier.status().await.unwrap()));
    observed.push(format!(
        "{:?} {:?}",
        tg_config_with(true, LEAK_TOKEN),
        smtp_config(true, 25)
    ));
    for text in &observed {
        assert!(!text.contains(LEAK_TOKEN), "token leaked in: {text}");
        assert!(
            !text.contains("LEAKCHECK-only-in-secrets-test"),
            "token leaked in: {text}"
        );
        assert!(!text.contains(SMTP_PASSWORD), "password leaked in: {text}");
    }
    // Prove the capture sees the notifier's OWN warnings, so a token leaking through
    // tracing would have been caught above. (`rebuild_interest_cache` above makes this
    // reliable even though other tests run in parallel.)
    let logged = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(
        logged.contains("Telegram request failed, retrying once"),
        "notifier warning missing from the capture: {logged}"
    );
    tracing::warn!("capture canary");
    assert!(
        String::from_utf8(captured.0.lock().unwrap().clone())
            .unwrap()
            .contains("capture canary")
    );
}

// ---------------------------------------------------------------- heartbeat

struct FakeSource {
    calls: Mutex<u32>,
}

impl SummarySource for FakeSource {
    async fn summary(&self, _now_ms: i64) -> Result<Summary, String> {
        *self.calls.lock().unwrap() += 1;
        Ok(Summary {
            targets: vec![TargetSummary {
                name: "ie-node".into(),
                subjects: vec![(SubjectKind::Ping, State::Online)],
            }],
            state_changes_24h: 2,
        })
    }
}

#[tokio::test]
async fn heartbeat_is_sent_once_a_day_at_the_configured_time() {
    use crate::notify::config::keys;
    let fx = fixture(true, true).await;
    let source = FakeSource {
        calls: Mutex::new(0),
    };

    // Off by default.
    fx.notifier.heartbeat_tick(&source).await.unwrap();
    assert!(fx.tg_texts().await.is_empty());

    // Enabled for 15:00 UTC; the fake clock says 14:00.
    fx.store
        .set_setting(keys::HEARTBEAT_ENABLED, "true")
        .await
        .unwrap();
    fx.store
        .set_setting(keys::HEARTBEAT_TIME, "15:00")
        .await
        .unwrap();
    fx.notifier.heartbeat_tick(&source).await.unwrap();
    assert!(fx.tg_texts().await.is_empty());

    fx.clock.advance_secs(3600);
    fx.notifier.heartbeat_tick(&source).await.unwrap();
    let texts = fx.tg_texts().await;
    assert_eq!(texts.len(), 1);
    assert!(texts[0].starts_with("pingwin daily summary, 2026-11-30 15:00 UTC"));
    assert!(texts[0].contains("ie-node: ping OK"));
    assert!(texts[0].ends_with("State changes in the last 24 h: 2"));

    // Not again on the same day, and no queue row or email for it.
    fx.clock.advance_secs(3600);
    fx.notifier.heartbeat_tick(&source).await.unwrap();
    assert_eq!(fx.tg_texts().await.len(), 1);
    assert!(fx.rows().await.is_empty());
    assert!(fx.smtp.messages().is_empty());

    // The next day it is sent again.
    fx.clock.advance_secs(24 * 3600);
    fx.notifier.heartbeat_tick(&source).await.unwrap();
    assert_eq!(fx.tg_texts().await.len(), 2);
}

#[tokio::test]
async fn failed_heartbeat_is_not_failed_over_and_is_retried_later() {
    use crate::notify::config::keys;
    let fx = fixture(true, true).await;
    let source = FakeSource {
        calls: Mutex::new(0),
    };
    fx.store
        .set_setting(keys::HEARTBEAT_ENABLED, "true")
        .await
        .unwrap();
    fx.store
        .set_setting(keys::HEARTBEAT_TIME, "13:00")
        .await
        .unwrap();
    fx.tg_down().await;
    fx.notifier.heartbeat_tick(&source).await.unwrap();
    assert!(
        fx.smtp.messages().is_empty(),
        "no email failover for heartbeats"
    );
    assert!(fx.rows().await.is_empty());

    // Throttled: another tick right away does not hit Telegram again.
    let before = fx.tg_texts().await.len();
    fx.notifier.heartbeat_tick(&source).await.unwrap();
    assert_eq!(fx.tg_texts().await.len(), before);

    // After the pause, with Telegram back, it is sent.
    fx.tg_up().await;
    fx.clock.advance_secs(11 * 60);
    fx.notifier.heartbeat_tick(&source).await.unwrap();
    assert_eq!(fx.tg_texts().await.len(), 1);
}

// ------------------------------------------------- write-ahead queue (crash safety)

fn ok_body() -> serde_json::Value {
    serde_json::json!({"ok": true, "result": {"message_id": 1}})
}

fn pending_row(message: &str, created_ms: i64) -> NotificationV1 {
    NotificationV1 {
        message: message.into(),
        created_ms,
        telegram_status: ChannelStatus::Pending.code(),
        email_status: ChannelStatus::NotUsed.code(),
        telegram_attempts: 0,
        email_attempts: 0,
        last_error: None,
        delivered_ms: None,
    }
}

/// A queued row that Telegram has already been tried for.
fn attempted_row(message: &str, created_ms: i64) -> NotificationV1 {
    NotificationV1 {
        telegram_attempts: 1,
        ..pending_row(message, created_ms)
    }
}

/// Simulates a crash in the middle of a send: Telegram hangs, we look at the store
/// (the alert must already be queued), abort the task like a dying process would, and
/// check that a restarted notifier delivers the alert.
#[tokio::test]
async fn alert_is_queued_before_sending_and_survives_a_crash() {
    let fx = fixture(true, false).await;
    fx.tg.reset().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(ok_body())
                .set_delay(Duration::from_secs(30)),
        )
        .mount(&fx.tg)
        .await;

    let notifier = fx.notifier.clone();
    let change = fx.change("ie-node");
    let task = tokio::spawn(async move { notifier.handle(change).await });
    let mut rows = Vec::new();
    for _ in 0..200 {
        rows = fx.rows().await;
        if !rows.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(rows.len(), 1, "row must exist while the send is in flight");
    assert_eq!(rows[0].1.telegram(), ChannelStatus::Pending);
    assert!(rows[0].1.is_open());

    // The "crash": the task and its in-flight send disappear.
    task.abort();
    let _ = task.await;
    assert!(fx.rows().await[0].1.is_open());

    // After the restart the retry task delivers it, marked as delayed.
    fx.tg_up().await;
    let restarted =
        Notifier::with_clock(fx.store.clone(), key(), fx.clock.clone() as Arc<dyn Clock>)
            .with_telegram_base_url(&fx.tg.uri(), Duration::ZERO)
            .with_flush_pace(Duration::ZERO);
    restarted.tick().await.unwrap();
    // (The aborted request may still reach the mock after its reset; ignore it.)
    let texts: Vec<_> = fx
        .tg_texts()
        .await
        .into_iter()
        .filter(|t| t.starts_with("[delayed (originally"))
        .collect();
    assert_eq!(texts.len(), 1, "{texts:?}");
    assert!(texts[0].contains("ie-node"));
    assert!(!fx.rows().await[0].1.is_open());
}

// ------------------------------------------------------- backlog flush behaviour

#[tokio::test]
async fn backlog_is_sent_one_message_per_row_oldest_first() {
    let fx = fixture(true, false).await;
    for (i, name) in ["first", "second", "third"].iter().enumerate() {
        let created = T0 - 3000 + i as i64 * 1000;
        fx.store
            .insert_notification(pending_row(name, created))
            .await
            .unwrap();
    }
    fx.notifier.tick().await.unwrap();
    // No outage was recorded, so there is no "restored" line: just the rows.
    assert_eq!(
        fx.tg_texts().await,
        vec![
            "[delayed (originally 2026-11-30 13:59 UTC)] first",
            "[delayed (originally 2026-11-30 13:59 UTC)] second",
            "[delayed (originally 2026-11-30 13:59 UTC)] third",
        ]
    );
    for (_, row) in fx.rows().await {
        assert_eq!(row.telegram(), ChannelStatus::Delivered);
        assert_eq!(row.telegram_attempts, 1);
    }
}

#[tokio::test]
async fn old_telegram_rows_expire_instead_of_being_resent() {
    let fx = fixture(true, false).await;
    let day = 24 * 3600 * 1000;
    let old = fx
        .store
        .insert_notification(attempted_row("ancient alert", T0 - 8 * day))
        .await
        .unwrap();
    let fresh = fx
        .store
        .insert_notification(pending_row("recent alert", T0 - 6 * day))
        .await
        .unwrap();
    fx.notifier.tick().await.unwrap();

    let texts = fx.tg_texts().await;
    assert_eq!(texts.len(), 1, "{texts:?}");
    assert!(texts[0].contains("recent alert"));
    assert!(!texts[0].contains("ancient"));
    let row = fx.store.get_notification(old).await.unwrap().unwrap();
    assert_eq!(row.telegram(), ChannelStatus::Failed);
    assert!(row.last_error.unwrap().contains("7 days"));
    assert_eq!(
        fx.store
            .get_notification(fresh)
            .await
            .unwrap()
            .unwrap()
            .telegram(),
        ChannelStatus::Delivered
    );
    assert!(
        fx.events()
            .await
            .iter()
            .any(|(k, m)| *k == EventKind::NotificationFailed && m.contains("expired")),
    );
}

#[tokio::test]
async fn expiry_also_runs_while_telegram_is_down() {
    let fx = fixture(true, false).await;
    fx.tg_down().await;
    fx.notifier.handle(fx.change("alpha")).await.unwrap();
    let old = fx
        .store
        .insert_notification(attempted_row("ancient", T0 - 8 * 24 * 3600 * 1000))
        .await
        .unwrap();
    fx.clock.advance_secs(10); // the retry is not due yet
    fx.notifier.tick().await.unwrap();
    assert_eq!(
        fx.store
            .get_notification(old)
            .await
            .unwrap()
            .unwrap()
            .telegram(),
        ChannelStatus::Failed
    );
}

// ------------------------------------------------------------ failover details

#[tokio::test]
async fn due_probe_carries_the_restored_header_and_the_tick_flushes_the_backlog() {
    let fx = fixture(true, true).await;
    fx.tg_down().await;
    fx.notifier.handle(fx.change("alpha")).await.unwrap();
    assert_eq!(fx.smtp.messages().len(), 1);

    // The 1 minute backoff has passed and Telegram is back. No tick runs: the next
    // alert itself is the probe, and "restored" is part of it.
    fx.clock.advance_secs(61);
    fx.tg_up().await;
    fx.notifier.handle(fx.change("beta")).await.unwrap();
    let texts = fx.tg_texts().await;
    assert_eq!(texts.len(), 1, "handle does not flush: {texts:?}");
    assert!(
        texts[0].starts_with("Telegram restored after 1m (unreachable since 2026-11-30 14:00 UTC)"),
        "{}",
        texts[0]
    );
    assert!(texts[0].contains("beta:"));
    assert_eq!(fx.smtp.messages().len(), 1, "beta did not need email");
    assert!(fx.notifier.status().await.unwrap().telegram.is_healthy());

    // The backlog follows with the next tick, without a second header.
    fx.notifier.tick().await.unwrap();
    let texts = fx.tg_texts().await;
    assert_eq!(texts.len(), 2, "{texts:?}");
    assert!(texts[1].starts_with("[delayed (originally"), "{}", texts[1]);
    assert!(texts[1].contains("alpha:"));
    let all = texts.join(
        "
",
    );
    assert_eq!(all.matches("Telegram restored").count(), 1, "{all}");
    for (_, row) in fx.rows().await {
        assert_eq!(row.telegram(), ChannelStatus::Delivered);
    }
}

#[tokio::test]
async fn failing_bookkeeping_does_not_stop_the_failover() {
    use std::sync::atomic::Ordering;
    let fx = fixture(true, true).await;
    let faults = &fx.notifier.inner.faults;
    faults.health_writes.store(true, Ordering::SeqCst);
    faults.event_writes.store(true, Ordering::SeqCst);
    fx.tg_down().await;
    fx.notifier.handle(fx.change("ie-node")).await.unwrap();

    // The email went out and the queue row is right, although neither the health
    // state nor any event could be written.
    assert_eq!(fx.smtp.messages().len(), 1);
    let rows = fx.rows().await;
    assert_eq!(rows[0].1.telegram(), ChannelStatus::Pending);
    assert_eq!(rows[0].1.email(), ChannelStatus::Delivered);
    assert!(fx.events().await.is_empty());
}

#[tokio::test]
async fn stalling_smtp_server_times_out_and_stays_queued() {
    let fx = fixture(false, true).await;
    fx.smtp.set_behavior(Behavior::Silent);
    let notifier =
        Notifier::with_clock(fx.store.clone(), key(), fx.clock.clone() as Arc<dyn Clock>)
            .with_smtp_timeout(Duration::from_millis(300));
    let started = Instant::now();
    notifier.handle(fx.change("ie-node")).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    let rows = fx.rows().await;
    assert_eq!(rows[0].1.email(), ChannelStatus::Pending);
    assert_eq!(
        rows[0].1.last_error.as_deref(),
        Some("email: connection timed out")
    );
}

#[tokio::test]
async fn attempts_are_counted_per_channel_and_giving_up_is_an_event() {
    let fx = fixture(true, true).await;
    fx.tg_down().await;
    fx.smtp.set_behavior(Behavior::RejectAuth);
    fx.notifier.handle(fx.change("ie-node")).await.unwrap();
    let row = &fx.rows().await[0].1;
    assert_eq!((row.telegram_attempts, row.email_attempts), (1, 1));

    for _ in 0..(MAX_EMAIL_ATTEMPTS - 1) {
        fx.notifier.retry_now().await.unwrap();
    }
    let row = &fx.rows().await[0].1;
    assert_eq!(row.email_attempts, MAX_EMAIL_ATTEMPTS);
    assert_eq!(row.email(), ChannelStatus::Failed);
    assert_eq!(row.telegram_attempts, MAX_EMAIL_ATTEMPTS);
    assert!(
        fx.events()
            .await
            .iter()
            .any(|(k, m)| *k == EventKind::NotificationFailed && m.contains("given up")),
    );
}

#[tokio::test]
async fn discards_are_logged_as_events() {
    let fx = fixture(true, false).await;
    fx.tg_down().await;
    fx.notifier.handle(fx.change("a")).await.unwrap();
    fx.notifier.handle(fx.change("b")).await.unwrap();
    let id = fx.rows().await[0].0;
    fx.notifier.discard(id).await.unwrap();
    save_telegram(&fx.store, &key(), &tg_config(false))
        .await
        .unwrap();
    fx.notifier.retry_now().await.unwrap();
    let discards: Vec<_> = fx
        .events()
        .await
        .into_iter()
        .filter(|(k, _)| *k == EventKind::NotificationDiscarded)
        .collect();
    assert_eq!(discards.len(), 2, "{discards:?}");
    assert!(discards[0].1.contains("by the owner"));
    assert!(discards[1].1.contains("disabled"));
}

#[tokio::test]
async fn successful_heartbeat_ends_a_telegram_outage() {
    use crate::notify::config::keys;
    let fx = fixture(true, true).await;
    fx.tg_down().await;
    fx.notifier.handle(fx.change("alpha")).await.unwrap();
    assert!(
        fx.notifier
            .status()
            .await
            .unwrap()
            .telegram
            .unreachable_since_ms
            .is_some()
    );
    fx.store
        .set_setting(keys::HEARTBEAT_ENABLED, "true")
        .await
        .unwrap();
    fx.store
        .set_setting(keys::HEARTBEAT_TIME, "13:00")
        .await
        .unwrap();
    fx.tg_up().await;
    fx.clock.advance_secs(130);
    let source = FakeSource {
        calls: Mutex::new(0),
    };
    fx.notifier.heartbeat_tick(&source).await.unwrap();
    assert!(fx.notifier.status().await.unwrap().telegram.is_healthy());
    assert!(
        fx.events()
            .await
            .iter()
            .any(|(k, _)| *k == EventKind::ChannelRestored)
    );

    // The heartbeat itself carried "restored" (before the summary), and the queued
    // alert followed it without a second header.
    let texts = fx.tg_texts().await;
    assert_eq!(texts.len(), 2, "{texts:?}");
    assert!(
        texts[0].starts_with("Telegram restored after 2m"),
        "{}",
        texts[0]
    );
    let summary_at = texts[0].find("pingwin daily summary").unwrap();
    assert!(summary_at > 0);
    assert!(texts[1].starts_with("[delayed (originally"), "{}", texts[1]);
    assert!(texts[1].contains("alpha:"));
    assert_eq!(
        texts
            .join(
                "
"
            )
            .matches("Telegram restored")
            .count(),
        1
    );
    assert_eq!(fx.notifier.status().await.unwrap().telegram.queued, 0);
}

#[test]
fn health_reads_old_json_with_missing_fields() {
    let h: Health = serde_json::from_str("{}").unwrap();
    assert_eq!(h, Health::default());
    let h: Health =
        serde_json::from_str(r#"{"unreachable_since_ms": 5, "future_field": 1}"#).unwrap();
    assert_eq!(h.unreachable_since_ms, Some(5));
    assert_eq!(h.retry_attempt, 0);
}

// ------------------------------------------------- bounded work, 429, clock jumps

fn rate_limited(retry_after: u64) -> ResponseTemplate {
    ResponseTemplate::new(429).set_body_json(serde_json::json!(
        {"ok": false, "error_code": 429, "description": "Too Many Requests",
         "parameters": {"retry_after": retry_after}}
    ))
}

async fn insert_backlog(fx: &Fx, n: usize) {
    for i in 0..n {
        let text = format!("node-{i:03}: {}", "x".repeat(100));
        fx.store
            .insert_notification(pending_row(&text, T0 - 1000))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn handle_does_not_wait_for_a_huge_backlog() {
    let fx = fixture(true, false).await;
    insert_backlog(&fx, 300).await;
    // A slow flush pace: a handle that flushed inline would need many seconds.
    let slow = Notifier::with_clock(fx.store.clone(), key(), fx.clock.clone() as Arc<dyn Clock>)
        .with_telegram_base_url(&fx.tg.uri(), Duration::ZERO)
        .with_flush_pace(Duration::from_secs(2));
    let started = Instant::now();
    slow.handle(fx.change("fresh")).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    let texts = fx.tg_texts().await;
    assert_eq!(texts.len(), 1, "only the new alert was sent");
    assert!(texts[0].starts_with("fresh:"));
    assert_eq!(slow.status().await.unwrap().telegram.queued, 300);
}

#[tokio::test]
async fn one_flush_sends_at_most_five_messages_and_the_tick_continues() {
    let fx = fixture(true, false).await;
    insert_backlog(&fx, 12).await;
    for (sent, queued) in [(5, 7), (10, 2), (12, 0)] {
        fx.notifier.tick().await.unwrap();
        assert_eq!(fx.tg_texts().await.len(), sent);
        assert_eq!(fx.notifier.status().await.unwrap().telegram.queued, queued);
    }
    let texts = fx.tg_texts().await;
    assert!(texts[0].contains("node-000"));
    assert!(texts[11].contains("node-011"));
}

#[tokio::test]
async fn flush_pacing_is_applied_between_messages() {
    let fx = fixture(true, false).await;
    insert_backlog(&fx, 10).await;
    let paced = Notifier::with_clock(fx.store.clone(), key(), fx.clock.clone() as Arc<dyn Clock>)
        .with_telegram_base_url(&fx.tg.uri(), Duration::ZERO)
        .with_flush_pace(Duration::from_millis(100));
    let started = Instant::now();
    paced.tick().await.unwrap();
    // 5 messages are 4 pauses (a lower bound only, so a slow machine cannot fail it).
    assert_eq!(fx.tg_texts().await.len(), MAX_FLUSH_MESSAGES);
    assert!(
        started.elapsed() >= Duration::from_millis(400),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn one_email_retry_round_sends_at_most_five_emails() {
    let fx = fixture(false, true).await;
    for i in 0..12 {
        let mut row = pending_row(&format!("mail-{i}"), T0);
        row.telegram_status = ChannelStatus::NotUsed.code();
        row.email_status = ChannelStatus::Pending.code();
        fx.store.insert_notification(row).await.unwrap();
    }
    for expected in [5, 10, 12] {
        fx.notifier.retry_now().await.unwrap();
        assert_eq!(fx.smtp.messages().len(), expected);
    }
}

#[tokio::test]
async fn a_429_is_an_outage_with_rate_limit_wording() {
    let fx = fixture(true, true).await;
    fx.tg.reset().await;
    Mock::given(method("POST"))
        .respond_with(rate_limited(30))
        .mount(&fx.tg)
        .await;
    fx.notifier.handle(fx.change("alpha")).await.unwrap();
    // Not retried at once and not waited out.
    assert_eq!(fx.tg.received_requests().await.unwrap().len(), 1);

    // Failover like any outage, but the note names the rate limit.
    let mails = fx.smtp.messages();
    assert_eq!(mails.len(), 1);
    // (The mail body is quoted-printable, so long lines are wrapped: check in parts.)
    assert!(
        mails[0].contains("Telegram Bot API is rate limiting the bot since 2026-11-30 14:00 UTC"),
        "{}",
        mails[0]
    );
    assert!(mails[0].contains("retry after 30 s"), "{}", mails[0]);
    assert!(!mails[0].contains("unreachable"), "{}", mails[0]);
    let (_, row) = &fx.rows().await[0];
    assert_eq!(row.telegram(), ChannelStatus::Pending);
    assert_eq!(row.email(), ChannelStatus::Delivered);
    let status = fx.notifier.status().await.unwrap();
    assert_eq!(status.telegram.unreachable_since_ms, Some(T0));
    assert_eq!(
        status.telegram.outage,
        Outage::RateLimited { retry_after_s: 30 }
    );
    assert_eq!(
        status.telegram.next_retry_ms,
        Some(T0 + 60_000),
        "normal backoff"
    );
    assert!(
        fx.events()
            .await
            .iter()
            .any(|(k, m)| *k == EventKind::ChannelDown
                && m.starts_with("Telegram Bot API is rate limiting the bot since")),
    );

    // Recovery: the backlog carries "rate limit ended" instead of "restored".
    fx.tg_up().await;
    fx.clock.advance_secs(61);
    fx.notifier.tick().await.unwrap();
    let texts = fx.tg_texts().await;
    assert!(
        texts[0].starts_with(
            "Telegram rate limit ended after 1m (rate limited since 2026-11-30 14:00 UTC)"
        ),
        "{texts:?}"
    );
    assert!(fx.events().await.iter().any(|(k, m)| {
        *k == EventKind::ChannelRestored && m == "Telegram rate limit ended after 1m"
    }));
    let status = fx.notifier.status().await.unwrap();
    assert!(status.telegram.is_healthy());
    assert_eq!(status.telegram.outage, Outage::Unreachable);
}

#[tokio::test]
async fn a_backward_clock_jump_cannot_stall_retries() {
    let fx = fixture(true, false).await;
    fx.tg_down().await;
    fx.notifier.handle(fx.change("alpha")).await.unwrap();
    // The stored retry time is 10 days ahead, as after a backward clock step.
    let mut h = fx.notifier.health(Channel::Telegram).await;
    h.next_retry_ms = Some(T0 + 10 * 24 * 3600 * 1000);
    fx.notifier
        .save_health(Channel::Telegram, &h)
        .await
        .unwrap();

    let view = fx.notifier.status().await.unwrap().telegram;
    assert_eq!(
        view.next_retry_ms,
        Some(T0 + 60_000),
        "clamped to one backoff step"
    );
    fx.tg_up().await;
    fx.clock.advance_secs(61);
    fx.notifier.tick().await.unwrap();
    assert!(fx.notifier.status().await.unwrap().telegram.is_healthy());
    assert_eq!(fx.tg_texts().await.len(), 1);
}

#[tokio::test]
async fn expiry_needs_age_and_an_attempt_and_ignores_future_rows() {
    let fx = fixture(true, false).await;
    let day = 24 * 3600 * 1000;
    let old_tried = fx
        .store
        .insert_notification(attempted_row("old, tried", T0 - 8 * day))
        .await
        .unwrap();
    let old_untried = fx
        .store
        .insert_notification(pending_row("old, never tried", T0 - 8 * day))
        .await
        .unwrap();
    let future = fx
        .store
        .insert_notification(attempted_row("from the future", T0 + 30 * day))
        .await
        .unwrap();
    fx.notifier.expire_old_telegram_rows().await.unwrap();
    let status = |id| {
        let store = fx.store.clone();
        async move {
            store
                .get_notification(id)
                .await
                .unwrap()
                .unwrap()
                .telegram()
        }
    };
    assert_eq!(status(old_tried).await, ChannelStatus::Failed);
    assert_eq!(status(old_untried).await, ChannelStatus::Pending);
    assert_eq!(status(future).await, ChannelStatus::Pending);
}

// ------------------------------------------------------- Telegram bold (HTML mode)

#[tokio::test]
async fn telegram_alert_is_html_with_bold_name_and_status_and_escaped_names() {
    let fx = fixture(true, false).await;
    fx.notifier.handle(fx.change("a<b&c")).await.unwrap();

    assert_eq!(
        fx.tg_raw_texts().await,
        vec![
            "🐧 <b>a&lt;b&amp;c: ping OK</b>, <b>https OFFLINE</b> (handshake_reset) since 14:00 UTC"
        ]
    );
    // Telegram is told to parse HTML.
    let requests = fx.tg.received_requests().await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
    assert_eq!(body["parse_mode"], "HTML");
}

#[tokio::test]
async fn email_stays_plain_text() {
    let fx = fixture(false, true).await;
    fx.notifier.handle(fx.change("a<b&c")).await.unwrap();

    let mails = fx.smtp.messages();
    assert_eq!(mails.len(), 1);
    let mail = &mails[0];
    assert!(
        mail.contains("a<b&c: ping OK, https OFFLINE (handshake_reset)"),
        "{mail}"
    );
    for forbidden in ["<b>", "</b>", "&lt;", "&amp;", "\u{E000}", "\u{E001}"] {
        assert!(!mail.contains(forbidden), "{forbidden:?} in {mail}");
    }
}

#[tokio::test]
async fn stored_message_keeps_bold_markers_and_the_queue_view_text_is_plain() {
    let fx = fixture(true, false).await;
    fx.notifier.handle(fx.change("web-1")).await.unwrap();
    let message = fx.rows().await[0].1.message.clone();
    assert!(message.contains(markup::BOLD_ON), "{message:?}");
    assert_eq!(
        markup::plain(&message),
        "web-1: ping OK, https OFFLINE (handshake_reset) since 14:00 UTC"
    );
}

#[tokio::test]
async fn delayed_flush_escapes_old_plain_rows_and_bolds_new_ones() {
    let fx = fixture(true, false).await;
    // Stored before bold existed: plain text, with characters that need escaping.
    fx.store
        .insert_notification(pending_row("old<1>: ping OK & https OFFLINE", T0 - 60_000))
        .await
        .unwrap();
    // Stored after: bold markers.
    let marked = format!(
        "{} (timeout) since 14:00 UTC",
        markup::bold("db<1>: HOST OFFLINE")
    );
    fx.store
        .insert_notification(pending_row(&marked, T0 - 30_000))
        .await
        .unwrap();
    fx.notifier.tick().await.unwrap();

    assert_eq!(
        fx.tg_raw_texts().await,
        vec![
            "🐧 [delayed (originally 2026-11-30 13:59 UTC)] old&lt;1&gt;: ping OK &amp; https OFFLINE",
            "🐧 [delayed (originally 2026-11-30 13:59 UTC)] <b>db&lt;1&gt;: HOST OFFLINE</b> (timeout) since 14:00 UTC",
        ]
    );
}

#[tokio::test]
async fn delayed_row_goes_out_by_email_as_plain_text() {
    let fx = fixture(false, true).await;
    let marked = format!("{} (timeout)", markup::bold("db<1>: HOST OFFLINE"));
    fx.store
        .insert_notification(NotificationV1 {
            email_status: ChannelStatus::Pending.code(),
            telegram_status: ChannelStatus::NotUsed.code(),
            ..pending_row(&marked, T0 - 30_000)
        })
        .await
        .unwrap();
    fx.notifier.tick().await.unwrap();
    let mails = fx.smtp.messages();
    assert_eq!(mails.len(), 1);
    assert!(
        mails[0].contains("db<1>: HOST OFFLINE (timeout)"),
        "{}",
        mails[0]
    );
    assert!(!mails[0].contains("<b>") && !mails[0].contains('\u{E000}'));
}

#[test]
fn restored_header_has_a_bold_headline_and_regular_details() {
    let health = Health {
        unreachable_since_ms: Some(T0 - 120_000),
        ..Health::default()
    };
    let header = restored_header(&health, T0, &TimeZone::UTC).unwrap();
    assert_eq!(
        markup::html(&header),
        "<b>Telegram restored after 2m</b> (unreachable since 2026-11-30 13:58 UTC)"
    );
    let limited = Health {
        outage: Outage::RateLimited { retry_after_s: 5 },
        ..health
    };
    let header = restored_header(&limited, T0, &TimeZone::UTC).unwrap();
    assert_eq!(
        markup::html(&header),
        "<b>Telegram rate limit ended after 2m</b> (rate limited since 2026-11-30 13:58 UTC)"
    );
}

#[tokio::test]
async fn test_message_has_a_bold_title() {
    let fx = fixture(false, false).await;
    let outcome = fx
        .notifier
        .send_test(TestChannel::Telegram(tg_config(false)))
        .await;
    assert!(outcome.ok, "{outcome:?}");
    let raw = fx.tg_raw_texts().await;
    assert!(
        raw[0].starts_with("🐧 <b>pingwin test message</b> (2026-11-30 14:00 UTC)"),
        "{raw:?}"
    );
}

#[tokio::test]
async fn very_long_messages_are_cut_before_the_html_is_built() {
    let fx = fixture(true, false).await;
    // A bold part that straddles the cut, full of characters that become entities.
    let long = format!("{}{}", markup::bold(&"<&>".repeat(3000)), "tail");
    fx.store
        .insert_notification(pending_row(&long, T0 - 1000))
        .await
        .unwrap();
    fx.notifier.tick().await.unwrap();
    let raw = fx.tg_raw_texts().await;
    assert_eq!(raw.len(), 1);
    let html = &raw[0];
    assert_eq!(html.matches("<b>").count(), 1, "bold opened once");
    assert_eq!(html.matches("</b>").count(), 1, "and closed");
    assert!(html.ends_with("</b>"));
    // Every `&` starts a whole entity, so nothing was cut in the middle of one.
    let body = html.trim_end_matches("</b>");
    assert!(body.ends_with("&lt;") || body.ends_with("&amp;") || body.ends_with("&gt;"));
    // The visible text, with entities decoded, is exactly the limit (prefix included).
    assert_eq!(unhtml(html).chars().count(), 4000);
}

#[tokio::test]
async fn heartbeat_title_is_bold() {
    use crate::notify::config::keys;
    let fx = fixture(true, false).await;
    let source = FakeSource {
        calls: Mutex::new(0),
    };
    fx.store
        .set_setting(keys::HEARTBEAT_ENABLED, "true")
        .await
        .unwrap();
    fx.store
        .set_setting(keys::HEARTBEAT_TIME, "14:00")
        .await
        .unwrap();
    fx.notifier.heartbeat_tick(&source).await.unwrap();
    let raw = fx.tg_raw_texts().await;
    assert!(
        raw[0].starts_with(
            "🐧 <b>pingwin daily summary, 2026-11-30 14:00 UTC</b>\n<b>ie-node: ping OK</b>\n"
        ),
        "{raw:?}"
    );
}
