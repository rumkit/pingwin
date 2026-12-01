//! Hand-over from the scheduler to the notifier, and the heartbeat's data.
//!
//! # Why a channel
//!
//! The scheduler calls [`NotificationSink::run_finished`] synchronously from its
//! loop, so it must return at once. Sending an alert can take 20 s or more (Telegram
//! timeout, retry, then SMTP). So [`NotifySink`] only converts the report and pushes
//! it into a bounded [`mpsc`] channel; **one** consumer task takes the changes out in
//! order and calls [`Notifier::handle`], which writes the alert to the persistent
//! queue first and then sends it.
//!
//! # When the channel is full
//!
//! The channel holds [`CHANNEL_CAPACITY`] changes. It can only fill up if the notifier
//! is stuck for a long time while many runs report changes. Then the sink does **not**
//! drop the alert and does not block: it spawns a small task that writes the alert into
//! the persistent queue ([`Notifier::enqueue`]). The background task delivers it
//! later, marked `delayed`. The trade-off: that alert may arrive after newer ones.
//!
//! # Shutdown
//!
//! When the scheduler stops, its loop (and with it the [`NotifySink`]'s sender) is
//! dropped. The consumer then finishes the changes still in the channel and ends.
//! [`Consumer::drain`] waits for that for a bounded time.

use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::dispatch::Notifier;
use super::heartbeat::{Summary, SummarySource, TargetSummary};
use super::message::TargetChange;
use crate::scheduler::{LogSink, NotificationSink, RunReport};
use crate::state::State;
use crate::store::Store;
use crate::store::codes::{EventKind, SubjectState};

/// How many changes may wait for the consumer. Generous on purpose: a change is a
/// few hundred bytes and one run of one target produces at most one.
pub const CHANNEL_CAPACITY: usize = 1024;

/// The scheduler's notification sink: converts a run report and queues it for the
/// consumer task. Never blocks.
pub struct NotifySink {
    tx: mpsc::Sender<TargetChange>,
    /// Only used for [`Notifier::enqueue`] when the channel is full.
    notifier: Notifier,
}

impl NotifySink {
    /// The sink plus the consumer task that feeds `notifier`.
    pub fn start(notifier: Notifier) -> (Self, Consumer) {
        Self::start_with_capacity(notifier, CHANNEL_CAPACITY)
    }

    fn start_with_capacity(notifier: Notifier, capacity: usize) -> (Self, Consumer) {
        let (tx, mut rx) = mpsc::channel::<TargetChange>(capacity);
        let consumer_notifier = notifier.clone();
        let task = tokio::spawn(async move {
            // One change at a time, in the order the scheduler produced them.
            while let Some(change) = rx.recv().await {
                let name = change.target_name.clone();
                if let Err(e) = consumer_notifier.handle(change).await {
                    tracing::error!(target = %name, error = %e, "notification failed");
                }
            }
            tracing::debug!("notification consumer finished");
        });
        (Self { tx, notifier }, Consumer { task })
    }
}

impl NotificationSink for NotifySink {
    fn run_finished(&self, report: RunReport) {
        // The log line of every run (and its alerts) stays the same as before.
        LogSink.run_finished(report.clone());
        let change = TargetChange::from_transitions(
            report.target_id,
            &report.target_name,
            report.started_ms,
            &report.transitions,
        );
        if !change.is_notifiable() {
            return;
        }
        tracing::info!(target = %change.target_name, "run report handed to the notifier");
        let rejected = match self.tx.try_send(change) {
            Ok(()) => return,
            Err(mpsc::error::TrySendError::Full(change)) => {
                tracing::warn!(
                    target = %change.target_name,
                    "notification channel is full; writing the alert straight to the queue"
                );
                change
            }
            Err(mpsc::error::TrySendError::Closed(change)) => {
                tracing::error!(
                    target = %change.target_name,
                    "notification consumer is gone; writing the alert straight to the queue"
                );
                change
            }
        };
        let notifier = self.notifier.clone();
        tokio::spawn(async move {
            if let Err(e) = notifier.enqueue(rejected).await {
                tracing::error!(error = %e, "could not queue the alert");
            }
        });
    }
}

/// The task that delivers changes to the notifier.
pub struct Consumer {
    task: JoinHandle<()>,
}

impl Consumer {
    /// Wait until the consumer has handled everything in the channel, at most
    /// `wait`. Call this after the scheduler has stopped (so no new changes come in).
    /// On timeout the task is aborted; the alert being sent at that moment is already
    /// in the persistent queue (write-ahead), but changes still waiting in the channel
    /// are lost.
    pub async fn drain(mut self, wait: Duration) {
        match tokio::time::timeout(wait, &mut self.task).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::error!(error = %e, "notification consumer failed"),
            Err(_) => {
                tracing::warn!(
                    ?wait,
                    "notification consumer did not finish in time; stopping it"
                );
                self.task.abort();
            }
        }
    }
}

/// The heartbeat's data: every enabled target's subject states and the number of
/// state changes in the last 24 hours, both from the database.
pub struct StoreSummary(pub Store);

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

impl SummarySource for StoreSummary {
    async fn summary(&self, now_ms: i64) -> Result<Summary, String> {
        let overview = self.0.overview().await.map_err(|e| e.to_string())?;
        let targets = overview
            .into_iter()
            .filter(|t| t.target.row.enabled)
            .map(|t| TargetSummary {
                name: t.target.row.name,
                subjects: t
                    .subjects
                    .into_iter()
                    .map(|(kind, row)| {
                        (kind, State::from_stored(SubjectState::from_code(row.state)))
                    })
                    .collect(),
            })
            .collect();
        let events = self
            .0
            .events_between(now_ms.saturating_sub(DAY_MS), now_ms, usize::MAX)
            .await
            .map_err(|e| e.to_string())?;
        let changes = events
            .iter()
            .filter(|e| e.kind == EventKind::StateChange)
            .count();
        Ok(Summary {
            targets,
            state_changes_24h: u32::try_from(changes).unwrap_or(u32::MAX),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::config::Secret;
    use crate::notify::config::{TelegramConfig, save_telegram};
    use crate::probe::{CheckSpec, ProbeResult};
    use crate::scheduler::{self, BoxFuture, Deps, ProbeRunner, queue};
    use crate::state::{Effect, State, Status, Transition};
    use crate::store::checks::RunRecord;
    use crate::store::codes::{FailureReason, SubjectKind, Trigger};
    use crate::store::events::NewEvent;
    use crate::store::schema::TargetV1;
    use crate::time::{Clock, SystemClock};

    fn key() -> Secret<[u8; 32]> {
        Secret::new([7; 32])
    }

    /// A probe runner whose only host is either up or down.
    #[derive(Clone)]
    struct SwitchProbes(Arc<AtomicBool>);

    impl ProbeRunner for SwitchProbes {
        fn run(&self, _spec: CheckSpec) -> BoxFuture<Vec<ProbeResult>> {
            let up = self.0.load(Ordering::SeqCst);
            Box::pin(async move {
                vec![if up {
                    ProbeResult::success(SubjectKind::Ping, "fake")
                } else {
                    ProbeResult::failure(SubjectKind::Ping, FailureReason::Timeout, "fake")
                }]
            })
        }
    }

    fn target_row(name: &str) -> TargetV1 {
        TargetV1 {
            name: name.into(),
            host: "fake.test".into(),
            enabled: true,
            interval_secs: 3600,
            ssh_port: None,
            https_port: None,
            https_sni: None,
            https_get: false,
            // No re-checks: the first failure goes straight to Offline, so the test
            // needs no waiting for a retry delay.
            retry_delay_secs: None,
            retry_count: Some(0),
            created_ms: 0,
        }
    }

    async fn telegram_mock(delay: Duration) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(r"/bot.*/sendMessage"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(delay)
                    .set_body_json(serde_json::json!({"ok": true, "result": {"message_id": 1}})),
            )
            .mount(&server)
            .await;
        server
    }

    async fn store_with_telegram() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("pingwin.redb")).unwrap();
        let cfg = TelegramConfig {
            enabled: true,
            bot_token: Some(Secret::new("123456:SECRET".into())),
            chat_id: "42".into(),
            proxy_url: None,
        };
        save_telegram(&store, &key(), &cfg).await.unwrap();
        (dir, store)
    }

    async fn texts(server: &MockServer) -> Vec<String> {
        server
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

    /// Wait (real time) until the mock has received `n` messages.
    async fn wait_for_messages(server: &MockServer, n: usize) -> Vec<String> {
        for _ in 0..300 {
            let got = texts(server).await;
            if got.len() >= n {
                return got;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "expected {n} Telegram messages, got {:?}",
            texts(server).await
        );
    }

    /// The scheduler, a fake probe runner, the real notifier and the mock Telegram:
    /// going Offline gives exactly one message, coming back exactly one more.
    #[tokio::test]
    async fn offline_and_recovery_reach_telegram_once_each() {
        let (_dir, store) = store_with_telegram().await;
        let tg = telegram_mock(Duration::ZERO).await;
        let target = store.create_target(target_row("node-1")).await.unwrap();
        let up = Arc::new(AtomicBool::new(false));

        let notifier =
            Notifier::new(store.clone(), key()).with_telegram_base_url(&tg.uri(), Duration::ZERO);
        let (sink, consumer) = NotifySink::start(notifier);
        let scheduler = scheduler::start(Deps {
            store: store.clone(),
            clock: Arc::new(SystemClock),
            runner: Arc::new(SwitchProbes(up.clone())),
            sink: Arc::new(sink),
            rng: queue::os_rng(),
        })
        .await
        .unwrap();

        // The never-checked target is first checked a few seconds after startup.
        let first = wait_for_messages(&tg, 1).await;
        assert!(first[0].contains("node-1"), "{first:?}");
        assert!(first[0].contains("OFFLINE"), "{first:?}");

        up.store(true, Ordering::SeqCst);
        scheduler.handle().check_now(target.id).await.unwrap();
        let all = wait_for_messages(&tg, 2).await;
        assert!(all[1].contains("RECOVERED"), "{all:?}");

        // Stop in the documented order, then check nothing more arrived.
        scheduler.shutdown().await;
        consumer.drain(Duration::from_secs(5)).await;
        assert_eq!(texts(&tg).await.len(), 2);
        assert_eq!(store.notification_count().await.unwrap(), 2);
    }

    fn status(state: State, since_ms: i64) -> Status {
        let failing = state != State::Online;
        Status {
            state,
            since_ms,
            retries_left: 0,
            last_reason: failing.then_some(FailureReason::Timeout),
            failing_since_ms: failing.then_some(since_ms),
        }
    }

    fn offline_report(name: &str, started_ms: i64) -> RunReport {
        RunReport {
            target_id: 1,
            target_name: name.into(),
            started_ms,
            transitions: vec![(
                SubjectKind::Ping,
                Transition {
                    old_status: status(State::Online, 0),
                    new_status: status(State::Offline, started_ms),
                    effects: vec![Effect::NotifyOffline {
                        failing_since_ms: started_ms,
                        offline_since_ms: started_ms,
                        reason: FailureReason::Timeout,
                    }],
                },
            )],
        }
    }

    /// A stuck notifier fills the channel; the overflowing alert is written straight
    /// to the queue and still delivered by the background tick.
    #[tokio::test]
    async fn full_channel_still_persists_the_alert() {
        let (_dir, store) = store_with_telegram().await;
        // Every send takes 1 s, so the consumer is busy with the first alert.
        let tg = telegram_mock(Duration::from_secs(1)).await;
        let notifier = Notifier::new(store.clone(), key())
            .with_telegram_base_url(&tg.uri(), Duration::ZERO)
            .with_flush_pace(Duration::ZERO);
        let (sink, consumer) = NotifySink::start_with_capacity(notifier.clone(), 1);

        let now = SystemClock.now_ms();
        sink.run_finished(offline_report("host-a", now));
        // Wait until the consumer has taken host-a (its write-ahead row exists).
        for _ in 0..100 {
            if store.notification_count().await.unwrap() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        sink.run_finished(offline_report("host-b", now)); // fills the channel
        sink.run_finished(offline_report("host-c", now)); // overflows

        // a (being sent), c (direct to the queue), then b (after a): 3 rows.
        for _ in 0..200 {
            if store.notification_count().await.unwrap() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(store.notification_count().await.unwrap(), 3);

        drop(sink);
        consumer.drain(Duration::from_secs(10)).await;
        // `host-c` was queued, not sent; the tick delivers it.
        notifier.tick().await.unwrap();
        let all = texts(&tg).await.join("\n");
        for name in ["host-a", "host-b", "host-c"] {
            assert!(all.contains(name), "{name} missing in {all}");
        }
    }

    #[tokio::test]
    async fn heartbeat_summary_counts_states_and_recent_changes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("pingwin.redb")).unwrap();
        let now = 1_796_047_200_000_i64;
        let hour = 3_600_000;
        let web = store.create_target(target_row("web")).await.unwrap();
        let mut disabled = target_row("old");
        disabled.enabled = false;
        store.create_target(disabled).await.unwrap();

        let change = |at, message: &str| {
            let mut e = NewEvent::plain(at, Some(web.id), EventKind::StateChange, message);
            e.subject = Some(SubjectKind::Ping);
            e
        };
        store
            .save_run(RunRecord {
                target_id: web.id,
                started_ms: now - hour,
                finished_ms: now - hour,
                trigger: Trigger::Scheduled,
                probes: vec![],
                subjects: vec![(
                    SubjectKind::Ping,
                    status(State::Offline, now - hour).to_row(),
                )],
                remove_subjects: vec![],
                events: vec![change(now - hour, "inside the window")],
            })
            .await
            .unwrap();
        // Outside the window, and a non-state-change event inside it: not counted.
        store
            .append_event(change(now - 30 * hour, "too old"))
            .await
            .unwrap();
        store
            .append_event(NewEvent::plain(
                now - hour,
                None,
                EventKind::ChannelDown,
                "telegram down",
            ))
            .await
            .unwrap();

        let summary = StoreSummary(store).summary(now).await.unwrap();
        assert_eq!(summary.state_changes_24h, 1);
        assert_eq!(summary.targets.len(), 1);
        assert_eq!(summary.targets[0].name, "web");
        assert_eq!(
            summary.targets[0].subjects,
            vec![(SubjectKind::Ping, State::Offline)]
        );
    }
}
