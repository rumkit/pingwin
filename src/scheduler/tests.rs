//! Scheduler tests: the whole loop against a real (temporary) database, a fake
//! probe runner and tokio's paused clock.
//!
//! `start_paused = true` makes time virtual: `tokio::time::sleep(d)` in a test
//! returns once `d` of *virtual* time has passed and everything that was due in
//! between has run, without waiting. (While a database call runs on tokio's
//! blocking pool the runtime does not auto-advance time, so DB work never "takes
//! virtual time".) The fake wall clock follows the same virtual time.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::{Instant, sleep};

use super::*;
use crate::state::Effect;
use crate::store::Target;
use crate::store::checks::RunRecord;
use crate::store::codes::{EventKind, FailureReason, ProbeOutcome};
use crate::store::schema::{SubjectV1, TargetV1};

const T0_MS: i64 = 1_700_000_000_000;
const HOUR_SECS: u32 = 3600;

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

// ------------------------------------------------------------------ fakes

/// Wall clock that moves with tokio's (paused) clock.
struct TestClock {
    wall_at_start_ms: i64,
    started: Instant,
}

impl TestClock {
    fn new(wall_ms: i64) -> Arc<Self> {
        Arc::new(Self {
            wall_at_start_ms: wall_ms,
            started: Instant::now(),
        })
    }
}

impl Clock for TestClock {
    fn now_ms(&self) -> i64 {
        self.wall_at_start_ms + i64::try_from(self.started.elapsed().as_millis()).unwrap()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Call {
    host: String,
    at_ms: i64,
}

/// What the fake probes of one host do.
#[derive(Clone, Copy)]
struct Behaviour {
    ping_up: bool,
    ssh_up: bool,
}

#[derive(Default)]
struct FakeInner {
    hosts: HashMap<String, Behaviour>,
    delay: Duration,
    calls: Vec<Call>,
}

/// A probe runner that never touches the network: hosts are up unless a test says
/// otherwise, and every call is recorded with the (fake) wall-clock time.
#[derive(Clone)]
struct FakeProbes {
    inner: Arc<Mutex<FakeInner>>,
    clock: Arc<TestClock>,
}

impl FakeProbes {
    fn set(&self, host: &str, ping_up: bool, ssh_up: bool) {
        self.inner
            .lock()
            .unwrap()
            .hosts
            .insert(host.to_owned(), Behaviour { ping_up, ssh_up });
    }
    fn set_ping(&self, host: &str, up: bool) {
        self.set(host, up, true);
    }
    fn set_delay(&self, delay: Duration) {
        self.inner.lock().unwrap().delay = delay;
    }
    fn calls(&self) -> Vec<Call> {
        self.inner.lock().unwrap().calls.clone()
    }
    fn times_ms(&self) -> Vec<i64> {
        self.calls().iter().map(|c| c.at_ms).collect()
    }
}

impl ProbeRunner for FakeProbes {
    fn run(&self, spec: CheckSpec) -> BoxFuture<Vec<ProbeResult>> {
        let this = self.clone();
        Box::pin(async move {
            let (behaviour, delay) = {
                let mut inner = this.inner.lock().unwrap();
                inner.calls.push(Call {
                    host: spec.host.clone(),
                    at_ms: this.clock.now_ms(),
                });
                let b = inner.hosts.get(&spec.host).copied().unwrap_or(Behaviour {
                    ping_up: true,
                    ssh_up: true,
                });
                (b, inner.delay)
            };
            if !delay.is_zero() {
                sleep(delay).await;
            }
            let mut out = Vec::new();
            if behaviour.ping_up {
                let mut ping = ProbeResult::success(SubjectKind::Ping, "fake");
                ping.rtt_ms = Some(1);
                out.push(ping);
            } else {
                out.push(ProbeResult::failure(
                    SubjectKind::Ping,
                    FailureReason::Timeout,
                    "fake",
                ));
            }
            if spec.ssh_port.is_some() {
                out.push(if !behaviour.ping_up {
                    ProbeResult::skipped(SubjectKind::Ssh, "fake")
                } else if behaviour.ssh_up {
                    ProbeResult::success(SubjectKind::Ssh, "fake")
                } else {
                    ProbeResult::failure(SubjectKind::Ssh, FailureReason::Refused, "fake")
                });
            }
            out
        })
    }
}

#[derive(Clone, Default)]
struct CollectingSink(Arc<Mutex<Vec<RunReport>>>);

impl NotificationSink for CollectingSink {
    fn run_finished(&self, report: RunReport) {
        self.0.lock().unwrap().push(report);
    }
}

impl CollectingSink {
    fn reports(&self) -> Vec<RunReport> {
        self.0.lock().unwrap().clone()
    }
    /// Number of (offline, recovery) notify effects over all reports.
    fn notify_counts(&self) -> (usize, usize) {
        let effects: Vec<Effect> = self
            .reports()
            .iter()
            .flat_map(|r| r.transitions.iter().flat_map(|(_, t)| t.effects.clone()))
            .collect();
        let offline = effects
            .iter()
            .filter(|e| matches!(e, Effect::NotifyOffline { .. }))
            .count();
        let recovery = effects
            .iter()
            .filter(|e| matches!(e, Effect::NotifyRecovery { .. }))
            .count();
        (offline, recovery)
    }
}

// ------------------------------------------------------------------ harness

struct Harness {
    store: Store,
    handle: SchedulerHandle,
    probes: FakeProbes,
    sink: CollectingSink,
    clock: Arc<TestClock>,
    scheduler: Scheduler,
    _dir: tempfile::TempDir,
}

fn target_row(name: &str, host: &str, interval_secs: u32) -> TargetV1 {
    TargetV1 {
        name: name.into(),
        host: host.into(),
        enabled: true,
        interval_secs,
        ssh_port: None,
        https_port: None,
        https_sni: None,
        https_get: false,
        retry_delay_secs: None,
        retry_count: None,
        created_ms: T0_MS,
    }
}

/// An empty database in a temp dir (kept alive by the returned guard).
fn open_store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("pingwin.redb")).unwrap();
    (dir, store)
}

/// Start a scheduler on `store`. `rng` of `None` uses real randomness.
async fn start_with(
    dir: tempfile::TempDir,
    store: Store,
    clock: Arc<TestClock>,
    rng: Option<Rng>,
) -> Harness {
    let probes = FakeProbes {
        inner: Arc::default(),
        clock: Arc::clone(&clock),
    };
    let sink = CollectingSink::default();
    let scheduler = start(Deps {
        store: store.clone(),
        clock: clock.clone(),
        runner: Arc::new(probes.clone()),
        sink: Arc::new(sink.clone()),
        rng: rng.unwrap_or_else(queue::os_rng),
    })
    .await
    .unwrap();
    Harness {
        store,
        handle: scheduler.handle(),
        probes,
        sink,
        clock,
        scheduler,
        _dir: dir,
    }
}

/// A scheduler on an empty database with zero jitter (so times are exact).
async fn harness() -> Harness {
    let (dir, store) = open_store();
    start_with(dir, store, TestClock::new(T0_MS), Some(Box::new(|_| 0))).await
}

impl Harness {
    /// Create a target in the store and tell the scheduler, like the web layer will.
    async fn add(&self, row: TargetV1) -> u32 {
        let target = self.store.create_target(row).await.unwrap();
        self.handle.target_added(target.id).await;
        target.id
    }

    fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }

    async fn checks(&self, id: u32) -> Vec<(i64, Trigger)> {
        let mut checks = self
            .store
            .checks_between(id, i64::MIN, i64::MAX, 1000)
            .await
            .unwrap();
        checks.reverse();
        checks.iter().map(|c| (c.started_ms, c.trigger)).collect()
    }

    async fn ping_state(&self, id: u32) -> State {
        let subjects = self.store.subjects(id).await.unwrap();
        let (_, row) = subjects
            .iter()
            .find(|(k, _)| *k == SubjectKind::Ping)
            .unwrap();
        Status::from_row(row).state
    }

    async fn stop(self) {
        self.scheduler.shutdown().await;
    }
}

// ------------------------------------------------------------------ tests

#[tokio::test(start_paused = true)]
async fn a_new_target_is_checked_within_seconds() {
    let h = harness().await;
    let added_at = h.now_ms();
    let id = h.add(target_row("web", "10.0.0.1", HOUR_SECS)).await;
    sleep(secs(5)).await;

    let times = h.probes.times_ms();
    assert_eq!(times.len(), 1);
    assert!(times[0] - added_at <= 5_000, "first check too late");
    assert_eq!(h.checks(id).await[0].1, Trigger::Scheduled);
    assert_eq!(h.ping_state(id).await, State::Online);
    assert_eq!(h.sink.reports().len(), 1);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn runs_repeat_every_interval_plus_bounded_jitter() {
    // Real randomness here: whatever it picks must stay within +0..10%.
    let (dir, store) = open_store();
    let h = start_with(dir, store, TestClock::new(T0_MS), None).await;
    h.add(target_row("web", "10.0.0.1", 600)).await;
    sleep(secs(3 * 3600)).await;

    let times = h.probes.times_ms();
    assert!(times.len() >= 10, "only {} runs in 3 hours", times.len());
    for pair in times.windows(2) {
        let gap = pair[1] - pair[0];
        assert!((600_000..=660_000).contains(&gap), "gap {gap} ms");
    }
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn failure_degrades_then_recheck_goes_offline_with_one_notification() {
    let h = harness().await;
    h.probes.set_ping("10.0.0.1", false);
    let id = h.add(target_row("web", "10.0.0.1", HOUR_SECS)).await;

    // First run (after 3 s): Degraded, no notification yet.
    sleep(secs(4)).await;
    assert_eq!(h.ping_state(id).await, State::Degraded);
    assert_eq!(h.sink.notify_counts(), (0, 0));
    let first = h.probes.times_ms()[0];

    // The re-check comes exactly `retry_delay` (3 min) after the failure.
    sleep(secs(180)).await;
    let times = h.probes.times_ms();
    assert_eq!(times.len(), 2);
    assert_eq!(times[1] - first, 180_000);
    assert_eq!(h.ping_state(id).await, State::Offline);
    assert_eq!(h.sink.notify_counts(), (1, 0));
    let triggers: Vec<Trigger> = h.checks(id).await.iter().map(|c| c.1).collect();
    assert_eq!(triggers, [Trigger::Scheduled, Trigger::Retry]);

    // Both state changes were logged, in the same transaction as the checks.
    let events = h.store.events_between(0, i64::MAX, 10).await.unwrap();
    let messages: Vec<&str> = events.iter().rev().map(|e| e.message.as_str()).collect();
    assert_eq!(
        messages,
        [
            "ping: unchecked -> degraded (timeout)",
            "ping: degraded -> offline (timeout)"
        ]
    );
    assert_eq!(events[0].kind, EventKind::StateChange);
    assert_eq!(events[0].target_id, Some(id));

    // Offline stays quiet: the next regular run is a full interval after the
    // re-check, and a failure there sends nothing.
    sleep(secs(3600)).await;
    let times = h.probes.times_ms();
    assert_eq!(times.len(), 3);
    assert_eq!(times[2] - times[1], 3_600_000);
    assert_eq!(h.sink.notify_counts(), (1, 0));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn recovery_is_reported_with_the_outage_duration() {
    let h = harness().await;
    h.probes.set_ping("10.0.0.1", false);
    let id = h.add(target_row("web", "10.0.0.1", HOUR_SECS)).await;
    sleep(secs(184)).await;
    assert_eq!(h.ping_state(id).await, State::Offline);
    let first = h.probes.times_ms()[0];

    h.probes.set_ping("10.0.0.1", true);
    sleep(secs(3600)).await; // the next regular run
    assert_eq!(h.ping_state(id).await, State::Online);
    assert_eq!(h.sink.notify_counts(), (1, 1));

    let recovery = h
        .sink
        .reports()
        .iter()
        .flat_map(|r| r.transitions.iter().flat_map(|(_, t)| t.effects.clone()))
        .find_map(|e| match e {
            Effect::NotifyRecovery {
                outage,
                failing_since_ms,
                ..
            } => Some((outage, failing_since_ms)),
            _ => None,
        })
        .unwrap();
    assert_eq!(recovery.1, first);
    // Outage runs from the first failed probe to the recovering probe.
    assert!(recovery.0 >= secs(180 + 3600 - 10));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn degraded_that_recovers_sends_nothing() {
    let h = harness().await;
    h.probes.set_ping("10.0.0.1", false);
    let id = h.add(target_row("web", "10.0.0.1", HOUR_SECS)).await;
    sleep(secs(4)).await;
    h.probes.set_ping("10.0.0.1", true);
    sleep(secs(180)).await;
    assert_eq!(h.ping_state(id).await, State::Online);
    assert_eq!(h.sink.notify_counts(), (0, 0));
    let events = h.store.events_between(0, i64::MAX, 10).await.unwrap();
    assert_eq!(events.len(), 2); // degraded, then back online
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn check_now_does_not_shift_the_schedule() {
    let h = harness().await;
    let id = h.add(target_row("web", "10.0.0.1", HOUR_SECS)).await;
    sleep(secs(4)).await;
    let first = h.probes.times_ms()[0];

    sleep(secs(1000)).await;
    h.handle.check_now(id).await;
    sleep(secs(1)).await;
    let times = h.probes.times_ms();
    assert_eq!(times.len(), 2);
    assert_eq!(h.checks(id).await[1].1, Trigger::Manual);

    // The regular run still comes one interval after the FIRST run.
    sleep(secs(3600)).await;
    let times = h.probes.times_ms();
    assert_eq!(times.len(), 3);
    assert_eq!(times[2] - first, 3_600_000);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn manual_failure_schedules_a_recheck_that_replaces_the_pending_run() {
    let h = harness().await;
    let id = h.add(target_row("web", "10.0.0.1", HOUR_SECS)).await;
    sleep(secs(4)).await;
    let first = h.probes.times_ms()[0];

    sleep(secs(1000)).await;
    h.probes.set_ping("10.0.0.1", false);
    h.handle.check_now(id).await;
    sleep(secs(1)).await;
    let manual = h.probes.times_ms()[1];
    assert_eq!(h.ping_state(id).await, State::Degraded);

    // The re-check comes 3 minutes after the manual run, with trigger `retry`.
    sleep(secs(180)).await;
    let times = h.probes.times_ms();
    assert_eq!(times.len(), 3);
    assert_eq!(times[2] - manual, 180_000);
    assert_eq!(h.checks(id).await[2].1, Trigger::Retry);
    assert_eq!(h.ping_state(id).await, State::Offline);

    // The original regular run (first + 1 h) was replaced: the next run is one
    // interval after the re-check, not at first + 1 h.
    let retry = times[2];
    sleep(secs(3600)).await;
    let times = h.probes.times_ms();
    assert_eq!(times.len(), 4);
    assert_eq!(times[3] - retry, 3_600_000);
    assert!(times[3] > first + 3_600_000);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn manual_success_cancels_a_pending_recheck() {
    let h = harness().await;
    h.probes.set_ping("10.0.0.1", false);
    let id = h.add(target_row("web", "10.0.0.1", HOUR_SECS)).await;
    sleep(secs(4)).await; // Degraded, re-check pending in 3 minutes
    h.probes.set_ping("10.0.0.1", true);
    sleep(secs(10)).await;
    h.handle.check_now(id).await;
    sleep(secs(1)).await;
    assert_eq!(h.ping_state(id).await, State::Online);

    // No pointless re-check 3 minutes after the failure.
    sleep(secs(300)).await;
    assert_eq!(h.probes.calls().len(), 2);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn only_one_check_per_target_is_in_flight() {
    let h = harness().await;
    h.probes.set_delay(secs(100));
    let id = h.add(target_row("web", "10.0.0.1", HOUR_SECS)).await;
    sleep(secs(10)).await; // the first check is running (it takes 100 s)
    h.handle.check_now(id).await;
    h.handle.check_all().await;
    sleep(secs(10)).await;
    assert_eq!(h.probes.calls().len(), 1);

    sleep(secs(200)).await; // it finishes; nothing was queued behind it
    assert_eq!(h.probes.calls().len(), 1);
    assert_eq!(h.checks(id).await.len(), 1);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn deleting_a_target_with_a_check_in_flight_writes_nothing() {
    let h = harness().await;
    h.probes.set_delay(secs(100));
    h.probes.set_ping("10.0.0.1", false);
    let id = h.add(target_row("web", "10.0.0.1", HOUR_SECS)).await;
    sleep(secs(10)).await;
    assert_eq!(h.probes.calls().len(), 1); // in flight

    h.store.delete_target(id).await.unwrap();
    h.handle.target_deleted(id).await;
    sleep(secs(7200)).await;

    assert!(h.store.last_check(id).await.unwrap().is_none());
    assert!(h.store.subjects(id).await.unwrap().is_empty());
    assert!(
        h.store
            .events_between(0, i64::MAX, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(h.sink.reports().is_empty());
    assert_eq!(h.probes.calls().len(), 1); // and it is not scheduled again
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn disabled_targets_are_not_scheduled_and_enabling_schedules_them() {
    let h = harness().await;
    let mut row = target_row("web", "10.0.0.1", HOUR_SECS);
    row.enabled = false;
    let id = h.add(row.clone()).await;
    sleep(secs(2 * 3600)).await;
    assert!(h.probes.calls().is_empty());
    h.handle.check_now(id).await; // not scheduled: ignored
    sleep(secs(10)).await;
    assert!(h.probes.calls().is_empty());

    row.enabled = true;
    h.store.update_target(id, row.clone()).await.unwrap();
    h.handle.target_changed(id).await;
    sleep(secs(5)).await;
    assert_eq!(h.probes.calls().len(), 1);

    // Disabling again stops further runs.
    row.enabled = false;
    h.store.update_target(id, row).await.unwrap();
    h.handle.target_changed(id).await;
    sleep(secs(2 * 3600)).await;
    assert_eq!(h.probes.calls().len(), 1);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn editing_the_interval_recomputes_the_schedule() {
    let h = harness().await;
    let mut row = target_row("web", "10.0.0.1", 7 * 24 * 3600 - 1);
    let id = h.add(row.clone()).await;
    sleep(secs(4)).await;
    let first = h.probes.times_ms()[0];

    // From a week to 10 minutes: the next run is first + 10 min, not first + 1 week.
    sleep(secs(60)).await;
    row.interval_secs = 600;
    h.store.update_target(id, row).await.unwrap();
    h.handle.target_changed(id).await;
    sleep(secs(600)).await;
    let times = h.probes.times_ms();
    assert_eq!(times.len(), 2);
    assert_eq!(times[1] - first, 600_000);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn disabling_a_service_removes_its_subject() {
    let h = harness().await;
    let mut row = target_row("web", "10.0.0.1", 600);
    row.ssh_port = Some(22);
    let id = h.add(row.clone()).await;
    sleep(secs(4)).await;
    let kinds = |subjects: Vec<(SubjectKind, SubjectV1)>| -> Vec<SubjectKind> {
        subjects.into_iter().map(|(k, _)| k).collect()
    };
    assert_eq!(
        kinds(h.store.subjects(id).await.unwrap()),
        [SubjectKind::Ping, SubjectKind::Ssh]
    );

    row.ssh_port = None;
    h.store.update_target(id, row).await.unwrap();
    h.handle.target_changed(id).await;
    sleep(secs(700)).await;
    assert_eq!(
        kinds(h.store.subjects(id).await.unwrap()),
        [SubjectKind::Ping]
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn skipped_services_keep_their_state() {
    let h = harness().await;
    let mut row = target_row("web", "10.0.0.1", 600);
    row.ssh_port = Some(22);
    let id = h.add(row).await;
    h.probes.set("10.0.0.1", true, false); // ssh refuses
    sleep(secs(4)).await; // ssh Degraded
    h.probes.set("10.0.0.1", false, true); // now the host is down: ssh skipped
    sleep(secs(180)).await;

    let ssh = h
        .store
        .subjects(id)
        .await
        .unwrap()
        .into_iter()
        .find(|(k, _)| *k == SubjectKind::Ssh)
        .map(|(_, row)| Status::from_row(&row))
        .unwrap();
    assert_eq!(ssh.state, State::Degraded);
    assert_eq!(ssh.retries_left, 1); // no retry was used up
    let probes = h
        .store
        .probe_results_between(id, i64::MIN, i64::MAX, 10)
        .await
        .unwrap();
    assert!(
        probes
            .iter()
            .any(|p| p.kind == SubjectKind::Ssh && p.row.outcome == ProbeOutcome::Skipped.code())
    );
    h.stop().await;
}

// ---- restart

/// Save a finished run of `id` at `started_ms` with the given ping state.
async fn seed_run(store: &Store, target: &Target, started_ms: i64, state: State) {
    let status = Status {
        state,
        since_ms: started_ms,
        retries_left: u8::from(state == State::Degraded),
        last_reason: (state == State::Degraded).then_some(FailureReason::Timeout),
        failing_since_ms: (state == State::Degraded).then_some(started_ms),
    };
    let run = RunRecord {
        target_id: target.id,
        started_ms,
        finished_ms: started_ms,
        trigger: Trigger::Scheduled,
        probes: vec![],
        subjects: vec![(SubjectKind::Ping, status.to_row())],
        remove_subjects: vec![],
        events: vec![],
    };
    assert!(store.save_run(run).await.unwrap());
}

#[tokio::test(start_paused = true)]
async fn restart_with_a_degraded_subject_rechecks_at_last_check_plus_retry_delay() {
    let (dir, store) = open_store();
    let target = store
        .create_target(target_row("web", "10.0.0.1", HOUR_SECS))
        .await
        .unwrap();
    let last = T0_MS;
    seed_run(&store, &target, last, State::Degraded).await;

    // The process "restarts" 60 s after the failed check.
    let h = start_with(
        dir,
        store,
        TestClock::new(last + 60_000),
        Some(Box::new(|_| 0)),
    )
    .await;
    h.probes.set_ping("10.0.0.1", false);
    sleep(secs(100)).await;
    assert!(
        h.probes.calls().is_empty(),
        "too early: retry_delay is 180 s"
    );
    sleep(secs(30)).await;
    assert_eq!(h.probes.times_ms(), [last + 180_000]);
    assert_eq!(h.checks(target.id).await.last().unwrap().1, Trigger::Retry);
    // The stored state was restored: this failure was the re-check, so the
    // subject goes Offline at once (a fresh state would only be Degraded).
    assert_eq!(h.ping_state(target.id).await, State::Offline);
    assert_eq!(h.sink.notify_counts(), (1, 0));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn restart_with_a_healthy_target_waits_for_the_interval() {
    let (dir, store) = open_store();
    let target = store
        .create_target(target_row("web", "10.0.0.1", HOUR_SECS))
        .await
        .unwrap();
    seed_run(&store, &target, T0_MS, State::Online).await;
    let h = start_with(
        dir,
        store,
        TestClock::new(T0_MS + 600_000),
        Some(Box::new(|max| max)),
    )
    .await;
    // Due at last + 1 h + jitter. The test RNG returns the maximum, which for
    // an hour is capped at 5 minutes. Now is last + 10 min, so that is 3300 s away.
    sleep(secs(3200)).await;
    assert!(h.probes.calls().is_empty());
    sleep(secs(200)).await;
    assert_eq!(h.probes.times_ms(), [T0_MS + 3_600_000 + 300_000]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn restart_runs_overdue_and_never_checked_targets_staggered() {
    let (dir, store) = open_store();
    let a = store
        .create_target(target_row("a", "10.0.0.1", HOUR_SECS))
        .await
        .unwrap();
    let b = store
        .create_target(target_row("b", "10.0.0.2", HOUR_SECS))
        .await
        .unwrap();
    store
        .create_target(target_row("never", "10.0.0.3", HOUR_SECS))
        .await
        .unwrap();
    seed_run(&store, &a, T0_MS, State::Online).await;
    seed_run(&store, &b, T0_MS, State::Online).await;

    // Ten days later everything is overdue.
    let now = T0_MS + 10 * 86_400_000;
    let h = start_with(dir, store, TestClock::new(now), Some(Box::new(|_| 0))).await;
    sleep(secs(20)).await;

    let at: Vec<(String, i64)> = h
        .probes
        .calls()
        .into_iter()
        .map(|c| (c.host, c.at_ms - now))
        .collect();
    // Target order, `STARTUP_DELAY` after start, then one every `STARTUP_STAGGER`.
    let first = STARTUP_DELAY.as_millis() as i64;
    let step = STARTUP_STAGGER.as_millis() as i64;
    assert_eq!(
        at,
        [
            ("10.0.0.1".to_owned(), first),
            ("10.0.0.2".to_owned(), first + step),
            ("10.0.0.3".to_owned(), first + 2 * step),
        ]
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn shutdown_stops_the_loop() {
    let h = harness().await;
    h.add(target_row("web", "10.0.0.1", 600)).await;
    sleep(secs(4)).await;
    let calls = h.probes.calls().len();
    let probes = h.probes.clone();
    h.stop().await;
    sleep(secs(3600)).await;
    assert_eq!(probes.calls().len(), calls);
}
