//! Runs checks per target on their intervals, handles re-checks and manual triggers
//! (SOW §4.4).
//!
//! # Shape
//!
//! One tokio task (the *scheduler loop*, [`Loop::run`]) owns all scheduling state.
//! Nothing else touches it, so there are no locks: other parts of the program talk
//! to the loop by sending [`Command`]s through a [`SchedulerHandle`].
//!
//! The loop is a `tokio::select!` over three things and nothing else; there is no
//! polling and no fixed tick:
//!
//! 1. `sleep_until(earliest next run)`: wakes exactly when the first target is due;
//! 2. the **command channel**: a target was added, changed or deleted, or the user
//!    pressed "check now";
//! 3. the **results channel**: a spawned check task finished.
//!
//! Whichever happens first is handled, then the loop goes around again and
//! recomputes what it sleeps until.
//!
//! # One next-run time per target
//!
//! [`queue::NextRuns`] stores exactly one time per target. A re-check of a Degraded
//! target *replaces* the pending regular run instead of being a second entry, which
//! gives the spec's "re-checks take priority over the interval" for free and means a
//! stale timer can never fire an extra probe. After a re-check resolves, the next
//! regular run is counted from that run (start + interval + jitter).
//!
//! # Checks
//!
//! Each check is its own spawned task ([`check::run`]): it reads the target, probes
//! it, runs the state machine and saves everything in one database transaction. At
//! most one check per target is in flight; triggers for a target that is busy are
//! ignored. "Check now" (manual) leaves the regular schedule alone, unless it finds
//! a failure, in which case the re-check it schedules replaces the pending time.
//!
//! # After a restart
//!
//! History is not replayed. For each enabled target the loop reads the stored
//! subject states and the target's last check (one reverse range read) and applies
//! [`queue::plan_next`]: a Degraded subject means "last check + retry delay", else
//! "last check + interval + jitter", never checked means "in a few seconds", and a
//! time already in the past means "now", staggered a few seconds apart so a restart
//! does not fire every probe at once.
//!
//! # Seam to the notifier (milestone 4)
//!
//! The state machine's `NotifyOffline` / `NotifyRecovery` effects are **not**
//! acted on here. After every saved run the loop hands a [`RunReport`] with all
//! transitions of the run to a [`NotificationSink`]. The notifier of milestone 4
//! implements that trait (typically by pushing the report into its own queue) and
//! picks the notify effects out of the transitions. Until then [`LogSink`] only logs.
//!
//! # Testing
//!
//! Everything impure is injected through [`Deps`]: the wall clock ([`Clock`]), the
//! probes ([`ProbeRunner`]), the notifier ([`NotificationSink`]) and the random
//! source for jitter. Tests run on tokio's paused virtual time with a fake probe
//! runner, so they take no real time and use no network.

mod check;
pub mod queue;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use crate::probe::{self, CheckSpec, ProbeResult};
use crate::state::{self, State, Status, Transition};
use crate::store::codes::{SubjectKind, Trigger};
use crate::store::{Store, StoreError};
use check::{Finished, Outcome};
use queue::{NextRuns, Rng};

/// A new (or re-enabled) target is first checked this long after it appears.
pub const FIRST_CHECK_DELAY: Duration = Duration::from_secs(3);
/// After a restart, overdue targets start this long after startup, one every
/// [`STARTUP_STAGGER`].
pub const STARTUP_DELAY: Duration = Duration::from_secs(2);
pub const STARTUP_STAGGER: Duration = Duration::from_secs(3);

// ------------------------------------------------------------------ injected parts

/// Wall-clock time as Unix milliseconds. This is what gets stored in the database.
/// (Sleeping uses `tokio::time::Instant`, which tests can pause.)
pub trait Clock: Send + Sync + 'static {
    fn now_ms(&self) -> i64;
}

/// The real clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
    }
}

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Runs the probes of one target. The real one calls [`probe::run_check`]; tests
/// use a fake so that no network is involved.
pub trait ProbeRunner: Send + Sync + 'static {
    fn run(&self, spec: CheckSpec) -> BoxFuture<Vec<ProbeResult>>;
}

/// The real probes.
pub struct RealProbes;

impl ProbeRunner for RealProbes {
    fn run(&self, spec: CheckSpec) -> BoxFuture<Vec<ProbeResult>> {
        Box::pin(async move { probe::run_check(&spec).await })
    }
}

/// What happened in one saved check run. This is the hand-over to notifications.
#[derive(Debug, Clone)]
#[allow(
    dead_code,
    reason = "target_id and started_ms are read by the notifier (milestone 4)"
)]
pub struct RunReport {
    pub target_id: u32,
    pub target_name: String,
    /// Start of the run (Unix ms).
    pub started_ms: i64,
    /// What the state machine decided for each subject checked in this run. The
    /// notify effects (`Effect::NotifyOffline`, `Effect::NotifyRecovery`) are in
    /// here; subjects that were skipped have a transition without effects.
    pub transitions: Vec<(SubjectKind, Transition)>,
}

/// Receives a [`RunReport`] after every saved run (**the seam to milestone 4**).
///
/// `run_finished` is called from the scheduler loop, so it must return quickly and
/// must not block: an implementation that does real work (HTTP, SMTP, database)
/// should push the report into its own channel and return.
pub trait NotificationSink: Send + Sync + 'static {
    fn run_finished(&self, report: RunReport);
}

/// The default sink until notifications exist: logs the alerts that would be sent.
pub struct LogSink;

impl NotificationSink for LogSink {
    fn run_finished(&self, report: RunReport) {
        use state::Effect;
        for (kind, transition) in &report.transitions {
            for effect in &transition.effects {
                match effect {
                    Effect::NotifyOffline { reason, .. } => tracing::info!(
                        target = %report.target_name,
                        subject = kind.label(),
                        reason = reason.label(),
                        "RunReport: subject went offline (notification not wired yet)"
                    ),
                    Effect::NotifyRecovery { outage, .. } => tracing::info!(
                        target = %report.target_name,
                        subject = kind.label(),
                        outage_secs = outage.as_secs(),
                        "RunReport: subject recovered (notification not wired yet)"
                    ),
                    _ => {}
                }
            }
        }
        let states: Vec<String> = report
            .transitions
            .iter()
            .map(|(kind, t)| format!("{}={:?}", kind.label(), t.new_status.state).to_lowercase())
            .collect();
        tracing::info!(
            target = %report.target_name,
            states = %states.join(" "),
            "RunReport"
        );
    }
}

/// Everything the scheduler needs from the outside.
pub struct Deps {
    pub store: Store,
    pub clock: Arc<dyn Clock>,
    pub runner: Arc<dyn ProbeRunner>,
    pub sink: Arc<dyn NotificationSink>,
    pub rng: Rng,
}

impl Deps {
    /// Real clock, real probes, real randomness, log-only notifications.
    pub fn production(store: Store) -> Self {
        Self {
            store,
            clock: Arc::new(SystemClock),
            runner: Arc::new(RealProbes),
            sink: Arc::new(LogSink),
            rng: queue::os_rng(),
        }
    }
}

/// The parts check tasks need (shared between tasks through an `Arc`).
pub(crate) struct Env {
    pub store: Store,
    pub clock: Arc<dyn Clock>,
    pub runner: Arc<dyn ProbeRunner>,
}

// ------------------------------------------------------------------ commands

/// What other parts of the program can ask the scheduler to do.
///
/// For `TargetAdded`, `TargetChanged` and `TargetDeleted`, change the database
/// **first**, then send the command: the scheduler re-reads the target from the
/// database when it gets the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "sent by the web layer (milestone 6); only tests send them yet"
)]
pub enum Command {
    /// A target was created: check it within seconds.
    TargetAdded(u32),
    /// A target was edited (including enabled/disabled): re-read it; recompute its
    /// schedule if the interval changed.
    TargetChanged(u32),
    /// A target was deleted: forget it. A check still in flight is dropped.
    TargetDeleted(u32),
    /// "Check now" for one target.
    CheckNow(u32),
    /// "Check now" for every enabled target.
    CheckAll,
    /// Stop the loop.
    Shutdown,
}

/// A cheap-to-clone way to talk to the scheduler loop (hand it to the web layer).
#[derive(Clone)]
pub struct SchedulerHandle {
    tx: mpsc::Sender<Command>,
}

#[allow(
    dead_code,
    reason = "used by the web layer (milestone 6); only tests call them yet"
)]
impl SchedulerHandle {
    pub async fn send(&self, command: Command) {
        if self.tx.send(command).await.is_err() {
            tracing::warn!(?command, "scheduler is not running, command dropped");
        }
    }
    pub async fn target_added(&self, id: u32) {
        self.send(Command::TargetAdded(id)).await;
    }
    pub async fn target_changed(&self, id: u32) {
        self.send(Command::TargetChanged(id)).await;
    }
    pub async fn target_deleted(&self, id: u32) {
        self.send(Command::TargetDeleted(id)).await;
    }
    pub async fn check_now(&self, id: u32) {
        self.send(Command::CheckNow(id)).await;
    }
    pub async fn check_all(&self) {
        self.send(Command::CheckAll).await;
    }
}

/// A running scheduler: its handle plus the loop task.
pub struct Scheduler {
    handle: SchedulerHandle,
    task: JoinHandle<()>,
}

impl Scheduler {
    pub fn handle(&self) -> SchedulerHandle {
        self.handle.clone()
    }

    /// Stop the loop and wait for it. Checks still in flight are abandoned.
    pub async fn shutdown(self) {
        self.handle.send(Command::Shutdown).await;
        if let Err(e) = self.task.await {
            tracing::error!(error = %e, "scheduler task failed");
        }
    }
}

/// Load the stored state, plan every enabled target and start the loop.
pub async fn start(deps: Deps) -> Result<Scheduler, StoreError> {
    let (cmd_tx, cmd_rx) = mpsc::channel(64);
    let (res_tx, res_rx) = mpsc::channel(64);
    let mut lp = Loop {
        env: Arc::new(Env {
            store: deps.store,
            clock: deps.clock,
            runner: deps.runner,
        }),
        sink: deps.sink,
        rng: deps.rng,
        queue: NextRuns::default(),
        intervals: HashMap::new(),
        in_flight: HashSet::new(),
        tasks: JoinSet::new(),
        results_tx: res_tx,
    };
    lp.plan_startup().await?;
    let task = tokio::spawn(lp.run(cmd_rx, res_rx));
    Ok(Scheduler {
        handle: SchedulerHandle { tx: cmd_tx },
        task,
    })
}

// ------------------------------------------------------------------ the loop

/// State owned by the scheduler task.
struct Loop {
    env: Arc<Env>,
    sink: Arc<dyn NotificationSink>,
    rng: Rng,
    /// When each scheduled target runs next.
    queue: NextRuns,
    /// The interval of every enabled target. Also the set of targets that are
    /// scheduled at all: a disabled or deleted target is not in here.
    intervals: HashMap<u32, Duration>,
    /// Targets with a check task running.
    in_flight: HashSet<u32>,
    /// The spawned check tasks (so they can be aborted on shutdown).
    tasks: JoinSet<()>,
    results_tx: mpsc::Sender<Finished>,
}

fn interval_secs(secs: u32) -> Duration {
    Duration::from_secs(u64::from(secs))
}

impl Loop {
    /// The select loop; see the module docs.
    async fn run(
        mut self,
        mut commands: mpsc::Receiver<Command>,
        mut results: mpsc::Receiver<Finished>,
    ) {
        loop {
            // Collect finished task handles so the JoinSet does not grow.
            while let Some(joined) = self.tasks.try_join_next() {
                if let Err(e) = joined {
                    tracing::error!(error = %e, "check task failed");
                }
            }

            let next = self.queue.next_at();
            tokio::select! {
                // 1. The earliest run is due. With nothing scheduled, wait forever
                //    (the other two branches can still wake us).
                () = async {
                    match next {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => self.start_due_runs(),

                // 2. Someone sent a command. `None` means every sender is gone.
                command = commands.recv() => match command {
                    Some(Command::Shutdown) | None => break,
                    Some(command) => self.handle_command(command).await,
                },

                // 3. A check task finished. We hold a sender ourselves, so the
                //    channel never closes while the loop runs.
                Some(finished) = results.recv() => self.finished(finished),
            }
        }
        self.tasks.abort_all();
        tracing::info!("scheduler stopped");
    }

    // ---- time helpers

    /// Convert a wall-clock time to an `Instant` to sleep until. Times in the past
    /// become "now".
    fn instant_at(&self, wall_ms: i64) -> Instant {
        let ahead_ms = wall_ms.saturating_sub(self.env.clock.now_ms()).max(0);
        Instant::now() + Duration::from_millis(u64::try_from(ahead_ms).unwrap_or(0))
    }

    /// The next regular run of a run that started at `started_ms`.
    fn regular_run_after(&mut self, started_ms: i64, interval: Duration) -> Instant {
        let jitter = queue::jitter(interval, &mut self.rng);
        let at_ms = started_ms
            .saturating_add(i64::try_from((interval + jitter).as_millis()).unwrap_or(i64::MAX));
        self.instant_at(at_ms)
    }

    // ---- startup

    /// The restart rule (see the module docs): derive each target's next run from
    /// its stored subjects and last check.
    async fn plan_startup(&mut self) -> Result<(), StoreError> {
        let store = self.env.store.clone();
        let settings = store.load_settings().await?;
        let now_ms = self.env.clock.now_ms();
        let mut overdue: Vec<(u32, bool)> = Vec::new();

        for target in store.list_targets().await? {
            if !target.row.enabled {
                continue;
            }
            let interval = interval_secs(target.row.interval_secs);
            self.intervals.insert(target.id, interval);

            let any_degraded = store
                .subjects(target.id)
                .await?
                .iter()
                .any(|(_, row)| Status::from_row(row).state == State::Degraded);
            let last = store.last_check(target.id).await?.map(|c| c.started_ms);
            let policy = settings.policy_for(&target.row);
            let jitter = queue::jitter(interval, &mut self.rng);
            let plan = queue::plan_next(
                last,
                any_degraded,
                interval,
                policy.retry_delay,
                jitter,
                now_ms,
            );

            tracing::info!(
                target = %target.row.name,
                last_check_ms = ?last,
                degraded = any_degraded,
                in_secs = (plan.at_ms - now_ms).max(0) / 1000,
                "planned first run"
            );
            if plan.at_ms <= now_ms {
                overdue.push((target.id, plan.retry));
            } else {
                self.queue
                    .set(target.id, self.instant_at(plan.at_ms), plan.retry);
            }
        }

        // Overdue (or never checked): start soon, but one after the other.
        let now = Instant::now();
        for (n, (id, retry)) in overdue.into_iter().enumerate() {
            let at = now + STARTUP_DELAY + STARTUP_STAGGER * u32::try_from(n).unwrap_or(u32::MAX);
            self.queue.set(id, at, retry);
        }
        Ok(())
    }

    // ---- running checks

    /// Start every run that is due now.
    fn start_due_runs(&mut self) {
        while let Some((id, slot)) = self.queue.pop_due(Instant::now()) {
            // Retry = this run was due because of a re-check.
            let trigger = if slot.retry {
                Trigger::Retry
            } else {
                Trigger::Scheduled
            };
            // If a manual check of this target is still running, it counts as
            // this run: when it finishes it schedules the next one.
            self.start_run(id, trigger);
        }
    }

    /// Spawn a check task unless one is already running for this target.
    fn start_run(&mut self, id: u32, trigger: Trigger) {
        if !self.in_flight.insert(id) {
            tracing::debug!(
                target_id = id,
                ?trigger,
                "check already in flight, ignoring"
            );
            return;
        }
        let env = Arc::clone(&self.env);
        let results_tx = self.results_tx.clone();
        self.tasks.spawn(async move {
            let finished = check::run(&env, id, trigger).await;
            // The loop only goes away on shutdown, when nobody needs the result.
            let _ = results_tx.send(finished).await;
        });
    }

    /// A check task is done: decide the target's next run and report the run.
    fn finished(&mut self, finished: Finished) {
        let Finished {
            target_id: id,
            trigger,
            started_ms,
            outcome,
        } = finished;
        self.in_flight.remove(&id);

        let (recheck_at_ms, report) = match outcome {
            Outcome::TargetGone => {
                // Deleted while the check was running: nothing was written.
                self.intervals.remove(&id);
                self.queue.remove(id);
                return;
            }
            Outcome::Error(message) => {
                tracing::error!(target_id = id, error = %message, "check failed to run");
                (None, None)
            }
            Outcome::Done {
                recheck_at_ms,
                report,
            } => (recheck_at_ms, Some(report)),
        };
        // A re-check REPLACES whatever was pending (see `reschedule`).
        let recheck = recheck_at_ms.map(|ms| self.instant_at(ms));
        self.reschedule(id, recheck, trigger, started_ms);
        if let Some(report) = report {
            self.sink.run_finished(report);
        }
    }

    /// Set the target's next run after a check. `recheck` is the re-check the
    /// state machine asked for, if any.
    fn reschedule(&mut self, id: u32, recheck: Option<Instant>, trigger: Trigger, started_ms: i64) {
        // Disabled or deleted meanwhile: do not schedule it again.
        let Some(interval) = self.intervals.get(&id).copied() else {
            return;
        };
        if let Some(at) = recheck {
            self.queue.set(id, at, true);
            return;
        }
        match (trigger, self.queue.get(id)) {
            // A manual run does not shift the regular schedule...
            (Trigger::Manual, Some(slot)) if !slot.retry => {}
            // ...but a pending re-check is moot now that the target is healthy
            // again (or its host is down), and a manual run with nothing
            // pending (the due time passed while it ran) needs a next run too.
            // Scheduled and retry runs always continue from their own start.
            _ => {
                let at = self.regular_run_after(started_ms, interval);
                self.queue.set(id, at, false);
            }
        }
    }

    // ---- commands

    async fn handle_command(&mut self, command: Command) {
        match command {
            Command::TargetAdded(id) | Command::TargetChanged(id) => self.reload_target(id).await,
            Command::TargetDeleted(id) => {
                self.intervals.remove(&id);
                self.queue.remove(id);
            }
            Command::CheckNow(id) => {
                if self.intervals.contains_key(&id) {
                    self.start_run(id, Trigger::Manual);
                } else {
                    tracing::debug!(target_id = id, "check now: target is not scheduled");
                }
            }
            Command::CheckAll => {
                let ids: Vec<u32> = self.intervals.keys().copied().collect();
                for id in ids {
                    self.start_run(id, Trigger::Manual);
                }
            }
            Command::Shutdown => {}
        }
    }

    /// Re-read a target after it was added or edited and fix its schedule.
    async fn reload_target(&mut self, id: u32) {
        let target = match self.env.store.get_target(id).await {
            Ok(target) => target,
            Err(e) => {
                tracing::error!(target_id = id, error = %e, "cannot reload target");
                return;
            }
        };
        let Some(target) = target.filter(|t| t.row.enabled) else {
            // Deleted or disabled: not scheduled.
            self.intervals.remove(&id);
            self.queue.remove(id);
            return;
        };
        let interval = interval_secs(target.row.interval_secs);
        let old = self.intervals.insert(id, interval);
        match old {
            // New (or re-enabled) target: first check within seconds.
            None => self
                .queue
                .set(id, Instant::now() + FIRST_CHECK_DELAY, false),
            // Interval edited: recompute from the last check, unless a re-check is
            // pending (that has priority and does not depend on the interval).
            Some(old) if old != interval => {
                if matches!(self.queue.get(id), Some(slot) if !slot.retry) {
                    self.replan_after_interval_change(id, interval).await;
                }
            }
            Some(_) => {}
        }
    }

    async fn replan_after_interval_change(&mut self, id: u32, interval: Duration) {
        let last = match self.env.store.last_check(id).await {
            Ok(last) => last.map(|c| c.started_ms),
            Err(e) => {
                tracing::error!(target_id = id, error = %e, "cannot read last check");
                return;
            }
        };
        let now_ms = self.env.clock.now_ms();
        let jitter = queue::jitter(interval, &mut self.rng);
        let plan = queue::plan_next(last, false, interval, Duration::ZERO, jitter, now_ms);
        let at = if plan.at_ms <= now_ms {
            Instant::now() + FIRST_CHECK_DELAY
        } else {
            self.instant_at(plan.at_ms)
        };
        self.queue.set(id, at, false);
    }
}
