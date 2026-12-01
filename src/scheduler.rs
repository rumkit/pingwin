//! Runs checks per target on their intervals, handles re-checks and manual triggers
//! (SOW §4.4).
//!
//! # Shape
//!
//! One tokio task (the *scheduler loop*, [`Loop::run`]) owns all scheduling state.
//! Nothing else touches it, so there are no locks: other parts of the program talk
//! to the loop by sending [`Command`]s through a [`SchedulerHandle`].
//!
//! The loop is a `tokio::select!` over a few things and nothing else; there is no
//! polling and no fixed tick:
//!
//! 1. `sleep_until(earliest next run)`: wakes exactly when the first target is due;
//! 2. `sleep_until(earliest reload retry)`: a target that could not be read from
//!    the database after an add/edit command is tried again;
//! 3. the **command channel**: a target was added, changed or deleted, or the user
//!    pressed "check now";
//! 4. the **[`JoinSet`] of check tasks**: a spawned check task finished (or died).
//!
//! Whichever happens first is handled, then the loop goes around again and
//! recomputes what it sleeps until.
//!
//! # Why a `JoinSet`
//!
//! A [`JoinSet`] is a group of spawned tasks you can wait on with `join_next()`
//! ("give me whichever task finishes next"). The check tasks return their
//! [`Finished`] report as their result, so no results channel is needed, and a
//! task that **panics** shows up as an `Err` we can act on (the target is
//! rescheduled) instead of being lost together with its "in flight" mark. This
//! only works because panics unwind: the release profile deliberately does not
//! use `panic = "abort"`, which would kill the whole process on the first panic.
//!
//! # Telling the dashboard what is next
//!
//! Next-run times only exist in memory, so the loop publishes them through a
//! [`tokio::sync::watch`] channel (one current value, many readers, readers only
//! ever see the latest). [`SchedulerHandle::next_runs`] hands out a receiver of
//! the map `target id -> NextRunInfo`.
//!
//! # Wall clock versus monotonic clock
//!
//! Stored times and computed run times are wall-clock (they must survive a
//! restart); sleeping uses the monotonic clock. When the wall clock is wrong the
//! two disagree, so every computed run is capped to what it could legitimately be
//! ([`cap_ahead`]) and a warning is logged when the cap applies.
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
//! If a check cannot be saved (database error) or its task panics, a pending
//! re-check is not lost: a failed re-check is repeated after `retry_delay`, and
//! otherwise the regular schedule continues.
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
//! # Seam to the notifier
//!
//! The state machine's `NotifyOffline` / `NotifyRecovery` effects are **not**
//! acted on here. After every saved run the loop hands a [`RunReport`] with all
//! transitions of the run to a [`NotificationSink`]. `serve` plugs in
//! `notify::wiring::NotifySink`, which pushes the report into the notifier's own
//! queue. [`LogSink`] (the default of [`Deps::production`]) only logs.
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

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{self, JoinHandle, JoinSet};
use tokio::time::Instant;

use crate::probe::{self, CheckSpec, ProbeResult};
use crate::state::{self, State, Status, Transition};
use crate::store::codes::{SubjectKind, Trigger};
use crate::store::{Settings, Store, StoreError, Target};
use check::{Finished, Outcome};
use queue::{MAX_JITTER, NextRuns, Rng};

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

/// Receives a [`RunReport`] after every saved run (the seam to the notifier).
///
/// `run_finished` is called from the scheduler loop, so it must return quickly and
/// must not block: an implementation that does real work (HTTP, SMTP, database)
/// should push the report into its own channel and return.
pub trait NotificationSink: Send + Sync + 'static {
    fn run_finished(&self, report: RunReport);
}

/// Logs every run report and the alerts in it. Sends nothing; the real sink
/// (`notify::wiring::NotifySink`) logs through this too.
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
                        "RunReport: subject went offline"
                    ),
                    Effect::NotifyRecovery { outage, .. } => tracing::info!(
                        target = %report.target_name,
                        subject = kind.label(),
                        outage_secs = outage.as_secs(),
                        "RunReport: subject recovered"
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
///
/// `CheckNow` and `CheckAll` carry a [`oneshot`] sender: a channel that delivers
/// exactly one value. The scheduler answers through it, which is how "check now"
/// can tell the user whether anything was started. Use the
/// [`SchedulerHandle::check_now`] / [`SchedulerHandle::check_all`] wrappers
/// instead of building these by hand.
#[derive(Debug)]
pub enum Command {
    /// A target was created: check it within seconds.
    TargetAdded(u32),
    /// A target was edited (including enabled/disabled): re-read it; recompute its
    /// schedule if the interval changed.
    TargetChanged(u32),
    /// A target was deleted: forget it. A check still in flight is dropped.
    TargetDeleted(u32),
    /// "Check now" for one target.
    CheckNow {
        id: u32,
        reply: oneshot::Sender<CheckNowResult>,
    },
    /// "Check now" for every enabled target.
    CheckAll {
        reply: oneshot::Sender<CheckAllResult>,
    },
    /// Stop the loop.
    Shutdown,
}

/// What happened to a "check now" for one target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckNowResult {
    /// A manual check was started.
    Started,
    /// A check of this target is already running, or the target is still being
    /// (re)loaded after a database error; nothing was started. Try again shortly.
    Busy,
    /// The target exists but is disabled, so it is not scheduled.
    Disabled,
    /// No such target.
    Unknown,
}

/// What happened to a "check now" for all targets: how many enabled targets got a
/// check and how many were skipped because one was already running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckAllResult {
    pub started: usize,
    pub busy: usize,
}

/// When a target runs next, as published for the dashboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code, reason = "read by the dashboard (milestone 5)")]
pub struct NextRunInfo {
    /// Wall-clock time (Unix ms) of the next run. `None` means a check is running
    /// right now and the next run is not known yet (it is decided when the check
    /// finishes).
    pub at_ms: Option<i64>,
    /// The next run is a re-check of a Degraded subject, not a regular run.
    pub retry: bool,
    /// A check of this target is running right now.
    pub in_flight: bool,
    /// What started the check that is running right now (`None` when none is),
    /// so the dashboard can say "re-check running".
    pub running: Option<Trigger>,
}

/// The published next-run info of every enabled target, by target id. Shared
/// through an `Arc`, so handing a copy to a reader costs a pointer clone.
pub type NextRunMap = Arc<HashMap<u32, NextRunInfo>>;

/// A cheap-to-clone way to talk to the scheduler loop (hand it to the web layer).
#[derive(Clone)]
pub struct SchedulerHandle {
    tx: mpsc::Sender<Command>,
    next_rx: watch::Receiver<NextRunMap>,
}

impl SchedulerHandle {
    pub async fn send(&self, command: Command) {
        if self.tx.send(command).await.is_err() {
            tracing::warn!("scheduler is not running, command dropped");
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

    /// Ask for a manual check of one target and wait for the answer. `None` if the
    /// scheduler is not running (the reply channel was dropped unanswered).
    pub async fn check_now(&self, id: u32) -> Option<CheckNowResult> {
        let (reply, answer) = oneshot::channel();
        self.send(Command::CheckNow { id, reply }).await;
        answer.await.ok()
    }

    /// Ask for a manual check of every enabled target. `None` if the scheduler is
    /// not running.
    pub async fn check_all(&self) -> Option<CheckAllResult> {
        let (reply, answer) = oneshot::channel();
        self.send(Command::CheckAll { reply }).await;
        answer.await.ok()
    }

    /// When each enabled target runs next.
    ///
    /// A [`watch`] channel keeps **one current value** that many readers can
    /// look at: the scheduler overwrites it whenever a next-run time, a re-check
    /// flag or an in-flight flag changes, and a reader always sees the latest
    /// value (intermediate ones may be skipped, which is what a dashboard wants).
    /// `receiver.borrow()` gives the current map without waiting;
    /// `receiver.changed().await` waits for the next update.
    ///
    /// The dashboard reads this instead of asking the database, because next-run
    /// times only exist in the scheduler's memory.
    pub fn next_runs(&self) -> watch::Receiver<NextRunMap> {
        self.next_rx.clone()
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
    let (next_tx, next_rx) = watch::channel(NextRunMap::default());
    let mut lp = Loop::new(deps, next_tx);
    lp.plan_startup().await?;
    // Publish the startup plan before the handle exists, so the first reader
    // already sees every target.
    lp.publish();
    let task = tokio::spawn(lp.run(cmd_rx));
    Ok(Scheduler {
        handle: SchedulerHandle {
            tx: cmd_tx,
            next_rx,
        },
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
    /// What each scheduled target probes, to notice an edit that changes it.
    probe_cfgs: HashMap<u32, ProbeCfg>,
    /// Targets with a check task running.
    in_flight: HashSet<u32>,
    /// A re-check came due while a manual check of the target was still running,
    /// so it was not started. If the manual check then fails to run (database
    /// error), the re-check must not be lost.
    retry_due_while_busy: HashSet<u32>,
    /// The spawned check tasks.
    ///
    /// A [`JoinSet`] owns a group of spawned tasks and lets us wait for "whichever
    /// finishes next" with `join_next()`. Each task returns its [`Finished`] value
    /// as its result, so there is no separate results channel. It also reports a
    /// task that **panicked** as an `Err` instead of silently losing it (needs
    /// unwinding panics, so no `panic = "abort"` in the release profile), and
    /// `abort_all()` stops every task on shutdown.
    tasks: JoinSet<Finished>,
    /// Which target and trigger each spawned task belongs to. A task that panics
    /// returns no [`Finished`], so this is how the loop learns whose check died.
    running: HashMap<task::Id, (u32, Trigger)>,
    /// Targets whose reload from the database failed, and when to try again.
    reloads: HashMap<u32, Instant>,
    /// The sender side of [`SchedulerHandle::next_runs`].
    next_tx: watch::Sender<NextRunMap>,
    /// What was last published (to skip publishing identical state).
    published: HashMap<u32, PublishedSlot>,
}

/// (next run, is a re-check, trigger of the running check) of one target, as
/// last published.
type PublishedSlot = (Option<Instant>, bool, Option<Trigger>);

/// How long shutdown waits for aborted check tasks to end.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(2);

fn interval_secs(secs: u32) -> Duration {
    Duration::from_secs(u64::from(secs))
}

fn millis(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// Sleep until `at`, or forever if there is nothing to wait for (the other
/// `select!` branches can still wake the loop).
async fn sleep_until_opt(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Limit how far in the future a computed run may be.
///
/// Next-run times are computed from the **wall clock** (they come from stored
/// timestamps), but the loop sleeps on the monotonic clock. If the wall clock is
/// wrong (a host booted with its clock far behind, a clock stepped backwards, a
/// stored last check in the future), "wall time minus now" can be days or years
/// and the target would not be checked for just as long. Every computed run
/// therefore has a ceiling: what it could legitimately be at most (an interval
/// plus jitter, or a retry delay). Returns the delay to use and whether the cap
/// applied.
fn cap_ahead(ahead_ms: i64, max_ahead: Duration) -> (Duration, bool) {
    let ahead = Duration::from_millis(u64::try_from(ahead_ms.max(0)).unwrap_or(0));
    if ahead > max_ahead {
        (max_ahead, true)
    } else {
        (ahead, false)
    }
}

/// The fields of a target that decide what a check probes. A change in any of
/// them (not the name, interval or retry settings) triggers a check soon.
type ProbeCfg = (String, Option<u16>, Option<u16>, Option<String>, bool);

fn probe_cfg(target: &Target) -> ProbeCfg {
    let r = &target.row;
    (
        r.host.clone(),
        r.ssh_port,
        r.https_port,
        r.https_sni.clone(),
        r.https_get,
    )
}

impl Loop {
    fn new(deps: Deps, next_tx: watch::Sender<NextRunMap>) -> Self {
        Self {
            env: Arc::new(Env {
                store: deps.store,
                clock: deps.clock,
                runner: deps.runner,
            }),
            sink: deps.sink,
            rng: deps.rng,
            queue: NextRuns::default(),
            intervals: HashMap::new(),
            probe_cfgs: HashMap::new(),
            in_flight: HashSet::new(),
            retry_due_while_busy: HashSet::new(),
            tasks: JoinSet::new(),
            running: HashMap::new(),
            reloads: HashMap::new(),
            next_tx,
            published: HashMap::new(),
        }
    }

    /// The select loop; see the module docs.
    async fn run(mut self, mut commands: mpsc::Receiver<Command>) {
        loop {
            let next_run = self.queue.next_at();
            let next_reload = self.reloads.values().min().copied();
            tokio::select! {
                // 1. The earliest run is due.
                () = sleep_until_opt(next_run) => self.start_due_runs(),

                // 2. A target that could not be loaded is due for another try.
                () = sleep_until_opt(next_reload) => self.reload_due().await,

                // 3. Someone sent a command. `None` means every sender is gone.
                command = commands.recv() => match command {
                    Some(Command::Shutdown) | None => break,
                    Some(command) => self.handle_command(command).await,
                },

                // 4. A check task finished, or died. `join_next_with_id` also
                //    yields the task id, so a panicked task can be traced to its
                //    target. With no tasks it would return `None` at once, hence
                //    the guard: the branch is simply off then.
                Some(joined) = self.tasks.join_next_with_id(), if !self.tasks.is_empty() => {
                    self.task_joined(joined).await;
                }
            }
            // Whatever happened, tell the readers of `next_runs()` (if it changed).
            self.publish();
        }
        self.tasks.abort_all();
        // Let the aborted tasks finish (they only need to be polled once more to
        // notice the abort). Bounded, so a task stuck in blocking code cannot
        // hold up shutdown. Harmless either way: dropping the `JoinSet` would
        // abort them anyway, this only lets them end cleanly first.
        let drain = async { while self.tasks.join_next().await.is_some() {} };
        if tokio::time::timeout(SHUTDOWN_DRAIN, drain).await.is_err() {
            tracing::warn!("some check tasks did not stop in time, abandoning them");
        }
        tracing::info!("scheduler stopped");
    }

    // ---- publishing

    /// Update the [`NextRunInfo`] map readers see through
    /// [`SchedulerHandle::next_runs`], if anything changed.
    fn publish(&mut self) {
        let mut state: HashMap<u32, PublishedSlot> = HashMap::new();
        let running: HashMap<u32, Trigger> = self.running.values().copied().collect();
        for &id in self.intervals.keys() {
            let slot = self.queue.get(id);
            state.insert(
                id,
                (
                    slot.map(|s| s.at),
                    slot.is_some_and(|s| s.retry),
                    running.get(&id).copied(),
                ),
            );
        }
        // Compare the monotonic times, not the derived wall times: those drift a
        // millisecond between calls and would make every call look like a change.
        if state == self.published {
            return;
        }
        let now_ms = self.env.clock.now_ms();
        let now = Instant::now();
        let map: HashMap<u32, NextRunInfo> = state
            .iter()
            .map(|(&id, &(at, retry, running))| {
                let at_ms =
                    at.map(|at| now_ms.saturating_add(millis(at.saturating_duration_since(now))));
                (
                    id,
                    NextRunInfo {
                        at_ms,
                        retry,
                        in_flight: running.is_some(),
                        running,
                    },
                )
            })
            .collect();
        // `send_replace` works even when nobody is listening (plain `send` would
        // report an error then).
        self.next_tx.send_replace(Arc::new(map));
        self.published = state;
    }

    // ---- time helpers

    /// Convert a wall-clock time to an `Instant` to sleep until. Times in the
    /// past become "now". `max_ahead` caps how far away the result may be (see
    /// [`cap_ahead`]); `what` names the run in the warning when the cap applies.
    fn instant_at(&self, wall_ms: i64, max_ahead: Duration, what: &str) -> Instant {
        let ahead_ms = wall_ms.saturating_sub(self.env.clock.now_ms());
        let (ahead, capped) = cap_ahead(ahead_ms, max_ahead);
        if capped {
            tracing::warn!(
                what,
                computed_secs = ahead_ms / 1000,
                used_secs = ahead.as_secs(),
                "computed run is implausibly far ahead (is the system clock wrong?), using the cap"
            );
        }
        Instant::now() + ahead
    }

    /// The next regular run of a run that started at `started_ms`: one interval
    /// plus jitter later, never more than `interval + MAX_JITTER` from now.
    fn regular_run_after(&mut self, started_ms: i64, interval: Duration) -> Instant {
        let jitter = queue::jitter(interval, &mut self.rng);
        let at_ms = started_ms.saturating_add(millis(interval + jitter));
        self.instant_at(at_ms, interval + MAX_JITTER, "regular run")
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
            self.probe_cfgs.insert(target.id, probe_cfg(&target));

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
                // A stored last check in the future (clock was wrong) would give
                // a plan far beyond what an interval or retry delay allows.
                let (max_ahead, what) = if plan.retry {
                    (policy.retry_delay, "re-check after restart")
                } else {
                    (interval + MAX_JITTER, "regular run after restart")
                };
                self.queue.set(
                    target.id,
                    self.instant_at(plan.at_ms, max_ahead, what),
                    plan.retry,
                );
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
            if !self.start_run(id, trigger) && slot.retry {
                self.retry_due_while_busy.insert(id);
            }
        }
    }

    /// Spawn a check task unless one is already running for this target. Returns
    /// whether a task was started.
    fn start_run(&mut self, id: u32, trigger: Trigger) -> bool {
        if !self.in_flight.insert(id) {
            tracing::debug!(
                target_id = id,
                ?trigger,
                "check already in flight, ignoring"
            );
            return false;
        }
        let env = Arc::clone(&self.env);
        let handle = self
            .tasks
            .spawn(async move { check::run(&env, id, trigger).await });
        self.running.insert(handle.id(), (id, trigger));
        true
    }

    /// A task left the [`JoinSet`]: it finished normally, or it panicked.
    async fn task_joined(&mut self, joined: Result<(task::Id, Finished), task::JoinError>) {
        match joined {
            Ok((task_id, finished)) => {
                self.running.remove(&task_id);
                self.finished(finished);
            }
            Err(error) => {
                // The task died before it could report (a panic in a probe, say).
                // Without this the target would stay "in flight" forever and
                // never be scheduled again. Report it as a run that failed to
                // run, which reschedules the target like any other error.
                let Some((id, trigger)) = self.running.remove(&error.id()) else {
                    tracing::error!(%error, "an unknown check task failed");
                    return;
                };
                tracing::error!(target_id = id, %error, "check task panicked");
                // The panicked task never reported its policy, so load the
                // target's effective `retry_delay` again (per-target override
                // over the global setting); defaults if the database fails too.
                let retry_delay = Self::effective_retry_delay(&self.env.store, id).await;
                self.finished(Finished {
                    target_id: id,
                    trigger,
                    started_ms: self.env.clock.now_ms(),
                    retry_delay,
                    outcome: Outcome::Error("the check task panicked".into()),
                });
            }
        }
    }

    /// The `retry_delay` that applies to target `id` (its own override, else the
    /// global setting), or the default if it cannot be read.
    async fn effective_retry_delay(store: &Store, id: u32) -> Duration {
        let loaded = async {
            let settings = store.load_settings().await?;
            let target = store.get_target(id).await?;
            Ok::<_, StoreError>(match target {
                Some(t) => settings.policy_for(&t.row).retry_delay,
                None => settings.retry_delay,
            })
        };
        loaded.await.unwrap_or_else(|e| {
            tracing::warn!(target_id = id, error = %e, "cannot read retry delay, using the default");
            Settings::default().retry_delay
        })
    }

    /// A check task is done: decide the target's next run and report the run.
    fn finished(&mut self, finished: Finished) {
        let Finished {
            target_id: id,
            trigger,
            started_ms,
            retry_delay,
            outcome,
        } = finished;
        self.in_flight.remove(&id);
        let retry_was_due = self.retry_due_while_busy.remove(&id);

        let (recheck_at_ms, report) = match outcome {
            Outcome::TargetGone => {
                // Deleted while the check was running: nothing was written.
                self.intervals.remove(&id);
                self.queue.remove(id);
                return;
            }
            Outcome::Error(message) => {
                tracing::error!(target_id = id, error = %message, "check failed to run");
                self.reschedule_after_error(
                    id,
                    trigger == Trigger::Retry || retry_was_due,
                    started_ms,
                    retry_delay,
                );
                return;
            }
            Outcome::Done {
                recheck_at_ms,
                report,
            } => (recheck_at_ms, report),
        };
        // A re-check REPLACES whatever was pending (see `reschedule`).
        let recheck =
            recheck_at_ms.map(|ms| self.instant_at(ms, retry_delay, "re-check after a failure"));
        self.reschedule(id, recheck, trigger, started_ms);
        self.sink.run_finished(report);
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

    /// The run could not be saved (database error, or the task panicked), so the
    /// state machine has not seen it. Do not lose what was pending:
    ///
    /// - if the target has a pending run (a manual run leaves the regular run or
    ///   a re-check in the queue), keep it as it is;
    /// - a failed **re-check** is tried again after `retry_delay`, instead of
    ///   waiting a whole interval with the target stuck in Degraded;
    /// - anything else continues the regular schedule.
    fn reschedule_after_error(
        &mut self,
        id: u32,
        retry_was_due: bool,
        started_ms: i64,
        retry_delay: Duration,
    ) {
        let Some(interval) = self.intervals.get(&id).copied() else {
            return;
        };
        if self.queue.get(id).is_some() {
            return;
        }
        if retry_was_due {
            self.queue.set(id, Instant::now() + retry_delay, true);
        } else {
            let at = self.regular_run_after(started_ms, interval);
            self.queue.set(id, at, false);
        }
    }

    // ---- commands

    async fn handle_command(&mut self, command: Command) {
        match command {
            Command::TargetAdded(id) | Command::TargetChanged(id) => self.reload_target(id).await,
            Command::TargetDeleted(id) => {
                self.intervals.remove(&id);
                self.queue.remove(id);
                self.reloads.remove(&id);
            }
            Command::CheckNow { id, reply } => {
                let result = if self.reloads.contains_key(&id) {
                    // A reload of this target failed and is waiting for its retry,
                    // so the target is not scheduled yet even though it may be
                    // enabled. Say "busy, try again shortly" rather than a wrong
                    // "disabled".
                    CheckNowResult::Busy
                } else if self.intervals.contains_key(&id) {
                    if self.start_run(id, Trigger::Manual) {
                        CheckNowResult::Started
                    } else {
                        CheckNowResult::Busy
                    }
                } else {
                    // Not scheduled: disabled, or not there at all?
                    match self.env.store.get_target(id).await {
                        Ok(Some(_)) => CheckNowResult::Disabled,
                        Ok(None) => CheckNowResult::Unknown,
                        Err(e) => {
                            tracing::warn!(target_id = id, error = %e, "check now: cannot read target");
                            CheckNowResult::Unknown
                        }
                    }
                };
                // The asker may have gone away; nothing to do then.
                let _ = reply.send(result);
            }
            Command::CheckAll { reply } => {
                let ids: Vec<u32> = self.intervals.keys().copied().collect();
                let mut result = CheckAllResult {
                    started: 0,
                    busy: 0,
                };
                for id in ids {
                    if self.start_run(id, Trigger::Manual) {
                        result.started += 1;
                    } else {
                        result.busy += 1;
                    }
                }
                let _ = reply.send(result);
            }
            Command::Shutdown => {}
        }
    }

    /// Load a target after it was added or edited and fix its schedule.
    async fn reload_target(&mut self, id: u32) {
        self.reloads.remove(&id);
        let loaded = self.env.store.get_target(id).await;
        self.apply_reload(id, loaded).await;
    }

    /// Try again the reloads whose delay is over.
    async fn reload_due(&mut self) {
        let now = Instant::now();
        let due: Vec<u32> = self
            .reloads
            .iter()
            .filter(|(_, at)| **at <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in due {
            self.reload_target(id).await;
        }
    }

    /// Act on what was read from the database for a changed target.
    async fn apply_reload(&mut self, id: u32, loaded: Result<Option<Target>, StoreError>) {
        let target = match loaded {
            Ok(target) => target,
            Err(e) => {
                // Without this the command is lost and a new target would never
                // be scheduled. Try again in a moment.
                tracing::warn!(
                    target_id = id,
                    error = %e,
                    retry_in_secs = FIRST_CHECK_DELAY.as_secs(),
                    "cannot load target, will try again"
                );
                self.reloads.insert(id, Instant::now() + FIRST_CHECK_DELAY);
                return;
            }
        };
        let Some(target) = target.filter(|t| t.row.enabled) else {
            // Deleted or disabled: not scheduled.
            self.intervals.remove(&id);
            self.probe_cfgs.remove(&id);
            self.queue.remove(id);
            return;
        };
        let interval = interval_secs(target.row.interval_secs);
        let old = self.intervals.insert(id, interval);
        let probes_changed = self
            .probe_cfgs
            .insert(id, probe_cfg(&target))
            .is_some_and(|before| before != probe_cfg(&target));
        let regular_pending = matches!(self.queue.get(id), Some(slot) if !slot.retry);
        match old {
            // New (or re-enabled) target: first check within seconds.
            None => self
                .queue
                .set(id, Instant::now() + FIRST_CHECK_DELAY, false),
            // The host or a service changed: the old result says nothing about the
            // new setup, so check soon instead of waiting out a long interval. A
            // pending re-check already runs the full probe, so it is left alone.
            Some(_) if probes_changed && regular_pending => {
                self.queue
                    .set(id, Instant::now() + FIRST_CHECK_DELAY, false)
            }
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
            self.instant_at(plan.at_ms, interval + MAX_JITTER, "regular run after edit")
        };
        self.queue.set(id, at, false);
    }
}
