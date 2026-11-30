//! One check run of one target: load, probe, apply the state machine, save.
//!
//! This is the body of the tasks the scheduler spawns. It never touches the
//! scheduler's queue; it only reports back what happened ([`Finished`]) and the
//! scheduler decides what runs next.

use std::collections::HashMap;
use std::time::Duration;

use super::{Env, RunReport};
use crate::probe::{CheckSpec, HttpsSpec, ProbeResult};
use crate::state::{self, Effect, Observation, State, Status, Transition};
use crate::store::Settings;
use crate::store::checks::RunRecord;
use crate::store::codes::{EventKind, FailureReason, ProbeOutcome, SubjectKind, Trigger};
use crate::store::events::NewEvent;
use crate::store::schema::{ProbeResultV1, TargetV1};

/// What a check task sends back to the scheduler loop.
#[derive(Debug)]
pub struct Finished {
    pub target_id: u32,
    pub trigger: Trigger,
    /// Wall-clock start of the run (Unix ms); the regular schedule counts from it.
    pub started_ms: i64,
    /// The re-check delay that applies to this target. Used when the run itself
    /// failed to run (so no re-check time came out of the state machine) and to
    /// cap a re-check time computed from a wrong clock. Falls back to the global
    /// default when the settings could not be read.
    pub retry_delay: Duration,
    pub outcome: Outcome,
}

#[derive(Debug)]
pub enum Outcome {
    /// The target was deleted before the run could be saved: nothing was written.
    TargetGone,
    /// A database error; nothing was written.
    Error(String),
    /// The run was saved.
    Done {
        /// From [`state::recheck_at`]: when the target should be re-checked.
        recheck_at_ms: Option<i64>,
        report: RunReport,
    },
}

/// Run one check of `target_id` and save the result.
pub async fn run(env: &Env, target_id: u32, trigger: Trigger) -> Finished {
    let started_ms = env.clock.now_ms();
    let mut retry_delay = Settings::default().retry_delay;
    let outcome = match run_inner(env, target_id, trigger, started_ms, &mut retry_delay).await {
        Ok(outcome) => outcome,
        Err(e) => Outcome::Error(e.to_string()),
    };
    Finished {
        target_id,
        trigger,
        started_ms,
        retry_delay,
        outcome,
    }
}

async fn run_inner(
    env: &Env,
    target_id: u32,
    trigger: Trigger,
    started_ms: i64,
    retry_delay: &mut Duration,
) -> Result<Outcome, crate::store::StoreError> {
    // Read the target fresh on every run, so edits apply from the next check on.
    let Some(target) = env.store.get_target(target_id).await? else {
        return Ok(Outcome::TargetGone);
    };
    let settings = env.store.load_settings().await?;
    let policy = settings.policy_for(&target.row);
    *retry_delay = policy.retry_delay;
    let stored: HashMap<SubjectKind, Status> = env
        .store
        .subjects(target_id)
        .await?
        .into_iter()
        .map(|(kind, row)| (kind, Status::from_row(&row)))
        .collect();

    let results = env.runner.run(check_spec(&target.row, &settings)).await;
    let finished_ms = env.clock.now_ms();

    // Feed every probe result through the state machine.
    let mut transitions: Vec<(SubjectKind, Transition)> = Vec::new();
    for result in &results {
        let status = stored
            .get(&result.kind)
            .copied()
            .unwrap_or_else(|| Status::unchecked(finished_ms));
        let transition = state::step(status, observation(result), policy, finished_ms);
        transitions.push((result.kind, transition));
    }

    let record = RunRecord {
        target_id,
        started_ms,
        finished_ms,
        trigger,
        probes: results.iter().map(|r| (r.kind, probe_row(r))).collect(),
        subjects: transitions
            .iter()
            .map(|(kind, t)| (*kind, t.new_status.to_row()))
            .collect(),
        remove_subjects: disabled_services(&target.row),
        events: transitions
            .iter()
            .flat_map(|(kind, t)| events_of(target_id, *kind, t, finished_ms))
            .collect(),
    };
    if !env.store.save_run(record).await? {
        return Ok(Outcome::TargetGone);
    }

    let recheck_at_ms = state::recheck_at(transitions.iter().map(|(_, t)| t));
    tracing::info!(
        target = %target.row.name,
        trigger = ?trigger,
        probes = %summary(&results),
        "check finished"
    );
    Ok(Outcome::Done {
        recheck_at_ms,
        report: RunReport {
            target_id,
            target_name: target.row.name,
            started_ms,
            transitions,
        },
    })
}

fn check_spec(target: &TargetV1, settings: &Settings) -> CheckSpec {
    CheckSpec {
        host: target.host.clone(),
        ssh_port: target.ssh_port,
        https: target.https_port.map(|port| HttpsSpec {
            port,
            sni: target.https_sni.clone(),
            get: target.https_get,
        }),
        timeout: settings.service_timeout,
    }
}

/// Services this target does not have (any more): their subject rows are deleted.
fn disabled_services(target: &TargetV1) -> Vec<SubjectKind> {
    let mut gone = Vec::new();
    if target.ssh_port.is_none() {
        gone.push(SubjectKind::Ssh);
    }
    if target.https_port.is_none() {
        gone.push(SubjectKind::Https);
    }
    gone
}

fn observation(result: &ProbeResult) -> Observation {
    match result.outcome {
        ProbeOutcome::Success => Observation::Success,
        ProbeOutcome::Failure => {
            Observation::Failure(result.failure.unwrap_or(FailureReason::Unknown(u8::MAX)))
        }
        // Skipped (ping failed in this run), or a code we do not know.
        ProbeOutcome::Skipped | ProbeOutcome::Unknown(_) => Observation::Skipped,
    }
}

fn probe_row(r: &ProbeResult) -> ProbeResultV1 {
    ProbeResultV1 {
        outcome: r.outcome.code(),
        failure: r.failure.map(FailureReason::code),
        detail: r.detail.clone(),
        rtt_ms: r.rtt_ms,
        tls_handshake_ms: r.tls_handshake_ms,
        ping_rtts_ms: r.ping_rtts_ms.clone(),
        cert_valid: r.cert_valid,
        http_status: r.http_status,
    }
}

/// `LogEvent` effects become rows of the event log. The notification effects
/// are not handled here: they travel in the [`RunReport`] to the notifier.
fn events_of(
    target_id: u32,
    kind: SubjectKind,
    transition: &Transition,
    time_ms: i64,
) -> Vec<NewEvent> {
    transition
        .effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::LogEvent { from, to, reason } => {
                let mut message = format!("{}: {} -> {}", kind.label(), name(*from), name(*to));
                if let Some(reason) = reason {
                    message.push_str(&format!(" ({})", reason.label()));
                }
                // The readable message and the structured fields say the same
                // thing; the timeline (milestone 5) reads the fields.
                Some(NewEvent {
                    subject: Some(kind),
                    from_state: Some(from.to_stored()),
                    to_state: Some(to.to_stored()),
                    reason: *reason,
                    ..NewEvent::plain(time_ms, Some(target_id), EventKind::StateChange, message)
                })
            }
            _ => None,
        })
        .collect()
}

fn name(state: State) -> &'static str {
    match state {
        State::Unchecked => "unchecked",
        State::Online => "online",
        State::Degraded => "degraded",
        State::Offline => "offline",
    }
}

/// `ping=success ssh=failure(refused)` for the log line.
fn summary(results: &[ProbeResult]) -> String {
    results
        .iter()
        .map(|r| match r.failure {
            Some(reason) => format!("{}=failure({})", r.kind.label(), reason.label()),
            None => format!("{}={}", r.kind.label(), r.outcome.label()),
        })
        .collect::<Vec<_>>()
        .join(" ")
}
