[← Back to the README](../README.md)

# Scheduler

`pingwin serve` checks every enabled target on its own interval (5 minutes to 7
days, default 1 hour), plus a random jitter of up to 10% of the interval (at most
5 minutes) so targets do not fire together.

- A new target is first checked within a few seconds.
- A failed probe starts the state machine: the subject becomes Degraded and the
  whole target is re-checked after `retry_delay` (default 3 minutes). A re-check
  **replaces** the pending regular run; after it, the regular schedule continues
  one interval later. With `retry_count` 1 (default) a second failure makes the
  subject Offline.
- "Check now" runs a check immediately and does not shift the regular schedule.
- Only one check per target runs at a time; triggers for a busy target are ignored.
- Every run is saved in one database transaction: the check, its probe results,
  the new subject states and the state-change events.
- Global settings live in the settings table (`retry_delay_secs`, `retry_count`,
  `service_timeout_secs`, capped at 60); a target can override the retry values.
- After a restart nothing is replayed. Each target's next run is derived from its
  stored subject states and its last check: a Degraded subject gives last check
  + `retry_delay`, otherwise last check + interval + jitter; a target that was
  never checked, or whose time has passed, runs within seconds, staggered by a few
  seconds per target.
- The scheduler does not send alerts. After every run it hands a `RunReport` to a
  `NotificationSink` (for now one that only logs).
