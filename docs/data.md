[← Back to the README](../README.md)

# Retention, CSV format and `pingwin dump`

## Retention

`serve` runs a retention job about a minute after start and then every 24 hours.
It deletes everything older than the `retention_days` setting (default 365, valid
1 to 3650; an invalid value is ignored with a warning and the default applies):

- check runs and their probe results (always together),
- notifications that are no longer waiting for delivery (every channel delivered,
  failed, discarded or not used),
- events, except the **latest state change of each subject that is older than the
  cutoff**. The SOW does not list events, but they would grow forever. The kept
  event is the one that says what state the subject was in at the cutoff, which
  the timeline needs for a range that starts there.

Never deleted: targets, current subject states, **the newest run of every target**
(however old; a disabled target keeps its last result), and notifications still
waiting for delivery, however old.

**Wall-clock guard.** If the system clock jumped far ahead, "older than
`retention_days`" would match the whole history. A run is therefore skipped, with a
warning (`system clock looks wrong`), when `now` is more than 7 days past the
previous retention run, or when at least one target is enabled but the newest stored
run is older than 2 days (the scheduler writes runs all the time). A skipped run
still records its time, so after a legitimately long downtime the next daily run
goes ahead. The "newest run per target stays" rule limits the damage in any case.
An unusable `retention_days` (not a number, `0`, `-5`, above 3650) is ignored with a
warning from the retention job.

**Compaction failures** never keep `serve` from starting: the error is logged and
pingwin starts with the uncompacted file. Attempts are counted in the database, and
after 3 failed attempts the request is dropped with a warning. (redb compaction is
crash-consistent: a kill in the middle only means a repair at the next open.)

Rows go in batches of 10,000, each in its own write transaction with a short pause
in between, so a huge first prune never holds one giant transaction and the
scheduler's writes interleave. What was deleted is logged with counts
(`retention run finished`).

**Compaction.** redb reuses freed pages, so the file stops growing after a prune,
but it does not shrink on its own. Compacting needs exclusive access to the
database (`&mut Database`), and while `serve` runs, the scheduler, notifier and
web server all share it. So the job does not compact online: when a run deleted
10,000 rows or more it sets a flag in the database, and the **next start of
`serve`** compacts the file before anything else opens it (logged as
`database file compacted`). To shrink the file sooner, restart pingwin.

## CSV format

The dashboard's per-target export and `pingwin dump` share one format: UTF-8, a
header row, one row per probe result, oldest first, commas as separators, fields
with commas, quotes or line breaks quoted (quotes doubled). Columns are only ever
appended.

```csv
time_utc,time_local,target,trigger,subject,outcome,failure_reason,detail,rtt_ms,tls_handshake_ms,ping_rtts,cert_valid,http_status
2026-11-30T19:44:35.860Z,2026-11-30T19:44:35.860+00:00,local,scheduled,ping,success,,127.0.0.1,1,,1;1;1,,
2026-11-30T19:44:35.860Z,2026-11-30T19:44:35.860+00:00,local,scheduled,ssh,failure,refused,127.0.0.1:22: connect failed: Connection refused (os error 111),,,,,
```

`time_utc` is RFC 3339 with milliseconds; `time_local` is the same instant in the
display time zone; `failure_reason` is the snake_case label (`timeout`, `refused`,
`handshake_reset`, ...); `ping_rtts` lists every echo request joined by `;` with `-`
for a lost one (`12;13;-`); `cert_valid` is `true` or `false` (HTTPS only).

**Spreadsheet formulas.** A free-text cell (`target`, `detail`, and in `pingwin dump`
also names, hosts, event and notification texts) that starts with `=`, `+`, `-` or
`@` gets a single quote `'` in front, so Excel and friends show it as text instead
of evaluating it. Numeric columns are never touched.

## `pingwin dump`

Writes everything for offline analysis (the redb file cannot be read by other
tools). Like the other admin commands it opens the database directly, so `serve`
must be stopped; otherwise it says the database is in use and exits.

```sh
pingwin dump --out ./dump                       # everything
pingwin dump --out ./dump --target web --from 2026-01-01 --to 2026-01-31
```

`--from` / `--to` take a date (UTC; `--to` includes that whole day) or an RFC 3339
time. Files: `targets.csv`, `runs.csv` (the format above, all targets in one file),
`events.csv`, and `notifications.csv` (time, per-channel status, attempts, last
error and the message text; never credentials, since the notifier scrubs them from
error texts and settings are not dumped). `--target` limits targets, runs and
events; notifications belong to no target and are always included. The name is
matched like target names are made unique (trimmed, case-insensitive).

The database must already exist (a wrong `PINGWIN_DATA_DIR` is an error, no empty
database is created). Each file is written as `<name>.tmp` and renamed at the end,
so an error never leaves a mix of old and new files; **existing files of the same
names in the output directory are replaced.**
