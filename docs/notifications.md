[← Back to the README](../README.md)

# Notifications setup

Quick pointers: set both channels up on the dashboard's Notifications page
([see below](#the-notifications-page)), and read [SMTP: 465 or 587?](#smtp-setup-465-or-587)
for email.

pingwin alerts through two channels. **Telegram** is the primary one, **email
(SMTP)** is the backup. Both are stored in the database (secrets encrypted, see
below) and can be enabled independently.

## How notifications are wired

`pingwin serve` connects the scheduler to the notifier like this:

```text
scheduler --RunReport--> NotifySink --(send)--> channel --> one consumer task
                                                                     |
                                                            Notifier::handle()
```

- The scheduler calls the sink synchronously, so the sink never blocks: it converts
  the report into one message-sized change per target, drops runs with nothing to
  report (no one went Offline or recovered), and pushes the rest into an
  unbounded channel (a change is a few hundred bytes, so even hours of a stuck
  notifier add up to little).
- **One consumer task** takes the changes in order and sends them (Telegram, then
  email, queue), logging errors. A slow Telegram therefore delays later alerts, not
  the checks.
- If the consumer is gone (it only ends after the sink is dropped at shutdown),
  the alert is logged as an error and dropped.
- The notifier's **background task** (every 15 s) retries queued messages and sends
  the daily heartbeat. Its data comes from the database.
- **Shutdown order:** Ctrl-C / SIGTERM stops the web server, then the scheduler (no
  new alerts), then waits up to 15 s for the consumer to finish the alerts already
  handed over, then stops the background task. An alert that is mid-send is already
  in the queue (write-ahead), so a timeout does not lose it; changes still waiting in
  the channel at that moment would be lost, which needs a send stuck for 15 s plus a
  second alert behind it.

## What is sent

- Only a subject going **Offline**, or coming back from Offline, triggers a
  message. Degraded is logged only.
- One check run produces **one message per target** that lists all its subjects:

  ```text
  ie-node: ping OK, ssh OK, https OFFLINE (handshake_reset) since 14:02 UTC
  ie-node: ping OK, https RECOVERED after 12m (down since 14:02 UTC)
  ie-node: HOST OFFLINE (timeout) since 14:02 UTC
  ```

- If the host (ping) goes Offline, only the "HOST OFFLINE" message is sent, not
  separate service alerts.
- Every **Telegram message starts with "🐧 "** (alerts, restored messages, delayed
  queue messages, the heartbeat and test messages), and every **email subject** is
  `🐧 [pingwin] <first line of the message>`, cut at 150 characters. The email body
  has no prefix. The prefix counts towards Telegram's 4096-character limit.
- **Bold in Telegram.** The target name and the status words are bold; reasons,
  durations, times and notes are regular. In Telegram `db-1: ssh OFFLINE (refused)
  since 14:02 UTC` looks like **db-1: ssh OFFLINE** (refused) since 14:02 UTC, sent
  as `<b>db-1: ssh OFFLINE</b> (refused) since 14:02 UTC`. The first status shares
  its bold run with the name (`<b>web-1: host RECOVERED</b> after 12m ...`), every
  further status is bold on its own (`<b>web-1: ping OK</b>, <b>https OFFLINE</b>
  (timeout) ...`). The headline of the "Telegram restored after X" / "rate limit
  ended after X" line, the title line of the heartbeat and "pingwin test message"
  are bold too.
  - **How it works.** Telegram messages are sent with `parse_mode: "HTML"`. The
    alert text is built once with invisible bold markers (private-use characters,
    `message::render`, `notify::markup`) and stored like that in the queue. Only
    when it is sent: Telegram gets everything **HTML-escaped** (`&`, `<`, `>`) with
    the markers turned into `<b>...</b>`; email gets the markers removed. Names,
    error texts and any other dynamic text can therefore never inject a tag, and
    unbalanced bold is closed automatically. Telegram answers malformed HTML with a
    400 "can't parse entities", so nothing unescaped may reach it.
  - **Email stays plain text**: no `<b>`, no entities, also for delayed queue rows
    and the failover test.
  - **Queue rows from before this change** have no markers: they are sent escaped
    and not bold.
  - **Truncation** (4000 visible characters including the prefix, below Telegram's
    4096 limit) happens on the marked text, before the HTML is built, so a cut never
    splits a tag or an entity and an open bold part is closed.
- "since" is the time of the first failed probe of the outage. Times are shown in
  the `display_tz` setting (default `UTC`); the date is added only when it differs
  from the message's own date.

## Failover

0. The message is written to the **persistent queue first** (write-ahead), then sent.
   A crash in the middle of a send leaves it queued, and the background task delivers
   it after the restart. Delivery is therefore **at-least-once**: a crash between a
   successful send and the queue update can deliver one message twice, the second
   time marked `delayed`. A duplicate is better than a lost alert.
1. The message goes to Telegram first (10 s timeout, one retry for transient errors).
2. If Telegram fails, the same message is sent by email **immediately**, with the
   note `Telegram unreachable since <time>: <error>` (the outage itself is a data
   point: a node and the tunnel may have failed together). Telegram is marked
   `unreachable since <time>` and an event is written. If Telegram answered HTTP 429
   (too many requests), the note says `Telegram Bot API is rate limiting the bot
   since <time> (asked to retry after N s)` instead.
3. The message is also stored in the **persistent queue** (`notifications_v1`)
   with a status per channel (Telegram `pending`, email `delivered`).
4. A background task retries Telegram with backoff 1, 2, 4, 8, 16, then every 30
   minutes. The first message that gets through after an outage starts with
   `Telegram restored after <duration> (unreachable since <time>)` (after a rate
   limit: `Telegram rate limit ended after <duration> (rate limited since <time>)`).
   That is the backlog flush, or the new alert that served as the probe, or the
   daily heartbeat, whichever comes first; the line is computed before the send (a
   successful send clears the outage) and appears exactly once, before the delayed
   rows. The queued messages follow oldest first, **one Telegram message each**,
   prefixed `[delayed (originally <time>)]` and sent one per second (Telegram's
   limit for a chat), at most 5 messages per tick (15 s); a longer backlog
   continues on the next tick.
5. If **both** channels fail, the message stays queued for both (email is retried
   on the same backoff) and the status reports `both_failing`, which the dashboard
   shows as a warning.

While Telegram is marked unreachable, new alerts skip the Telegram attempt and go
straight to email plus the queue; otherwise every alert would stall for up to 20 s
for nothing. When the backoff clock says a retry is due, the next new alert is used
as the probe; otherwise the background probe notices when Telegram is back.

**Rate limits (HTTP 429)** are handled like any other Telegram failure: email
failover, queue, `ChannelDown` event, the normal backoff, and a recovery line when
it ends. Telegram's `retry_after` is not waited for (it is shown in the note). Only
the wording differs, so you can tell a rate limit from an unreachable API: the
email note, the event and the Notifications page say "rate limiting the bot", and
the recovery line says "rate limit ended". For one owner and a few alerts a day a
429 is rare, and the 1 s pace of the backlog flush stays under Telegram's limit.

**Expiry:** a message still waiting for Telegram after 7 days (and tried at least
once) is marked `failed` (with an event) and not resent, so the queue stays bounded.

**Wrong or missing encryption key:** `serve` refuses to start if stored secrets do
not decrypt with the key file, and the error names the key file and both fixes
(restore the key file, or `pingwin reset-secrets`); see [Password, session key and
encryption key](configuration.md#password-session-key-and-encryption-key). As a backstop for other
code paths, a channel whose stored secrets cannot be decrypted shows `config_error`
in the status, counts as failing for `both_failing`, and a warning is logged.

**Proxy:** a proxy is used only if one is configured explicitly. The Telegram client
ignores `HTTPS_PROXY` / `ALL_PROXY` from the environment. The proxy URL is stored
encrypted like the other secrets (it may hold `user:password@`). Status output says
only `set (with credentials)`, `set` or `not set`. Credentials are never shown in logs,
errors or `Debug` output (raw and percent-encoded forms are scrubbed; credentials
shorter than 4 characters are not, since the URL itself never enters an error text).

Sending is bounded: 15 s per SMTP step and 60 s for a whole email.

Test messages ("Send test", "Test failover") go straight to one channel, bypass
failover and the queue, and are logged as events.

## Heartbeat (optional, off by default)

A daily summary over Telegram at `notify.heartbeat.time` (`HH:MM`, in `display_tz`):
every enabled target with the state of each of its subjects (`ping OK, ssh OK,
https OFFLINE`), and the number of state changes (state-change events: Online ->
Degraded counts, a repeated Degraded re-check does not) in the last 24 h, for
example:

```text
pingwin daily summary, 2026-11-30 08:00 UTC
ie-node: ping OK, ssh OK, https OFFLINE
Other: ping OK
State changes in the last 24 h: 3
```

No email
failover and no queue on purpose: if the summary stops arriving, the monitor or
its route to Telegram is in trouble.

## SMTP setup: 465 or 587?

| TLS mode | Port | What it is |
|---|---|---|
| `implicit` | 465 | TLS from the first byte (SMTPS) |
| `starttls` | 587 | Plain connect, then upgraded with `STARTTLS`; if the server does not offer it, sending fails (no fallback to plain text) |
| `none` | 25 / any | **No encryption.** For tests or a trusted LAN relay only |

Use whatever your provider documents; 587 + `starttls` is the most common.
Certificates are checked against the built-in Mozilla roots (no system store is
needed). An empty username means no authentication.

## The Notifications page

`/notifications` has one section per channel (Telegram, email) and the queue.

- **Status**: enabled / disabled, healthy, `unreachable since <time>` or (for a
  Telegram HTTP 429) `Telegram Bot API is rate limiting the bot since <time> (asked
  to retry after N s)`, the last
  successful delivery, the last error and the number of queued messages. When both
  channels are failing, the same prominent warning as on the overview is shown.
- **Setup form** with the fields of the spec: Telegram bot token, chat ID and
  optional proxy URL; SMTP host, port, connection security (implicit TLS, STARTTLS,
  or `none`), username, password, from and to; an enabled checkbox per channel.
  Every field is validated on the server (port range, email format, proxy scheme,
  chat ID format) and a bad value re-renders the page (status 422) with the message
  next to the field. A save takes effect at once, no restart. The email **From** and
  **To** fields take a plain address (`alerts@example.org`) or a name with an address
  (`Name Surname <n.surname@example.com>`; quote a name with a comma:
  `"Surname, Name" <n@example.com>`). **To** is a single recipient.
- **Secrets are write-only.** The bot token, the proxy URL (it may contain
  `user:password@`) and the SMTP password are never put into the HTML, not even when
  the form is shown again after an error: the page only says `set` or `not set`
  (`set (with credentials)` for a proxy). A secret field left **empty keeps** the
  stored value and a typed value **replaces** it. A **Clear** button next to the
  "Currently: set" line **removes** one secret (after a browser confirmation) and
  nothing else: it is its own request (`POST /notifications/{channel}/clear/{field}`
  with `telegram`/`bot_token`, `telegram`/`proxy_url` or `smtp`/`password`), so
  unsaved edits in the form are kept. The button only shows while the secret is
  set. The button has its own small form, so Enter in a field never presses it. If
  the channel is enabled, the confirmation warns that alerts will fail until a new
  value is saved. They are stored encrypted with the key file (see [Password, session key and encryption key](configuration.md#password-session-key-and-encryption-key)) and are never logged.
- **Send test** posts the values currently in the form, saved or not (an empty secret
  field falls back to the stored secret), straight to that channel. It bypasses
  failover and the queue and is logged as a "test message" event. The result appears
  inline without a page reload: success with the time it took, or the exact error
  (`401 Unauthorized`, `chat not found`, `connection timed out`, SMTP auth failure,
  TLS handshake failure ...) and how long the attempt took. A form that is not
  complete (for example no chat ID) is not sent; the result lists the missing fields.
- **Detect chat ID** calls `getUpdates` with the token in the form (or the stored
  one) and lists the recent chats that messaged the bot. Send `/start` to the bot
  first; a button next to a chat copies its ID into the chat ID field. (Telegram only
  keeps updates for 24 hours, and a bot that has a webhook set gets none.)
- **Test failover** simulates a Telegram failure: it sends a sample alert through the
  email channel (with the form's values) including the `Telegram unreachable since ...`
  note, so you can see exactly what a real failover email looks like. Nothing is
  queued and no channel state changes.
- **Queue** lists the messages that are not yet delivered on every channel (oldest
  first) with the status per channel, the attempt counts and the last error. "Discard"
  gives up on one message. "Retry now" retries the queue at once, ignoring the
  backoff. Each press sends up to 5 Telegram messages and 5 emails (the same caps as
  a background retry round); press again for the rest.
- The daily heartbeat is set on the Settings page, not here.

All the actions are POSTs with the CSRF token. The test and queue buttons are htmx
requests; without JavaScript they still work and return the whole page.
