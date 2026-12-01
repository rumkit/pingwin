[← Back to the README](../README.md)

# Configuration

pingwin is configured with environment variables. Everything else (targets,
schedules, notification channels) is edited in the dashboard and stored in the
database.

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `PINGWIN_LISTEN` | no | `0.0.0.0:8080` | Web server address (`IP:port`) |
| `PINGWIN_DATA_DIR` | no | `/data` | Directory of the database file `pingwin.redb` |
| `PINGWIN_PASSWORD` | yes | | Dashboard password in plain text (hashed with argon2 in memory at startup) |
| `PINGWIN_ALLOW_HTTP` | no | `false` | `true` serves the dashboard over plain HTTP: the session cookie loses its `Secure` flag |
| `PINGWIN_SESSION_DAYS` | no | `7` | Dashboard session lifetime in days, 1 to 365 |
| `PINGWIN_KEY_FILE` | no | `<PINGWIN_DATA_DIR>/encryption.key` | File with the key that encrypts stored secrets; created on first start |
| `PINGWIN_LOG_FORMAT` | no | `text` | `text` or `json` |
| `RUST_LOG` | no | `info` | Log level filter, e.g. `debug` or `pingwin=debug,info` |

pingwin refuses to start if the password is missing or a variable is invalid, and
names the variable in the error. Secret values are never logged. The minimal setup
is `PINGWIN_PASSWORD` alone.

## The compose example

[`docker-compose.example.yml`](../docker-compose.example.yml) and
[`.env.example`](../.env.example) are the starting point. Set
`PINGWIN_ALLOW_HTTP=true` in `.env` if there is no HTTPS in front. The compose file
sets the `ping_group_range` sysctl (see [How ICMP permissions
work](icmp-permissions.md)), drops all capabilities, makes the root filesystem
read-only (only the `/data` and `/keys` volumes are writable) and sets
`no-new-privileges`. The image runs as uid 10001.

## Password, session key and encryption key

Only the password is something you have to provide. The two keys are generated.

- **Password.** `PINGWIN_PASSWORD` is the plain dashboard password. It is hashed
  with argon2id once at startup and only the hash is kept in memory. In a compose
  `.env` file `$` starts a variable, so a password containing `$` must be
  single-quoted (`PINGWIN_PASSWORD='pa$word'` is taken literally) or have each `$`
  written as `$$`. With `docker run --env-file` nothing is interpolated. The password
  stays visible in the container environment (`docker inspect`,
  `/proc/<pid>/environ`), just as the old hash was; whoever can read that can
  administer the host anyway.
- **Session key.** Generated (32 random bytes) on the first start and stored in the
  database (settings key `session_secret`); later starts reuse it, so logins survive
  restarts. It is never shown or logged.
- **Encryption key.** Encrypts the stored secrets (Telegram bot token, SMTP
  password, proxy URL). It lives in the file `PINGWIN_KEY_FILE` (default
  `<PINGWIN_DATA_DIR>/encryption.key`; the compose example uses its own `/keys`
  volume, so a backup of the data volume does not contain it). The file is one
  line of base64 that decodes to 32 bytes, so it can be copied or restored by
  hand. It is created with owner-only permissions (0600) on first start, and
  **back it up**: without it the stored secrets cannot be read.

What `serve` does with the key file (only `serve` ever creates a key; the Notifications
page reuses the key `serve` loaded at startup):

| Key file | Encrypted values in the database | Result |
|---|---|---|
| exists | none, or all decrypt | used |
| exists | some do not decrypt (different key) | **refuses to start** |
| missing | none | a new key is generated and written (atomically, via a temporary file), and logged (never the key) |
| missing | some | **refuses to start** |

A refusal names the key file path and both ways out:

1. Restore the original key file and start again.
2. Run `pingwin reset-secrets` (in compose: `docker compose run --rm pingwin
   reset-secrets`) and enter the secrets again. It deletes only the encrypted
   values (bot token, SMTP password, proxy URL) and prints which ones it cleared.
   Chat id, SMTP host, user, from, to and the enabled flags stay. It never
   decrypts, so it works without a valid key, and it needs `serve` to be stopped.
   The next start generates a new key file if none exists, and the channels show
   "not set" until the secrets are entered.
