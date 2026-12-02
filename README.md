<p align="center">
  <img src="assets/pingwin.png" alt="pingwin: versatile pinging solution" height="320">
</p>

# pingwin

A small, self-hosted reachability monitor for a handful of servers.

- Checks each target with **ICMP ping** and optional **SSH** and **HTTPS** probes.
- Records **why** a probe failed (timeout, refused, reset during the TLS handshake,
  ...), which helps tell "the server is down" apart from "the server is unreachable
  from the monitor's vantage point".
- Tracks ping, SSH and HTTPS of each target as **Online**, **Degraded** or
  **Offline**, and re-checks a failure before raising an alarm.
- Sends alerts over **Telegram**, with **email** as a backup when Telegram is
  unreachable.
- Comes with a password-protected **web dashboard**: status overview, history and
  charts, events, target and notification setup.
- Ships as a single static Rust binary in a tiny `FROM scratch` container (about 8 MB).

**Status:** under development.

![The dashboard overview: one card per target with the state of ping, SSH and HTTPS](docs/images/overview.png)

## Quick start

You need Docker with Compose. Copy `docker-compose.example.yml` and `.env.example`
from this repository, then pull and start the
published image (`ghcr.io/rumkit/pingwin`):

```sh
cp docker-compose.example.yml docker-compose.yml
cp .env.example .env
# edit .env: set PINGWIN_PASSWORD (the only required setting), and
# PINGWIN_ALLOW_HTTP=true if there is no HTTPS reverse proxy in front
docker compose up -d
```

The image exists only after v0.1.0 is released; until then, build from source.
Until the package is public, pulling needs `docker login ghcr.io` with a GitHub
token that has the `read:packages` scope.

To build from source instead, run `docker build -t pingwin .` in a checkout and
switch the compose file to `build: .` (see the comment in it).

1. Open <http://localhost:8080> and log in with your password.
2. Click **Add target**, enter a name and a host, and tick SSH or HTTPS if you
   want those checked too. The first check runs within seconds.
3. Open the **Notifications** page, enter your Telegram bot token and chat ID
   (**Detect chat ID** helps find it), tick **Enabled**, press **Send test** and
   save. Set up the email backup the same way.

Ping works without root or extra capabilities: the example compose file sets the
`net.ipv4.ping_group_range` sysctl for the container. If you run the image another
way, see [ICMP permissions](docs/icmp-permissions.md).

Back up the `pingwin-keys` volume: it holds the key that encrypts the stored bot
token and SMTP password (see [Configuration](docs/configuration.md)).

## Documentation

- [Configuration](docs/configuration.md): environment variables, password, session
  and encryption keys, `reset-secrets`
- [ICMP permissions](docs/icmp-permissions.md): how ping works without root or
  `NET_RAW`
- [Dashboard](docs/dashboard.md): login and sessions, pages, CSV export
- [Notifications](docs/notifications.md): Telegram and email setup, what is sent,
  failover, daily heartbeat
- [Scheduler](docs/scheduler.md): check intervals, re-checks, restarts
- [Data](docs/data.md): retention, CSV format, `pingwin dump`
- [CLI commands](docs/cli.md): `serve`, `healthcheck`, `probe`, `reset-secrets`,
  `dump`
- [Development](docs/development.md): building, testing, acceptance checks, CI,
  roadmap
- [Design decisions](docs/design-decisions.md): why things are the way they are
