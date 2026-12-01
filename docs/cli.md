[← Back to the README](../README.md)

# CLI commands

`pingwin` with no subcommand runs `serve`. Everything is in the one binary, so
with Docker a command is `docker run --rm pingwin <command>`; the ones that open
the database also need `-v pingwin-data:/data`, and the ones that use the encryption
key also `-v pingwin-keys:/keys -e PINGWIN_KEY_FILE=/keys/encryption.key`. With
compose, `docker compose run --rm pingwin <command>` has all of that.

| Command | What it does |
|---|---|
| `serve` | Run the monitor and dashboard (default) |
| `healthcheck` | Exit 0 if the local server answers `/health` |
| `probe <host>` | Run one check and print a report |
| `reset-secrets` | Delete the stored bot token, SMTP password and proxy URL; use it when the key file is lost (`serve` must be stopped) |
| `dump` | Write targets, check results, events and notifications to CSV files (`serve` must be stopped); see [`pingwin dump`](data.md#pingwin-dump) |

## Healthcheck

`pingwin healthcheck` sends `GET /health` to the local server (using
`PINGWIN_LISTEN`; `0.0.0.0` / `::` are replaced by loopback) and exits 0 on
HTTP 200, 1 otherwise. The Dockerfile uses it as `HEALTHCHECK`.

## Probing a host manually

`pingwin probe` runs one check, the same way the scheduler will, and prints a
report. It needs no configuration or secrets.

```sh
pingwin probe <host> [--ssh [PORT]] [--https [PORT]] [--sni NAME] [--get] [--timeout SECS]
```

- `<host>`: IPv4 or IPv6 address, or a host name (first address the resolver
  returns). Put it before the options: `--ssh`/`--https` take an optional port.
- `--ssh`: also check SSH (default port 22): TCP connect and an `SSH-` banner.
- `--https`: also check HTTPS (default port 443): TCP connect and TLS handshake.
  `--sni` sets the TLS server name and `Host` header (default: the host);
  `--get` also sends `GET /` and shows the status code.
- `--timeout`: timeout of each service probe, 1 to 60 seconds (default 5).

Services only run if the ping succeeds; otherwise they are shown as `skipped`.
Exit code 0 if every probe succeeded, 1 otherwise.

```text
$ pingwin probe 1.1.1.1 --https --get
probing 1.1.1.1
ping   success
  detail     1.1.1.1
  replies    11 ms, 11 ms, 11 ms
https  success
  detail     1.1.1.1:443; TLSv1_3; certificate valid; GET / -> HTTP 301
  connect    12 ms
  handshake  18 ms
  cert       valid
  http       301
```

Ping needs unprivileged ICMP sockets: the sysctl `net.ipv4.ping_group_range`
must include pingwin's group (it also applies to IPv6), e.g.
`sysctl -w net.ipv4.ping_group_range="0 2147483647"` on the host or
`--sysctl net.ipv4.ping_group_range="0 2147483647"` on `docker run`. If it does
not, the ping fails with `socket_error` and a message saying so. See [How ICMP permissions work](icmp-permissions.md).
