//! Helper subcommands that do not need the full configuration:
//! `hash-password`, `gen-key`, `healthcheck` and `probe`.

use std::io::{BufRead, IsTerminal};
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, bail};
use argon2::Argon2;
use argon2::password_hash::PasswordHasher;
use base64::prelude::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::probe::https::parse_status_line;
use crate::probe::{self, CheckSpec, HttpsSpec, ProbeResult, ServiceTimeout};

/// `pingwin hash-password`: read a password and print its argon2id PHC hash.
///
/// On a terminal the password is read twice without echo. Otherwise (e.g.
/// `echo secret | pingwin hash-password`) one line is read from stdin.
pub fn hash_password() -> anyhow::Result<()> {
    let password = if std::io::stdin().is_terminal() {
        let first = rpassword::prompt_password("Password: ")?;
        let second = rpassword::prompt_password("Repeat password: ")?;
        if first != second {
            bail!("passwords do not match");
        }
        first
    } else {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        line.trim_end_matches(['\r', '\n']).to_owned()
    };
    if password.is_empty() {
        bail!("empty password");
    }
    println!("{}", hash(&password)?);
    Ok(())
}

/// argon2id with the crate's default parameters and a random salt from the OS RNG.
fn hash(password: &str) -> anyhow::Result<String> {
    let hash = Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|e| anyhow::anyhow!("hashing failed: {e}"))?;
    Ok(hash.to_string())
}

/// `pingwin gen-key`: print 32 random bytes from the OS RNG, base64-encoded.
pub fn gen_key() -> anyhow::Result<()> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key)
        .map_err(|e| anyhow::anyhow!("OS random number generator failed: {e}"))?;
    println!("{}", BASE64_STANDARD.encode(key));
    Ok(())
}

/// Total time budget for the healthcheck (connect + request + response).
const HEALTHCHECK_TIMEOUT: Duration = Duration::from_secs(3);

/// `pingwin healthcheck`: `GET /health` on the local server; Ok only on HTTP 200.
///
/// A hand-written HTTP/1.1 request is enough here and avoids pulling an HTTP client
/// into the binary just for this.
pub async fn healthcheck(addr: SocketAddr) -> anyhow::Result<()> {
    let status = tokio::time::timeout(HEALTHCHECK_TIMEOUT, get_status(addr))
        .await
        .with_context(|| format!("no response from {addr} within {HEALTHCHECK_TIMEOUT:?}"))??;
    if status != 200 {
        bail!("{addr} answered HTTP {status}");
    }
    Ok(())
}

async fn get_status(addr: SocketAddr) -> anyhow::Result<u16> {
    let mut stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("cannot connect to {addr}"))?;
    let request = format!("GET /health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;

    // Only the status line matters, e.g. `HTTP/1.1 200 OK`. `take` caps how much a
    // misbehaving server can make us read.
    let mut line = String::new();
    BufReader::new(stream.take(1024))
        .read_line(&mut line)
        .await?;
    parse_status_line(&line)
        .with_context(|| format!("unexpected response from {addr}: {:?}", line.trim_end()))
}

/// Options of `pingwin probe`.
#[derive(Debug, clap::Args)]
pub struct ProbeArgs {
    /// IP address (v4 or v6) or host name.
    host: String,
    /// Also probe SSH, on PORT (default 22).
    #[arg(long, value_name = "PORT", num_args = 0..=1, default_missing_value = "22")]
    ssh: Option<u16>,
    /// Also probe HTTPS, on PORT (default 443).
    #[arg(long, value_name = "PORT", num_args = 0..=1, default_missing_value = "443")]
    https: Option<u16>,
    /// TLS server name (SNI) and Host header for HTTPS; default: HOST.
    #[arg(long, value_name = "NAME", requires = "https")]
    sni: Option<String>,
    /// With --https: also send `GET /` and show the status code.
    #[arg(long, requires = "https")]
    get: bool,
    /// Timeout of each service probe in seconds (1-60).
    #[arg(long, value_name = "SECS", default_value_t = 5,
          value_parser = clap::value_parser!(u64).range(1..=60))]
    timeout: u64,
}

/// `pingwin probe`: run one check like the scheduler would and print a report.
/// Returns whether every probe succeeded (the caller turns that into the exit code).
pub async fn probe(args: ProbeArgs) -> anyhow::Result<bool> {
    let timeout = ServiceTimeout::new(Duration::from_secs(args.timeout))?;
    let spec = CheckSpec {
        host: args.host,
        ssh_port: args.ssh,
        https: args.https.map(|port| HttpsSpec {
            port,
            sni: args.sni,
            get: args.get,
        }),
        timeout,
    };
    println!("probing {}", spec.host);
    let results = probe::run_check(&spec).await;
    print!("{}", format_report(&results));
    Ok(results.iter().all(ProbeResult::is_success))
}

/// Human-readable report, one block per probe.
fn format_report(results: &[ProbeResult]) -> String {
    let mut out = String::new();
    for r in results {
        let mut head = format!("{:<6} {}", r.kind.label(), r.outcome.label());
        if let Some(reason) = r.failure {
            head.push_str(&format!(" ({})", reason.label()));
        }
        out.push_str(&head);
        out.push('\n');
        let mut line = |label: &str, value: String| {
            out.push_str(&format!("  {label:<10} {value}\n"));
        };
        if let Some(detail) = &r.detail {
            line("detail", detail.clone());
        }
        if !r.ping_rtts_ms.is_empty() {
            let replies: Vec<String> = r
                .ping_rtts_ms
                .iter()
                .map(|rtt| match rtt {
                    Some(ms) => format!("{ms} ms"),
                    None => "lost".to_owned(),
                })
                .collect();
            line("replies", replies.join(", "));
        } else if let Some(ms) = r.rtt_ms {
            line("connect", format!("{ms} ms"));
        }
        if let Some(ms) = r.tls_handshake_ms {
            line("handshake", format!("{ms} ms"));
        }
        if let Some(valid) = r.cert_valid {
            line(
                "cert",
                if valid {
                    "valid"
                } else {
                    "invalid (recorded, not enforced)"
                }
                .into(),
            );
        }
        if let Some(status) = r.http_status {
            line("http", status.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::PasswordVerifier;
    use argon2::password_hash::phc::PasswordHash;

    #[test]
    fn hash_verifies_and_is_argon2id() {
        let h = hash("hunter42").unwrap();
        assert!(h.starts_with("$argon2id$"));
        let parsed = PasswordHash::new(&h).unwrap();
        assert!(
            Argon2::default()
                .verify_password(b"hunter42", &parsed)
                .is_ok()
        );
        assert!(
            Argon2::default()
                .verify_password(b"wrong", &parsed)
                .is_err()
        );
        // Two hashes of the same password differ (random salt).
        assert_ne!(h, hash("hunter42").unwrap());
    }

    #[test]
    fn probe_report_format() {
        use crate::store::codes::{FailureReason, SubjectKind};
        let mut ping = ProbeResult::success(SubjectKind::Ping, "192.0.2.1");
        ping.rtt_ms = Some(3);
        ping.ping_rtts_ms = vec![Some(3), None, Some(4)];
        let mut https = ProbeResult::failure(
            SubjectKind::Https,
            FailureReason::HandshakeReset,
            "192.0.2.1:443: reset",
        );
        https.rtt_ms = Some(5);
        let ssh = ProbeResult::skipped(SubjectKind::Ssh, "not run: ping failed");
        let report = format_report(&[ping, ssh, https]);
        assert_eq!(
            report,
            "ping   success\n  detail     192.0.2.1\n  replies    3 ms, lost, 4 ms\n\
             ssh    skipped\n  detail     not run: ping failed\n\
             https  failure (handshake_reset)\n  detail     192.0.2.1:443: reset\n  \
             connect    5 ms\n"
        );
    }

    #[test]
    fn probe_args_parse() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            args: ProbeArgs,
        }
        let a = Cli::try_parse_from(["x", "example.org", "--ssh", "--https", "--get"])
            .unwrap()
            .args;
        assert_eq!(
            (a.ssh, a.https, a.get, a.timeout),
            (Some(22), Some(443), true, 5)
        );
        let a = Cli::try_parse_from(["x", "::1", "--https", "8443", "--timeout", "60"])
            .unwrap()
            .args;
        assert_eq!((a.ssh, a.https, a.timeout), (None, Some(8443), 60));
        assert!(Cli::try_parse_from(["x", "h", "--timeout", "61"]).is_err());
        assert!(Cli::try_parse_from(["x", "h", "--get"]).is_err());
    }

    #[tokio::test]
    async fn healthcheck_against_real_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, crate::web::health_router())
                .await
                .unwrap();
        });
        healthcheck(addr).await.unwrap();
    }

    #[tokio::test]
    async fn healthcheck_fails_when_nothing_listens() {
        // Bind then drop to get a port that is (almost certainly) closed.
        let addr = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        assert!(healthcheck(addr).await.is_err());
    }
}
