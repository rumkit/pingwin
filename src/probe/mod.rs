//! Network probes: ICMP ping, SSH banner and HTTPS handshake, with failure
//! classification (SOW §4.2).
//!
//! One *check* of a target is: resolve the host, ping it, and then, **only if the
//! ping succeeded**, run its enabled service probes (SSH, HTTPS) concurrently. If
//! the ping failed the services are reported as `skipped`: when the host does not
//! answer ping at all, a failing SSH or HTTPS probe would tell us nothing new, and
//! the state machine (milestone 3) must not change service states on such runs.
//!
//! Probes never return `Err`: every outcome, including local errors such as "cannot
//! open a socket", is a [`ProbeResult`] with a [`FailureReason`], because *why* a
//! probe failed is the data this tool exists to collect. Nothing here touches the
//! database; persisting results is the scheduler's job.
//!
//! Submodules:
//! - [`dns`]: host name → IP address.
//! - [`ping`]: ICMP echo over unprivileged datagram sockets.
//! - [`tcp`]: TCP connect with error classification, shared by SSH and HTTPS.
//! - [`ssh`]: TCP connect + `SSH-` banner.
//! - [`https`]: TCP connect + TLS handshake (+ optional `GET /`), certificate
//!   validity recorded but not enforced.

pub mod dns;
pub mod https;
pub mod ping;
pub mod ssh;
pub mod tcp;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::store::codes::{FailureReason, ProbeOutcome, SubjectKind};

pub use https::HttpsSpec;

/// Default timeout of one service probe (SOW §4.2).
pub const DEFAULT_SERVICE_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest allowed service timeout. RTTs are stored as `u16` milliseconds, and
/// 60 s keeps every measured time well inside that range.
pub const MAX_SERVICE_TIMEOUT: Duration = Duration::from_secs(60);

/// Timeout of one service probe (SSH or HTTPS), from the start of the TCP connect
/// to the end of the probe. Always between 1 ms and [`MAX_SERVICE_TIMEOUT`].
///
/// A newtype instead of a bare `Duration` so that the range check happens once,
/// when the value is created, and probe code can rely on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceTimeout(Duration);

#[derive(Debug, thiserror::Error)]
#[error("service timeout must be between 1 ms and 60 s, got {0:?}")]
pub struct TimeoutOutOfRange(Duration);

impl ServiceTimeout {
    pub fn new(timeout: Duration) -> Result<Self, TimeoutOutOfRange> {
        if timeout < Duration::from_millis(1) || timeout > MAX_SERVICE_TIMEOUT {
            return Err(TimeoutOutOfRange(timeout));
        }
        Ok(Self(timeout))
    }

    pub fn get(self) -> Duration {
        self.0
    }
}

impl Default for ServiceTimeout {
    fn default() -> Self {
        Self(DEFAULT_SERVICE_TIMEOUT)
    }
}

/// Result of one probe (ping, SSH or HTTPS). Mirrors the stored row
/// (`store::schema::ProbeResultV1`) but uses the enums instead of `u8` codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    pub kind: SubjectKind,
    pub outcome: ProbeOutcome,
    /// `Some` exactly when `outcome` is `Failure`.
    pub failure: Option<FailureReason>,
    /// Human-readable facts: the address actually used, error messages, the SSH
    /// banner, the certificate verdict, ...
    pub detail: Option<String>,
    /// Ping: best reply. SSH/HTTPS: TCP connect time. Whole ms, rounded up.
    pub rtt_ms: Option<u16>,
    /// Ping only: one entry per echo request, `None` = no reply.
    pub ping_rtts_ms: Vec<Option<u16>>,
    /// HTTPS only: TLS handshake time (after the TCP connect).
    pub tls_handshake_ms: Option<u16>,
    /// HTTPS only: was the certificate valid? Recorded, never enforced.
    pub cert_valid: Option<bool>,
    /// HTTPS with `GET /` only: the response status code.
    pub http_status: Option<u16>,
}

impl ProbeResult {
    fn new(kind: SubjectKind, outcome: ProbeOutcome, detail: Option<String>) -> Self {
        Self {
            kind,
            outcome,
            failure: None,
            detail,
            rtt_ms: None,
            ping_rtts_ms: Vec::new(),
            tls_handshake_ms: None,
            cert_valid: None,
            http_status: None,
        }
    }

    pub fn success(kind: SubjectKind, detail: impl Into<String>) -> Self {
        Self::new(kind, ProbeOutcome::Success, Some(detail.into()))
    }

    pub fn failure(kind: SubjectKind, reason: FailureReason, detail: impl Into<String>) -> Self {
        Self {
            failure: Some(reason),
            ..Self::new(kind, ProbeOutcome::Failure, Some(detail.into()))
        }
    }

    pub fn skipped(kind: SubjectKind, detail: impl Into<String>) -> Self {
        Self::new(kind, ProbeOutcome::Skipped, Some(detail.into()))
    }

    pub fn is_success(&self) -> bool {
        self.outcome == ProbeOutcome::Success
    }
}

/// What to check on one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckSpec {
    /// IP address (v4 or v6, brackets allowed) or host name.
    pub host: String,
    /// `Some(port)` enables the SSH probe.
    pub ssh_port: Option<u16>,
    /// `Some(..)` enables the HTTPS probe.
    pub https: Option<HttpsSpec>,
    pub timeout: ServiceTimeout,
}

/// Run a full check: resolve, ping, then the enabled services if the ping
/// succeeded. Returns the ping result first, then SSH, then HTTPS (if enabled).
pub async fn run_check(spec: &CheckSpec) -> Vec<ProbeResult> {
    run_check_with(spec, ping::ping).await
}

/// [`run_check`] with the ping step passed in, so tests can simulate a failed or
/// successful ping without ICMP sockets.
///
/// `ping` is any function that takes the resolved address and returns a future
/// of a ping [`ProbeResult`] (an `async fn(IpAddr) -> ProbeResult` fits).
pub async fn run_check_with<F, Fut>(spec: &CheckSpec, ping: F) -> Vec<ProbeResult>
where
    F: FnOnce(IpAddr) -> Fut,
    Fut: Future<Output = ProbeResult>,
{
    let timeout = spec.timeout.get();
    let addr = match dns::resolve(&spec.host, timeout).await {
        Ok(addr) => addr,
        Err(message) => {
            // A name that does not resolve is reported on the ping subject.
            let failed =
                ProbeResult::failure(SubjectKind::Ping, FailureReason::ResolveFailed, message);
            return with_skipped_services(spec, failed);
        }
    };
    let ping_result = ping(addr).await;
    if !ping_result.is_success() {
        return with_skipped_services(spec, ping_result);
    }
    let mut results = vec![ping_result];

    // The services of one host are independent, so run them at the same time.
    // `join!` polls both futures concurrently on this task; neither waits for the
    // other. A disabled service is a future that immediately yields `None`.
    let ssh = async {
        match spec.ssh_port {
            Some(port) => Some(ssh::probe(SocketAddr::new(addr, port), timeout).await),
            None => None,
        }
    };
    let https = async {
        match &spec.https {
            Some(https) => Some(https::probe(&spec.host, addr, https, timeout).await),
            None => None,
        }
    };
    let (ssh, https) = tokio::join!(ssh, https);
    results.extend(ssh);
    results.extend(https);
    results
}

/// The failed ping result followed by a `skipped` result for each enabled service.
fn with_skipped_services(spec: &CheckSpec, ping_result: ProbeResult) -> Vec<ProbeResult> {
    let why = "not run: ping failed";
    let mut results = vec![ping_result];
    if spec.ssh_port.is_some() {
        results.push(ProbeResult::skipped(SubjectKind::Ssh, why));
    }
    if spec.https.is_some() {
        results.push(ProbeResult::skipped(SubjectKind::Https, why));
    }
    results
}

/// Convert a measured time to whole milliseconds, **rounded up**, as stored.
///
/// Rounding up means a 0.4 ms reply becomes 1 ms, so 0 never appears and "very
/// fast" is never confused with "no value". Values beyond `u16::MAX` ms (65 s,
/// longer than any allowed timeout) saturate.
pub fn rtt_ms(elapsed: Duration) -> u16 {
    let ms = elapsed.as_nanos().div_ceil(1_000_000).max(1);
    u16::try_from(ms).unwrap_or(u16::MAX)
}

/// Is this socket error a "no route to the destination" kind of error?
fn is_unreachable(e: &io::Error) -> bool {
    use io::ErrorKind::{HostUnreachable, NetworkDown, NetworkUnreachable};
    if matches!(e.kind(), HostUnreachable | NetworkUnreachable | NetworkDown) {
        return true;
    }
    // EHOSTDOWN ("host is down") has no `ErrorKind` of its own.
    #[cfg(target_os = "linux")]
    if e.raw_os_error() == Some(112) {
        return true;
    }
    false
}

/// Is this socket error the peer resetting or closing the connection?
fn is_reset(e: &io::Error) -> bool {
    use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};
    matches!(e.kind(), ConnectionReset | ConnectionAborted | BrokenPipe)
}

/// Make bytes received from a server safe to show and store: printable ASCII is
/// kept, everything else becomes `\xNN`, and the result is cut to `max` bytes of
/// input. A trailing CR/LF is dropped.
fn sanitize(bytes: &[u8], max: usize) -> String {
    let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
    let mut out = String::new();
    for &b in trimmed.iter().take(max) {
        if (0x20..0x7f).contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    if trimmed.len() > max {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtt_rounds_up_and_never_zero() {
        assert_eq!(rtt_ms(Duration::ZERO), 1);
        assert_eq!(rtt_ms(Duration::from_micros(400)), 1);
        assert_eq!(rtt_ms(Duration::from_micros(1000)), 1);
        assert_eq!(rtt_ms(Duration::from_micros(1001)), 2);
        assert_eq!(rtt_ms(Duration::from_millis(42)), 42);
        assert_eq!(rtt_ms(Duration::from_nanos(42_000_001)), 43);
        assert_eq!(rtt_ms(Duration::from_secs(60)), 60_000);
        assert_eq!(rtt_ms(Duration::from_secs(3600)), u16::MAX);
    }

    #[test]
    fn service_timeout_range() {
        assert_eq!(ServiceTimeout::default().get(), Duration::from_secs(5));
        assert!(ServiceTimeout::new(Duration::from_secs(60)).is_ok());
        assert!(ServiceTimeout::new(Duration::from_millis(1)).is_ok());
        assert!(ServiceTimeout::new(Duration::from_millis(60_001)).is_err());
        assert!(ServiceTimeout::new(Duration::ZERO).is_err());
    }

    #[test]
    fn sanitize_escapes_and_truncates() {
        assert_eq!(sanitize(b"SSH-2.0-x\r\n", 64), "SSH-2.0-x");
        assert_eq!(sanitize(b"a\x00b\xff\n", 64), "a\\x00b\\xff");
        assert_eq!(sanitize(b"abcdef", 3), "abc...");
        assert_eq!(sanitize(b"", 3), "");
    }

    fn spec(ssh_port: Option<u16>, https: bool) -> CheckSpec {
        CheckSpec {
            host: "127.0.0.1".into(),
            ssh_port,
            https: https.then_some(HttpsSpec {
                port: 1,
                sni: None,
                get: false,
            }),
            timeout: ServiceTimeout::new(Duration::from_millis(500)).unwrap(),
        }
    }

    #[tokio::test]
    async fn services_are_skipped_when_ping_fails() {
        let results = run_check_with(&spec(Some(1), true), async |_addr| {
            ProbeResult::failure(SubjectKind::Ping, FailureReason::Timeout, "no reply")
        })
        .await;
        let kinds: Vec<_> = results.iter().map(|r| (r.kind, r.outcome)).collect();
        assert_eq!(
            kinds,
            [
                (SubjectKind::Ping, ProbeOutcome::Failure),
                (SubjectKind::Ssh, ProbeOutcome::Skipped),
                (SubjectKind::Https, ProbeOutcome::Skipped),
            ]
        );
        assert_eq!(results[1].failure, None);
    }

    #[tokio::test]
    async fn services_are_skipped_when_host_does_not_resolve() {
        let mut spec = spec(Some(22), false);
        spec.host = "does-not-exist.invalid".into();
        let results = run_check_with(&spec, async |_addr| -> ProbeResult {
            panic!("ping must not run when the host does not resolve")
        })
        .await;
        assert_eq!(results[0].failure, Some(FailureReason::ResolveFailed));
        assert_eq!(results[1].outcome, ProbeOutcome::Skipped);
    }

    #[tokio::test]
    async fn services_run_when_ping_succeeds() {
        // A tiny SSH server so the SSH probe has something to talk to.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(b"SSH-2.0-test\r\n").await.unwrap();
        });

        let results = run_check_with(&spec(Some(port), false), async |addr| {
            ProbeResult::success(SubjectKind::Ping, addr.to_string())
        })
        .await;
        assert_eq!(results.len(), 2);
        assert_eq!(results[1].kind, SubjectKind::Ssh);
        assert_eq!(results[1].outcome, ProbeOutcome::Success, "{results:?}");
    }
}
