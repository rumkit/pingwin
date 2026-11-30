//! ICMP ping over unprivileged datagram ("ping") sockets.
//!
//! # Why datagram sockets
//! The classic `ping` uses a *raw* socket, which needs root or the `CAP_NET_RAW`
//! capability. Linux also offers `socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)`: the
//! kernel builds and parses the ICMP echo headers, fills in the identifier, and
//! only hands us echo replies to our own requests. No capability is needed, so
//! pingwin can run as a non-root user in a container with all capabilities dropped.
//!
//! # `net.ipv4.ping_group_range`
//! The kernel only allows these sockets for processes whose group ID is inside the
//! range in the sysctl `net.ipv4.ping_group_range` (the same setting covers ICMPv6).
//! Many distributions default to `1 0`, an empty range that allows nobody. Set it
//! with `sysctl -w net.ipv4.ping_group_range="0 2147483647"` on the host, or per
//! container with `docker run --sysctl net.ipv4.ping_group_range="0 2147483647"`.
//! If it excludes our group, opening the socket fails with `EACCES`, and we report
//! a `socket_error` that says exactly this.
//!
//! # What can be detected
//! - A reply → success, with its round-trip time.
//! - No reply within 1 s → lost; all three lost → `timeout`.
//! - A "no route" error returned when sending (`ENETUNREACH`, `EHOSTUNREACH`,
//!   e.g. no default route) → `unreachable`. A failed ARP lookup (no such host on
//!   the local subnet) does **not** count: that host-unreachable error is
//!   generated locally and dropped like a router's, so it shows as `timeout`.
//! - ICMP errors sent by a *router* (destination unreachable, TTL exceeded) are
//!   **not** visible on an unconnected ping socket: Linux drops them unless the
//!   socket enables `IP_RECVERR` and reads its error queue, which `surge-ping`
//!   does not do. Such a host shows up as `timeout`. If pingwin runs with
//!   `CAP_NET_RAW`, `surge-ping` falls back to a raw socket, which does see those
//!   ICMP errors; they are then classified as `unreachable`.
//! - Other local socket errors → `socket_error`.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use surge_ping::{Client, Config, ICMP, IcmpPacket, PingIdentifier, PingSequence, SurgeError};
use tokio::time::Instant;

use super::{ProbeResult, rtt_ms};
use crate::store::codes::{FailureReason, SubjectKind};

/// Echo requests per ping probe (SOW §4.2).
const COUNT: u16 = 3;
/// Time between two requests.
const INTERVAL: Duration = Duration::from_secs(1);
/// How long to wait for each reply.
const REPLY_TIMEOUT: Duration = Duration::from_secs(1);
/// Echo payload; the content does not matter.
const PAYLOAD: &[u8; 16] = b"pingwin-probe-v1";

/// Ping `addr`: 3 echo requests, 1 s apart, 1 s timeout each. Any reply means
/// success. Takes about 3 seconds when replies are lost.
pub async fn ping(addr: IpAddr) -> ProbeResult {
    let client = match open_client(addr) {
        Ok(c) => c,
        Err(message) => {
            return ProbeResult::failure(
                SubjectKind::Ping,
                FailureReason::SocketError,
                format!("{addr}: {message}"),
            );
        }
    };
    // The identifier only matters for the raw socket fallback; on a ping socket
    // the kernel picks it.
    let mut pinger = client.pinger(addr, PingIdentifier(identifier())).await;
    pinger.timeout(REPLY_TIMEOUT);

    let mut rtts = Vec::new();
    let mut tally = Tally::default();
    for seq in 0..COUNT {
        let sent = Instant::now();
        let reply = pinger.ping(PingSequence(seq), PAYLOAD).await;
        rtts.push(tally.add(reply));
        if seq + 1 < COUNT {
            tokio::time::sleep_until(sent + INTERVAL).await;
        }
    }

    let mut facts = vec![addr.to_string()];
    facts.extend(tally.notes.iter().cloned());
    let detail = facts.join("; ");
    let best = rtts.iter().flatten().min().copied();
    let mut result = match best {
        Some(_) => ProbeResult::success(SubjectKind::Ping, detail),
        None => ProbeResult::failure(SubjectKind::Ping, tally.reason(), detail),
    };
    result.rtt_ms = best;
    result.ping_rtts_ms = rtts;
    result
}

/// What went wrong across the requests of one probe.
#[derive(Debug, Default)]
struct Tally {
    unreachable: bool,
    socket_error: bool,
    /// Distinct error messages, in order of first appearance.
    notes: Vec<String>,
}

impl Tally {
    /// Record one request's outcome; returns its RTT, `None` if lost.
    fn add(&mut self, reply: Result<(IcmpPacket, Duration), SurgeError>) -> Option<u16> {
        match reply {
            Ok((packet, rtt)) => match icmp_error(&packet) {
                None => return Some(rtt_ms(rtt)),
                Some(what) => {
                    self.unreachable = true;
                    self.note(what);
                }
            },
            Err(SurgeError::Timeout { .. }) => {}
            Err(SurgeError::IOError(e)) if super::is_unreachable(&e) => {
                self.unreachable = true;
                self.note(format!("send failed: {e}"));
            }
            Err(e) => {
                self.socket_error = true;
                self.note(e.to_string());
            }
        }
        None
    }

    fn note(&mut self, note: String) {
        if !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }

    /// Failure reason when no reply arrived. Unreachable beats a socket error
    /// beats a plain timeout, because it is the most specific.
    fn reason(&self) -> FailureReason {
        if self.unreachable {
            FailureReason::Unreachable
        } else if self.socket_error {
            FailureReason::SocketError
        } else {
            FailureReason::Timeout
        }
    }
}

/// `None` for an echo reply, otherwise a description of the ICMP error.
/// (Only reachable with the raw socket fallback; see the module docs.)
fn icmp_error(packet: &IcmpPacket) -> Option<String> {
    let (version, kind, code) = match packet {
        IcmpPacket::V4(p) => ("ICMP", p.get_icmp_type().0, p.get_icmp_code().0),
        IcmpPacket::V6(p) => ("ICMPv6", p.get_icmpv6_type().0, p.get_icmpv6_code().0),
    };
    let is_echo_reply = match packet {
        IcmpPacket::V4(_) => kind == 0,
        IcmpPacket::V6(_) => kind == 129,
    };
    if is_echo_reply {
        return None;
    }
    let from = match packet {
        IcmpPacket::V4(p) => IpAddr::V4(p.get_source()),
        IcmpPacket::V6(p) => IpAddr::V6(p.get_source()),
    };
    Some(format!(
        "{version} error type {kind} code {code} from {from}"
    ))
}

/// Open an ICMP socket for `addr`'s address family.
///
/// `surge-ping` tries a datagram socket first and falls back to a raw socket if
/// that fails (which only works with `CAP_NET_RAW`).
fn open_client(addr: IpAddr) -> Result<Client, String> {
    let config = match addr {
        IpAddr::V4(_) => Config::default(),
        IpAddr::V6(_) => Config::builder().kind(ICMP::V6).build(),
    };
    Client::new(&config).map_err(|e| socket_open_error(&e))
}

/// Error message for a socket that could not be opened. Permission errors get
/// the actionable hint about `ping_group_range`.
fn socket_open_error(e: &io::Error) -> String {
    if e.kind() == io::ErrorKind::PermissionDenied {
        "cannot open an ICMP socket: permission denied. pingwin uses unprivileged \
         ICMP datagram sockets, which Linux only allows for groups listed in the \
         sysctl net.ipv4.ping_group_range (it also covers IPv6). Allow all groups \
         with `sysctl -w net.ipv4.ping_group_range=\"0 2147483647\"` on the host, or \
         `--sysctl net.ipv4.ping_group_range=\"0 2147483647\"` on `docker run`."
            .to_owned()
    } else {
        format!("cannot open an ICMP socket: {e}")
    }
}

/// A 16-bit echo identifier that differs between runs (raw socket fallback only).
fn identifier() -> u16 {
    let mut bytes = [0u8; 2];
    // If the OS RNG fails, any value still works; 0 is as good as any.
    let _ = getrandom::fill(&mut bytes);
    u16::from_ne_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use crate::store::codes::ProbeOutcome;

    #[test]
    fn permission_error_mentions_the_sysctl() {
        let msg = socket_open_error(&io::Error::from(io::ErrorKind::PermissionDenied));
        assert!(msg.contains("net.ipv4.ping_group_range"), "{msg}");
        let msg = socket_open_error(&io::Error::other("boom"));
        assert!(msg.contains("boom"));
    }

    #[test]
    fn tally_classification() {
        let mut t = Tally::default();
        assert_eq!(
            t.add(Err(SurgeError::Timeout {
                seq: PingSequence(0)
            })),
            None
        );
        assert_eq!(t.reason(), FailureReason::Timeout);

        t.add(Err(SurgeError::NetworkError));
        assert_eq!(t.reason(), FailureReason::SocketError);

        let unreachable = io::Error::from(io::ErrorKind::NetworkUnreachable);
        t.add(Err(SurgeError::IOError(unreachable)));
        assert_eq!(t.reason(), FailureReason::Unreachable);
        assert_eq!(t.notes.len(), 2);
    }

    /// These tests need unprivileged ICMP sockets: the sysctl
    /// `net.ipv4.ping_group_range` must include our group (CI sets it; WSL has it
    /// open by default).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn ping_ipv4_loopback() {
        let r = ping("127.0.0.1".parse().unwrap()).await;
        assert_eq!(r.outcome, ProbeOutcome::Success, "{r:?}");
        assert_eq!(r.ping_rtts_ms.len(), 3);
        assert!(r.ping_rtts_ms.iter().all(Option::is_some), "{r:?}");
        assert!(r.rtt_ms.unwrap() >= 1);
        assert_eq!(r.detail.as_deref(), Some("127.0.0.1"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn ping_ipv6_loopback() {
        // Some environments (e.g. containers started with IPv6 disabled) have no
        // `::1`. Skip there instead of failing.
        if std::net::UdpSocket::bind("[::1]:0").is_err() {
            eprintln!("skipping ping_ipv6_loopback: no IPv6 loopback address in this environment");
            return;
        }
        let r = ping("::1".parse().unwrap()).await;
        assert_eq!(r.outcome, ProbeOutcome::Success, "{r:?}");
        assert!(r.ping_rtts_ms.iter().all(Option::is_some), "{r:?}");
    }
}
