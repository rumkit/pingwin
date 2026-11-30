//! TCP connect with failure classification, shared by the SSH and HTTPS probes.
//!
//! How connect errors map to reasons (SOW §4.2):
//! - `ECONNREFUSED`: the host answered our SYN with a RST → `refused`. This also
//!   proves the host is reachable; there is just nothing listening on that port.
//! - no answer before our deadline, or the kernel's own `ETIMEDOUT` → `timeout`.
//!   Typical for a firewall that silently drops packets.
//! - `EHOSTUNREACH`, `ENETUNREACH`, `ENETDOWN`, `EHOSTDOWN` → `unreachable`: there
//!   is no route, or a router answered with an ICMP "destination unreachable"
//!   (TCP sockets *do* surface those, unlike unprivileged ICMP sockets).
//! - anything else (e.g. out of file descriptors) → `socket_error`.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::store::codes::FailureReason;

/// Why a connect failed, plus a readable message for the result's detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectFailure {
    pub reason: FailureReason,
    pub message: String,
}

/// Connect to `addr`, giving up at `deadline`. Returns the stream and how long
/// the connect (SYN → SYN-ACK) took.
pub async fn connect(
    addr: SocketAddr,
    deadline: Instant,
) -> Result<(TcpStream, Duration), ConnectFailure> {
    let start = Instant::now();
    match tokio::time::timeout_at(deadline, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => Ok((stream, start.elapsed())),
        Ok(Err(e)) => Err(ConnectFailure {
            reason: classify_connect_error(&e),
            message: format!("{addr}: connect failed: {e}"),
        }),
        Err(_) => Err(ConnectFailure {
            reason: FailureReason::Timeout,
            message: format!(
                "{addr}: connect timed out after {:?}",
                deadline.saturating_duration_since(start)
            ),
        }),
    }
}

/// Map a connect error to a [`FailureReason`] (see the module docs).
pub fn classify_connect_error(e: &io::Error) -> FailureReason {
    match e.kind() {
        // Linux reports a RST in reply to a SYN as ECONNREFUSED; some systems
        // report it as a reset, which means the same thing during connect.
        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset => FailureReason::Refused,
        io::ErrorKind::TimedOut => FailureReason::Timeout,
        _ if super::is_unreachable(e) => FailureReason::Unreachable,
        _ => FailureReason::SocketError,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_by_error_kind() {
        use io::ErrorKind as K;
        let c = |k| classify_connect_error(&io::Error::from(k));
        assert_eq!(c(K::ConnectionRefused), FailureReason::Refused);
        assert_eq!(c(K::TimedOut), FailureReason::Timeout);
        assert_eq!(c(K::HostUnreachable), FailureReason::Unreachable);
        assert_eq!(c(K::NetworkUnreachable), FailureReason::Unreachable);
        assert_eq!(c(K::AddrNotAvailable), FailureReason::SocketError);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn raw_linux_errors() {
        let c = |code| classify_connect_error(&io::Error::from_raw_os_error(code));
        assert_eq!(c(111), FailureReason::Refused); // ECONNREFUSED
        assert_eq!(c(113), FailureReason::Unreachable); // EHOSTUNREACH
        assert_eq!(c(101), FailureReason::Unreachable); // ENETUNREACH
        assert_eq!(c(112), FailureReason::Unreachable); // EHOSTDOWN
        assert_eq!(c(110), FailureReason::Timeout); // ETIMEDOUT
    }

    fn deadline(ms: u64) -> Instant {
        Instant::now() + Duration::from_millis(ms)
    }

    #[tokio::test]
    async fn connect_succeeds_and_measures_time() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_stream, took) = connect(addr, deadline(2000)).await.unwrap();
        assert!(took < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn closed_port_is_refused() {
        // Bind then drop to get a port that is (almost certainly) closed.
        let addr = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let err = connect(addr, deadline(2000)).await.unwrap_err();
        assert_eq!(err.reason, FailureReason::Refused, "{}", err.message);
    }

    /// A listener whose accept queue is full makes Linux silently drop new SYNs,
    /// just like a firewall that drops packets. That gives a local, deterministic
    /// `timeout` without depending on how the test machine routes an unroutable
    /// address (which may time out *or* fail at once with "unreachable").
    ///
    /// With `listen(0)` the queue holds one connection; we never `accept`, so the
    /// first connect fills it and a later one has to time out.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn full_accept_queue_times_out() {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = socket.local_addr().unwrap();
        let _listener = socket.listen(0).unwrap();

        let mut held = Vec::new();
        for _ in 0..8 {
            match connect(addr, deadline(300)).await {
                Ok((stream, _)) => held.push(stream),
                Err(e) => {
                    assert_eq!(e.reason, FailureReason::Timeout, "{}", e.message);
                    assert!(e.message.contains("timed out"), "{}", e.message);
                    return;
                }
            }
        }
        panic!("accept queue never filled up");
    }
}
