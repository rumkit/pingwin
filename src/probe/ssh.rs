//! SSH probe: TCP connect, then read the server's identification line.
//!
//! An SSH server speaks first: right after the TCP handshake it sends a line like
//! `SSH-2.0-OpenSSH_9.6\r\n` (RFC 4253 §4.2). Reading that line proves that the
//! SSH daemon itself is alive, not just something answering on the port. We never
//! send anything and never log in.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::{ProbeResult, rtt_ms, sanitize, tcp};
use crate::store::codes::{FailureReason, SubjectKind};

/// RFC 4253 limits the identification line to 255 bytes including CR LF.
const MAX_BANNER: usize = 255;
/// How much of an unexpected banner to keep in the detail.
const SHOW_BYTES: usize = 64;

/// Probe the SSH service at `addr`. The whole probe (connect + banner) must finish
/// within `timeout`.
pub async fn probe(addr: SocketAddr, timeout: Duration) -> ProbeResult {
    let deadline = Instant::now() + timeout;
    let (mut stream, connect_time) = match tcp::connect(addr, deadline).await {
        Ok(ok) => ok,
        Err(f) => return ProbeResult::failure(SubjectKind::Ssh, f.reason, f.message),
    };

    let (bytes, end) = read_first_line(&mut stream, deadline).await;
    let mut result = if bytes.starts_with(b"SSH-") {
        ProbeResult::success(
            SubjectKind::Ssh,
            format!("{addr}; banner: {}", sanitize(&bytes, SHOW_BYTES)),
        )
    } else {
        let (reason, what) = match (&end, bytes.is_empty()) {
            (End::Error(e), _) if super::is_reset(e) => (
                FailureReason::ResetAfterConnect,
                format!("connection reset before a banner was read: {e}"),
            ),
            (End::Error(e), _) => (
                FailureReason::SocketError,
                format!("reading the banner failed: {e}"),
            ),
            (End::Eof, true) => (
                FailureReason::NoBanner,
                "connection closed without a banner".to_owned(),
            ),
            (End::Timeout, true) => (
                FailureReason::NoBanner,
                format!("no banner within {timeout:?}"),
            ),
            _ => (
                FailureReason::BadBanner,
                format!(
                    "expected \"SSH-...\", got \"{}\"",
                    sanitize(&bytes, SHOW_BYTES)
                ),
            ),
        };
        ProbeResult::failure(SubjectKind::Ssh, reason, format!("{addr}: {what}"))
    };
    result.rtt_ms = Some(rtt_ms(connect_time));
    result
}

/// Why reading the first line stopped.
#[derive(Debug)]
enum End {
    /// Got a `\n`, or [`MAX_BANNER`] bytes without one.
    Line,
    /// The server closed the connection.
    Eof,
    /// The deadline passed.
    Timeout,
    Error(std::io::Error),
}

/// Read bytes until the first `\n`, [`MAX_BANNER`] bytes, EOF, an error or the
/// deadline, whichever comes first. Whatever arrived so far is returned too.
async fn read_first_line(stream: &mut TcpStream, deadline: Instant) -> (Vec<u8>, End) {
    let mut buf = vec![0u8; MAX_BANNER];
    let mut len = 0;
    loop {
        let read = tokio::time::timeout_at(deadline, stream.read(&mut buf[len..])).await;
        let end = match read {
            Err(_) => End::Timeout,
            Ok(Err(e)) => End::Error(e),
            Ok(Ok(0)) => End::Eof,
            Ok(Ok(n)) => {
                let had = len;
                len += n;
                if buf[had..len].contains(&b'\n') || len == MAX_BANNER {
                    End::Line
                } else {
                    continue;
                }
            }
        };
        buf.truncate(len);
        // Keep only the first line if more arrived in the same read.
        if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
            buf.truncate(nl + 1);
        }
        return (buf, end);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::codes::ProbeOutcome;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    const T: Duration = Duration::from_millis(500);

    /// Start a one-shot server that runs `serve` on the first connection.
    async fn server<F, Fut>(serve: F) -> SocketAddr
    where
        F: FnOnce(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve(stream).await;
        });
        addr
    }

    #[tokio::test]
    async fn good_banner() {
        let addr = server(async |mut s| {
            s.write_all(b"SSH-2.0-test\r\nmore").await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        })
        .await;
        let r = probe(addr, T).await;
        assert_eq!(r.outcome, ProbeOutcome::Success, "{r:?}");
        assert!(r.detail.unwrap().ends_with("banner: SSH-2.0-test"));
        assert!(r.rtt_ms.unwrap() >= 1);
    }

    #[tokio::test]
    async fn banner_in_pieces() {
        let addr = server(async |mut s| {
            s.write_all(b"SSH-2.").await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            s.write_all(b"0-slow\r\n").await.unwrap();
        })
        .await;
        let r = probe(addr, T).await;
        assert_eq!(r.outcome, ProbeOutcome::Success, "{r:?}");
    }

    #[tokio::test]
    async fn silent_server_is_no_banner() {
        let addr = server(async |_s| {
            tokio::time::sleep(Duration::from_secs(2)).await;
        })
        .await;
        let r = probe(addr, T).await;
        assert_eq!(r.failure, Some(FailureReason::NoBanner), "{r:?}");
        assert!(r.rtt_ms.is_some());
    }

    #[tokio::test]
    async fn immediate_close_is_no_banner() {
        let addr = server(async |s| drop(s)).await;
        let r = probe(addr, T).await;
        assert_eq!(r.failure, Some(FailureReason::NoBanner), "{r:?}");
    }

    #[tokio::test]
    async fn wrong_text_is_bad_banner() {
        let addr = server(async |mut s| {
            s.write_all(b"HTTP/1.1 400 Bad Request\r\n\x00\x01")
                .await
                .unwrap();
        })
        .await;
        let r = probe(addr, T).await;
        assert_eq!(r.failure, Some(FailureReason::BadBanner), "{r:?}");
        assert!(
            r.detail
                .unwrap()
                .contains("got \"HTTP/1.1 400 Bad Request\"")
        );
    }

    #[tokio::test]
    async fn reset_is_reset_after_connect() {
        let addr = server(async |s| {
            // SO_LINGER 0: closing sends a RST instead of a normal FIN.
            s.set_zero_linger().unwrap();
            drop(s);
        })
        .await;
        let r = probe(addr, T).await;
        assert_eq!(r.failure, Some(FailureReason::ResetAfterConnect), "{r:?}");
    }

    #[tokio::test]
    async fn closed_port_is_refused() {
        let addr = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let r = probe(addr, T).await;
        assert_eq!(r.failure, Some(FailureReason::Refused), "{r:?}");
        assert_eq!(r.rtt_ms, None);
    }
}
