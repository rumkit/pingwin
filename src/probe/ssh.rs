//! SSH probe: TCP connect, then read the server's identification line.
//!
//! An SSH server speaks first: right after the TCP handshake it sends a line like
//! `SSH-2.0-OpenSSH_9.6\r\n` (RFC 4253 §4.2). Reading that line proves that the
//! SSH daemon itself is alive, not just something answering on the port. The RFC
//! also lets a server send other lines before it, so we skip those (up to a
//! limit). We never send anything and never log in.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::{ProbeResult, rtt_ms, sanitize, tcp};
use crate::store::codes::{FailureReason, SubjectKind};

/// RFC 4253 limits the identification line to 255 bytes including CR LF.
const MAX_LINE: usize = 255;
/// We read at most this many bytes and lines in total before giving up.
const MAX_TOTAL: usize = 8 * 1024;
const MAX_LINES: usize = 32;
/// How much of an unexpected line to keep in the detail.
const SHOW_BYTES: usize = 64;
const PREFIX: &[u8] = b"SSH-";

/// Probe the SSH service at `addr`. The whole probe (connect + banner) must finish
/// within `timeout`.
pub async fn probe(addr: SocketAddr, timeout: Duration) -> ProbeResult {
    let deadline = Instant::now() + timeout;
    let (mut stream, connect_time) = match tcp::connect(addr, deadline).await {
        Ok(ok) => ok,
        Err(f) => return ProbeResult::failure(SubjectKind::Ssh, f.reason, f.message),
    };

    let mut result = match read_banner(&mut stream, deadline).await {
        Banner::Found { line, skipped } => {
            let mut detail = format!("{addr}; banner: {}", sanitize(&line, SHOW_BYTES));
            if skipped > 0 {
                detail.push_str(&format!(" (after {skipped} pre-banner lines)"));
            }
            ProbeResult::success(SubjectKind::Ssh, detail)
        }
        Banner::Failed { bad_line, end } => {
            let (reason, what) = classify_failure(&end, bad_line.as_deref(), timeout);
            ProbeResult::failure(SubjectKind::Ssh, reason, format!("{addr}: {what}"))
        }
    };
    result.rtt_ms = Some(rtt_ms(connect_time));
    result
}

/// Map "reading stopped without an `SSH-` line" to a reason and a message.
fn classify_failure(
    end: &End,
    bad_line: Option<&[u8]>,
    timeout: Duration,
) -> (FailureReason, String) {
    if let End::Error(e) = end {
        return if super::is_reset(e) {
            (
                FailureReason::ResetAfterConnect,
                format!("connection reset before a banner was read: {e}"),
            )
        } else if super::is_unreachable(e) {
            (
                FailureReason::Unreachable,
                format!("unreachable while reading the banner: {e}"),
            )
        } else {
            (
                FailureReason::SocketError,
                format!("reading the banner failed: {e}"),
            )
        };
    }
    match bad_line {
        Some(bad) => {
            // Say why reading stopped, so the cases can be told apart later.
            let limit = match end {
                End::Cap => " (gave up at the line/size limit)",
                End::Eof => " (then the connection was closed)",
                End::Timeout => " (then timed out)",
                End::Error(_) => "",
            };
            (
                FailureReason::BadBanner,
                format!(
                    "no \"SSH-\" line; first line was \"{}\"{limit}",
                    sanitize(bad, SHOW_BYTES)
                ),
            )
        }
        None if matches!(end, End::Eof) => (
            FailureReason::NoBanner,
            "connection closed without a banner".to_owned(),
        ),
        None => (
            FailureReason::NoBanner,
            format!("no banner within {timeout:?}"),
        ),
    }
}

/// Why reading stopped without finding an `SSH-` line.
#[derive(Debug)]
enum End {
    /// [`MAX_TOTAL`] bytes or [`MAX_LINES`] lines without an `SSH-` line.
    Cap,
    /// The server closed the connection.
    Eof,
    /// The deadline passed.
    Timeout,
    Error(std::io::Error),
}

#[derive(Debug)]
enum Banner {
    /// The `SSH-` line (CR LF included) and how many other lines came before it.
    Found { line: Vec<u8>, skipped: usize },
    Failed {
        /// The first line that was not `SSH-`, or the first bytes if the server
        /// stopped mid-line with something that cannot become `SSH-`. `None` if
        /// nothing arrived, or only a partial `SSH-` prefix (e.g. `SS`).
        bad_line: Option<Vec<u8>>,
        end: End,
    },
}

/// Read lines until one starts with `SSH-`, within the deadline and the
/// [`MAX_TOTAL`] / [`MAX_LINES`] limits. A line ends at `\n`. Only its first
/// [`MAX_LINE`] bytes are kept; the rest up to the `\n` is read and discarded, so
/// a long line counts as one line and its tail is never mistaken for a banner.
/// Bytes after the banner line are ignored.
async fn read_banner(stream: &mut TcpStream, deadline: Instant) -> Banner {
    let mut chunk = [0u8; 512];
    let mut line: Vec<u8> = Vec::new();
    let mut first_bad: Option<Vec<u8>> = None;
    let mut lines = 0usize;
    let mut total = 0usize;
    // The current line is longer than `MAX_LINE`; only its start is in `line`.
    let mut overflow = false;

    let end = 'read: loop {
        let n = match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Err(_) => break End::Timeout,
            Ok(Err(e)) => break End::Error(e),
            Ok(Ok(0)) => break End::Eof,
            Ok(Ok(n)) => n,
        };
        for &b in &chunk[..n] {
            total += 1;
            if b == b'\n' {
                if line.len() < MAX_LINE {
                    line.push(b);
                }
                if line.starts_with(PREFIX) {
                    return Banner::Found {
                        line,
                        skipped: lines,
                    };
                }
                lines += 1;
                if first_bad.is_none() {
                    first_bad = Some(std::mem::take(&mut line));
                }
                line.clear();
                overflow = false;
            } else if line.len() < MAX_LINE {
                line.push(b);
            } else {
                // Past the kept 255 bytes: read on, keep nothing.
                overflow = true;
            }
            if total >= MAX_TOTAL || lines >= MAX_LINES {
                break 'read End::Cap;
            }
        }
    };

    // A last line that stopped without a newline.
    if line.starts_with(PREFIX) && !overflow && !matches!(end, End::Cap) {
        return Banner::Found {
            line,
            skipped: lines,
        };
    }
    if first_bad.is_none() && !line.is_empty() && !PREFIX.starts_with(&line) {
        first_bad = Some(line);
    }
    Banner::Failed {
        bad_line: first_bad,
        end,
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
                .contains("first line was \"HTTP/1.1 400 Bad Request\"")
        );
    }

    #[tokio::test]
    async fn pre_banner_lines_are_skipped() {
        let addr = server(async |mut s| {
            s.write_all(b"Welcome\r\nNotice: be nice\r\nSSH-2.0-test\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        })
        .await;
        let r = probe(addr, T).await;
        assert_eq!(r.outcome, ProbeOutcome::Success, "{r:?}");
        let d = r.detail.unwrap();
        assert!(
            d.ends_with("banner: SSH-2.0-test (after 2 pre-banner lines)"),
            "{d}"
        );
    }

    #[tokio::test]
    async fn too_many_lines_is_bad_banner() {
        let addr = server(async |mut s| {
            let junk = "noise\r\n".repeat(40);
            s.write_all(junk.as_bytes()).await.unwrap();
            s.write_all(b"SSH-2.0-too-late\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        })
        .await;
        let r = probe(addr, T).await;
        assert_eq!(r.failure, Some(FailureReason::BadBanner), "{r:?}");
        let d = r.detail.unwrap();
        assert!(d.contains("first line was \"noise\""), "{d}");
    }

    #[tokio::test]
    async fn partial_prefix_then_eof_is_no_banner() {
        let addr = server(async |mut s| {
            s.write_all(b"SS").await.unwrap();
        })
        .await;
        let r = probe(addr, T).await;
        assert_eq!(r.failure, Some(FailureReason::NoBanner), "{r:?}");
    }

    #[tokio::test]
    async fn partial_prefix_then_silence_is_no_banner() {
        let addr = server(async |mut s| {
            s.write_all(b"SSH").await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        })
        .await;
        let r = probe(addr, T).await;
        assert_eq!(r.failure, Some(FailureReason::NoBanner), "{r:?}");
    }

    #[tokio::test]
    async fn bad_banner_then_close_says_so() {
        let addr = server(async |mut s| {
            s.write_all(b"hello\r\n").await.unwrap();
        })
        .await;
        let r = probe(addr, T).await;
        assert_eq!(r.failure, Some(FailureReason::BadBanner), "{r:?}");
        let d = r.detail.unwrap();
        assert!(d.ends_with("(then the connection was closed)"), "{d}");
    }

    #[tokio::test]
    async fn bad_banner_then_silence_says_timed_out() {
        let addr = server(async |mut s| {
            s.write_all(b"hello\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        })
        .await;
        let r = probe(addr, T).await;
        assert_eq!(r.failure, Some(FailureReason::BadBanner), "{r:?}");
        let d = r.detail.unwrap();
        assert!(d.ends_with("(then timed out)"), "{d}");
    }

    #[tokio::test]
    async fn long_pre_banner_line_counts_once() {
        let addr = server(async |mut s| {
            let mut data = vec![b'x'; 1000];
            // The tail of the long line looks like a banner; it must not match.
            data.extend_from_slice(b"SSH-2.0-fake\r\n");
            data.extend_from_slice(b"SSH-2.0-real\r\n");
            s.write_all(&data).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        })
        .await;
        let r = probe(addr, T).await;
        assert_eq!(r.outcome, ProbeOutcome::Success, "{r:?}");
        let d = r.detail.unwrap();
        assert!(
            d.ends_with("banner: SSH-2.0-real (after 1 pre-banner lines)"),
            "{d}"
        );
    }

    #[tokio::test]
    async fn line_cut_after_cr_does_not_add_an_empty_line() {
        let addr = server(async |mut s| {
            // 254 bytes, then CR as byte 255, then LF.
            let mut data = vec![b'y'; MAX_LINE - 1];
            data.extend_from_slice(b"\r\nSSH-2.0-real\r\n");
            s.write_all(&data).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        })
        .await;
        let r = probe(addr, T).await;
        assert_eq!(r.outcome, ProbeOutcome::Success, "{r:?}");
        let d = r.detail.unwrap();
        assert!(d.ends_with("(after 1 pre-banner lines)"), "{d}");
    }

    #[tokio::test]
    async fn lf_only_line_endings() {
        let addr = server(async |mut s| {
            s.write_all(b"hi\nSSH-2.0-lf\n").await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        })
        .await;
        let r = probe(addr, T).await;
        assert_eq!(r.outcome, ProbeOutcome::Success, "{r:?}");
        let d = r.detail.unwrap();
        assert!(
            d.ends_with("banner: SSH-2.0-lf (after 1 pre-banner lines)"),
            "{d}"
        );
    }

    #[tokio::test]
    async fn endless_line_hits_the_size_cap() {
        let addr = server(async |mut s| {
            let data = vec![b'z'; MAX_TOTAL + 1000];
            let _ = s.write_all(&data).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        })
        .await;
        let r = probe(addr, T).await;
        assert_eq!(r.failure, Some(FailureReason::BadBanner), "{r:?}");
        let d = r.detail.unwrap();
        assert!(d.ends_with("(gave up at the line/size limit)"), "{d}");
    }

    #[tokio::test]
    async fn pre_banner_lines_then_partial_prefix_then_eof_is_bad_banner() {
        let addr = server(async |mut s| {
            s.write_all(b"Welcome\r\nSS").await.unwrap();
        })
        .await;
        let r = probe(addr, T).await;
        assert_eq!(r.failure, Some(FailureReason::BadBanner), "{r:?}");
        let d = r.detail.unwrap();
        assert!(d.contains("first line was \"Welcome\""), "{d}");
        assert!(d.ends_with("(then the connection was closed)"), "{d}");
    }

    #[test]
    fn unreachable_error_is_classified() {
        let e = std::io::Error::from(std::io::ErrorKind::HostUnreachable);
        let (reason, _) = classify_failure(&End::Error(e), None, T);
        assert_eq!(reason, FailureReason::Unreachable);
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
