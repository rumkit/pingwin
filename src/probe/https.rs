//! HTTPS probe: TCP connect, TLS handshake, optionally `GET /`.
//!
//! **The certificate is checked but not enforced.** Many monitored servers use
//! self-signed certificates or are reached by IP address, so "the certificate is
//! not valid for this name" must not make the check fail (SOW §4.1). What we want
//! to know is whether a TLS server answers and completes a handshake.
//!
//! rustls normally aborts the handshake on an invalid certificate. To record the
//! verdict instead, we plug in our own [`ServerCertVerifier`] ([`RecordingVerifier`]):
//! it asks the standard webpki verifier (with the Mozilla roots from
//! `webpki-roots`), writes down the answer (valid, or why not), and then tells
//! rustls "accepted" either way. The *signature* checks are still delegated
//! unchanged, so the server must really own the key of the certificate it sent;
//! only the "is this certificate trusted for this name" decision is relaxed.
//!
//! TLS is rustls with the `ring` crypto provider: pure Rust plus some assembly,
//! no OpenSSL and no cmake (which the default `aws-lc-rs` provider needs).

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use super::{ProbeResult, dns::strip_brackets, rtt_ms, sanitize, tcp};
use crate::store::codes::{FailureReason, SubjectKind};

/// HTTPS probe settings of one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsSpec {
    pub port: u16,
    /// Name sent as SNI and `Host`; `None` = the target's host.
    pub sni: Option<String>,
    /// Also send `GET /` and record the status code.
    pub get: bool,
}

/// The certificate verdict recorded by [`RecordingVerifier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertVerdict {
    Valid,
    /// Why it is not valid, e.g. "unknown issuer (self-signed or untrusted CA)".
    Invalid(String),
}

impl fmt::Display for CertVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CertVerdict::Valid => f.write_str("certificate valid"),
            CertVerdict::Invalid(why) => write!(f, "certificate invalid: {why}"),
        }
    }
}

/// Probe HTTPS on `addr:spec.port`. `host` is the target's configured host, used
/// for SNI and `Host` unless `spec.sni` is set. Connect, handshake and `GET /`
/// together must finish within `timeout`.
pub async fn probe(host: &str, addr: IpAddr, spec: &HttpsSpec, timeout: Duration) -> ProbeResult {
    let deadline = Instant::now() + timeout;
    let sock = SocketAddr::new(addr, spec.port);
    let fail = |reason, msg: String| ProbeResult::failure(SubjectKind::Https, reason, msg);

    // SNI: a DNS name, or an IP address for IP targets (then no SNI extension is
    // sent, as the TLS spec requires). `ServerName::try_from` handles both.
    let name = strip_brackets(spec.sni.as_deref().unwrap_or(host).trim()).to_owned();
    let server_name = match ServerName::try_from(name.clone()) {
        Ok(n) => n,
        Err(e) => {
            return fail(
                FailureReason::HandshakeError,
                format!("{sock}: invalid TLS server name {name:?}: {e}"),
            );
        }
    };
    let verdict = Arc::new(Mutex::new(None));
    let config = match client_config(verdict.clone()) {
        Ok(c) => c,
        Err(e) => {
            return fail(
                FailureReason::HandshakeError,
                format!("{sock}: TLS setup failed: {e}"),
            );
        }
    };

    let (tcp, connect_time) = match tcp::connect(sock, deadline).await {
        Ok(ok) => ok,
        Err(f) => return fail(f.reason, f.message),
    };

    let handshake_start = Instant::now();
    let handshake = TlsConnector::from(config).connect(server_name, tcp);
    let outcome = tokio::time::timeout_at(deadline, handshake).await;
    let handshake_time = handshake_start.elapsed();
    let verdict = recorded(&verdict);

    let mut tls = match outcome {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => {
            let (reason, mut what) = classify_handshake_error(&e);
            if let Some(v) = &verdict {
                what.push_str(&format!("; {v}"));
            }
            let mut r = fail(reason, format!("{sock}: {what}"));
            r.rtt_ms = Some(rtt_ms(connect_time));
            // The certificate may have been checked before the handshake failed.
            r.cert_valid = verdict.as_ref().map(|v| *v == CertVerdict::Valid);
            return r;
        }
        Err(_) => {
            let mut detail = format!("{sock}: TLS handshake not finished within {timeout:?}");
            // The certificate may have been checked before the timeout.
            if let Some(v) = &verdict {
                detail.push_str(&format!("; {v}"));
            }
            let mut r = fail(FailureReason::HandshakeTimeout, detail);
            r.rtt_ms = Some(rtt_ms(connect_time));
            r.cert_valid = verdict.as_ref().map(|v| *v == CertVerdict::Valid);
            return r;
        }
    };

    let mut facts = vec![sock.to_string()];
    if let Some(version) = tls.get_ref().1.protocol_version() {
        facts.push(format!("{version:?}"));
    }
    match &verdict {
        Some(v) => facts.push(v.to_string()),
        None => facts.push("certificate not checked".into()),
    }

    let mut http_status = None;
    if spec.get {
        let host_header = host_header(&name, spec.port);
        match tokio::time::timeout_at(deadline, get_status(&mut tls, &host_header)).await {
            Ok(Ok(status)) => {
                http_status = Some(status);
                facts.push(format!("GET / -> HTTP {status}"));
            }
            Ok(Err(e)) => facts.push(format!("GET / failed: {e}")),
            Err(_) => facts.push("GET / got no response in time".into()),
        }
    }

    let mut r = ProbeResult::success(SubjectKind::Https, facts.join("; "));
    r.rtt_ms = Some(rtt_ms(connect_time));
    r.tls_handshake_ms = Some(rtt_ms(handshake_time));
    r.cert_valid = verdict.map(|v| v == CertVerdict::Valid);
    r.http_status = http_status;
    r
}

/// Build a client config with a fresh [`RecordingVerifier`] that writes into
/// `verdict`. Built per probe because each connection needs its own verdict slot;
/// HTTPS probes run at most every few minutes, so the cost does not matter.
///
/// The ring provider is passed explicitly (`builder_with_provider`) instead of
/// relying on a process-wide default, so there is no global state to set up.
fn client_config(verdict: Arc<Mutex<Option<CertVerdict>>>) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = Arc::new(RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    });
    let webpki = WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
        .build()
        .map_err(|e| e.to_string())?;
    let verifier = RecordingVerifier {
        inner: webpki,
        verdict,
    };
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        // "dangerous" because a custom verifier can accept anything; ours only
        // relaxes trust/name checks, see the module docs.
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Read the verdict slot. A poisoned lock (a panic while holding it) cannot
/// happen here, but if it did the value inside is still fine to read.
fn recorded(slot: &Mutex<Option<CertVerdict>>) -> Option<CertVerdict> {
    match slot.lock() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

/// Certificate verifier that records the webpki verdict and then accepts.
#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    verdict: Arc<Mutex<Option<CertVerdict>>>,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verdict = match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(_) => CertVerdict::Valid,
            Err(e) => CertVerdict::Invalid(describe_cert_error(&e)),
        };
        match self.verdict.lock() {
            Ok(mut slot) => *slot = Some(verdict),
            Err(poisoned) => *poisoned.into_inner() = Some(verdict),
        }
        // Accept regardless: validity is recorded, not enforced.
        Ok(ServerCertVerified::assertion())
    }

    // The handshake signatures prove the server holds the certificate's private
    // key. These are checked normally, by the webpki verifier.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Short reason first (for a quick read), then rustls' full message.
// The deprecated variant is still matched: a verifier may still produce it.
#[allow(deprecated)]
fn describe_cert_error(e: &rustls::Error) -> String {
    let short = match e {
        rustls::Error::InvalidCertificate(ce) => match ce {
            // webpki reports a CA certificate presented as the server certificate
            // (what `openssl req -x509` produces) as an opaque `Other` error whose
            // text is the webpki variant name.
            CertificateError::Other(other) if other.to_string() == "CaUsedAsEndEntity" => {
                "self-signed CA certificate used as server certificate"
            }
            CertificateError::UnsupportedSignatureAlgorithm
            | CertificateError::UnsupportedSignatureAlgorithmContext { .. }
            | CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext { .. } => {
                "certificate signed with an algorithm rustls does not support"
            }
            CertificateError::UnknownIssuer => "unknown issuer (self-signed or untrusted CA)",
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => "expired",
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                "not valid yet"
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                "name mismatch"
            }
            CertificateError::Revoked => "revoked",
            _ => return e.to_string(),
        },
        _ => return e.to_string(),
    };
    format!("{short} ({e})")
}

/// Map a handshake error to a reason and a message.
///
/// tokio-rustls reports the peer closing the connection mid-handshake as
/// `UnexpectedEof`, and a RST as `ConnectionReset`; both mean the server (or
/// something in the path) cut the handshake off, so both are `handshake_reset`.
/// TLS protocol errors (alerts, no shared cipher, ...) arrive as `InvalidData`
/// wrapping a `rustls::Error` and become `handshake_error` with its message.
fn classify_handshake_error(e: &io::Error) -> (FailureReason, String) {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        return (
            FailureReason::HandshakeReset,
            format!("connection closed during TLS handshake ({e})"),
        );
    }
    if super::is_reset(e) {
        return (
            FailureReason::HandshakeReset,
            format!("connection reset during TLS handshake ({e})"),
        );
    }
    if e.kind() == io::ErrorKind::TimedOut {
        return (
            FailureReason::HandshakeTimeout,
            format!("TLS handshake timed out ({e})"),
        );
    }
    let rustls_error = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    if let Some(re) = rustls_error
        && let Some(plain) = unsupported_by_rustls(re)
    {
        return (
            FailureReason::HandshakeError,
            format!("{plain}; rustls: {re}"),
        );
    }
    (
        FailureReason::HandshakeError,
        format!("TLS handshake failed: {e}"),
    )
}

/// If `e` means "the peer answered but uses something rustls cannot do", say so
/// in plain words. Without this, an old server (RSA < 2048 bit, TLS 1.0/1.1,
/// SHA-1 signatures) would look like a broken one.
#[allow(deprecated)]
fn unsupported_by_rustls(e: &rustls::Error) -> Option<&'static str> {
    use rustls::{AlertDescription, Error};
    // "peer", not "server": an alert injected by a middlebox looks identical.
    const UNSUPPORTED: &str = "TLS peer answered, but the handshake needs something rustls does \
        not support (cipher suite, key exchange, key, signature algorithm or protocol version)";
    match e {
        Error::PeerIncompatible(_)
        | Error::AlertReceived(AlertDescription::ProtocolVersion)
        | Error::AlertReceived(AlertDescription::InsufficientSecurity)
        | Error::InvalidCertificate(
            CertificateError::UnsupportedSignatureAlgorithm
            | CertificateError::UnsupportedSignatureAlgorithmContext { .. }
            | CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext { .. },
        ) => Some(UNSUPPORTED),
        // ring also reports too-weak RSA keys and unsupported hashes as a bad
        // signature, so this can equally be a key that does not match the cert.
        Error::InvalidCertificate(CertificateError::BadSignature) => Some(
            "TLS peer answered, but its handshake signature did not verify: either it uses \
             a key or signature algorithm rustls does not support (e.g. RSA < 2048 bit, SHA-1) \
             or its key does not match its certificate",
        ),
        _ => None,
    }
}

/// `Host` header value: the name, bracketed if it is an IPv6 address, with the
/// port unless it is the default 443.
fn host_header(name: &str, port: u16) -> String {
    let name = if name.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{name}]")
    } else {
        name.to_owned()
    };
    if port == 443 {
        name
    } else {
        format!("{name}:{port}")
    }
}

/// How many bytes of the response we read while looking for the status line.
const STATUS_LINE_LIMIT: usize = 1024;

/// Send `GET /` over `stream` and return the status code. A hand-written
/// HTTP/1.1 request is enough for this; no HTTP client crate needed.
async fn get_status<S>(stream: &mut S, host_header: &str) -> io::Result<u16>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: pingwin/{}\r\n\
         Accept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    // Only the status line matters. `take` caps how much a misbehaving server can
    // make us read; `read_until` avoids failing on non-UTF-8 garbage.
    let mut line = Vec::new();
    BufReader::new(stream.take(STATUS_LINE_LIMIT as u64))
        .read_until(b'\n', &mut line)
        .await?;
    let text = String::from_utf8_lossy(&line);
    parse_status_line(&text).ok_or_else(|| {
        let why = if line.len() >= STATUS_LINE_LIMIT && !line.contains(&b'\n') {
            format!("status line longer than {STATUS_LINE_LIMIT} bytes")
        } else {
            "not an HTTP response".to_owned()
        };
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{why}: \"{}\"", sanitize(&line, 64)),
        )
    })
}

/// Parse an HTTP/1.x status line such as `HTTP/1.1 200 OK` into the status code.
pub fn parse_status_line(line: &str) -> Option<u16> {
    let mut parts = line.split_whitespace();
    if !parts.next()?.starts_with("HTTP/1.") {
        return None;
    }
    let code = parts.next()?;
    // Exactly three digits (so no "+200", "0200" or "1000"), in 100..=599.
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse().ok().filter(|c| (100..=599).contains(c))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::codes::ProbeOutcome;
    use rustls::pki_types::PrivateKeyDer;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsAcceptor;

    const T: Duration = Duration::from_secs(2);

    #[test]
    fn status_line_parsing() {
        assert_eq!(parse_status_line("HTTP/1.1 200 OK\r\n"), Some(200));
        assert_eq!(
            parse_status_line("HTTP/1.0 503 Service Unavailable"),
            Some(503)
        );
        assert_eq!(parse_status_line("SSH-2.0-OpenSSH"), None);
        assert_eq!(parse_status_line(""), None);
        assert_eq!(parse_status_line("HTTP/1.1 100"), Some(100));
        assert_eq!(parse_status_line("HTTP/1.1 599 x"), Some(599));
        for bad in [
            "HTTP/1.1 0",
            "HTTP/1.1 99",
            "HTTP/1.1 600",
            "HTTP/1.1 1000",
            "HTTP/1.1 0200",
            "HTTP/1.1 +20",
            "HTTP/1.1 2x0",
            "HTTP/1.1",
            "HTTP/1.1 OK",
            "HTTP/2 200",
            "\x00\x01garbage",
        ] {
            assert_eq!(parse_status_line(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn unsupported_tls_is_explained() {
        use rustls::{AlertDescription, Error, PeerIncompatible};
        let wrap = |e: Error| io::Error::new(io::ErrorKind::InvalidData, e);
        for e in [
            Error::PeerIncompatible(PeerIncompatible::Tls12NotOffered),
            Error::AlertReceived(AlertDescription::ProtocolVersion),
            Error::InvalidCertificate(CertificateError::UnsupportedSignatureAlgorithmContext {
                signature_algorithm_id: vec![1],
                supported_algorithms: vec![],
            }),
            Error::InvalidCertificate(CertificateError::BadSignature),
        ] {
            let (reason, detail) = classify_handshake_error(&wrap(e.clone()));
            assert_eq!(reason, FailureReason::HandshakeError, "{e:?}");
            assert!(detail.starts_with("TLS peer answered, but"), "{detail}");
            assert!(detail.contains("rustls"), "{detail}");
            assert!(detail.contains(&e.to_string()), "{detail}");
        }
        // Other TLS errors keep the generic wording.
        let e = Error::AlertReceived(AlertDescription::UnrecognisedName);
        let (reason, detail) = classify_handshake_error(&wrap(e));
        assert_eq!(reason, FailureReason::HandshakeError);
        assert!(detail.starts_with("TLS handshake failed"), "{detail}");
    }

    #[test]
    fn cert_error_special_cases() {
        let ca = rustls::OtherError(Arc::new(io::Error::other("CaUsedAsEndEntity")));
        let e = rustls::Error::InvalidCertificate(CertificateError::Other(ca));
        assert!(describe_cert_error(&e).starts_with("self-signed CA certificate used as server"));
        let e = rustls::Error::InvalidCertificate(
            CertificateError::UnsupportedSignatureAlgorithmContext {
                signature_algorithm_id: vec![1],
                supported_algorithms: vec![],
            },
        );
        assert!(describe_cert_error(&e).starts_with("certificate signed with an algorithm"));
    }

    #[test]
    fn host_headers() {
        assert_eq!(host_header("example.org", 443), "example.org");
        assert_eq!(host_header("example.org", 8443), "example.org:8443");
        assert_eq!(host_header("::1", 443), "[::1]");
        assert_eq!(host_header("192.0.2.1", 444), "192.0.2.1:444");
    }

    #[test]
    fn handshake_error_classes() {
        use io::ErrorKind as K;
        let c = |k| classify_handshake_error(&io::Error::from(k)).0;
        assert_eq!(c(K::UnexpectedEof), FailureReason::HandshakeReset);
        assert_eq!(c(K::ConnectionReset), FailureReason::HandshakeReset);
        assert_eq!(c(K::TimedOut), FailureReason::HandshakeTimeout);
        assert_eq!(c(K::InvalidData), FailureReason::HandshakeError);
    }

    #[test]
    fn cert_error_descriptions() {
        let e = rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer);
        assert!(describe_cert_error(&e).starts_with("unknown issuer"));
        let e = rustls::Error::InvalidCertificate(CertificateError::Expired);
        assert!(describe_cert_error(&e).starts_with("expired ("));
    }

    /// A TLS server with a fresh self-signed certificate for `localhost` that
    /// answers every request with `HTTP/1.1 418`.
    async fn tls_server() -> SocketAddr {
        tls_server_replying(b"HTTP/1.1 418 I'm a teapot\r\nContent-Length: 0\r\n\r\n").await
    }

    /// Like [`tls_server`], but sends `reply` verbatim instead of a valid response.
    async fn tls_server_replying(reply: &'static [u8]) -> SocketAddr {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let key = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key)
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    // Read the request head, then answer.
                    let mut head = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    let _ = tls.write_all(reply).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        addr
    }

    fn spec(port: u16, sni: Option<&str>, get: bool) -> HttpsSpec {
        HttpsSpec {
            port,
            sni: sni.map(str::to_owned),
            get,
        }
    }

    #[tokio::test]
    async fn self_signed_handshake_succeeds_and_is_recorded_invalid() {
        let addr = tls_server().await;
        let r = probe(
            "127.0.0.1",
            addr.ip(),
            &spec(addr.port(), Some("localhost"), false),
            T,
        )
        .await;
        assert_eq!(r.outcome, ProbeOutcome::Success, "{r:?}");
        assert_eq!(r.cert_valid, Some(false));
        let detail = r.detail.unwrap();
        assert!(
            detail.contains("certificate invalid: unknown issuer"),
            "{detail}"
        );
        assert!(r.rtt_ms.is_some() && r.tls_handshake_ms.is_some());
        assert_eq!(r.http_status, None);
    }

    #[tokio::test]
    async fn ip_target_without_sni_also_succeeds() {
        // Certificate is for `localhost`, we connect by IP: name mismatch on top
        // of the unknown issuer. Still a successful check.
        let addr = tls_server().await;
        let r = probe("127.0.0.1", addr.ip(), &spec(addr.port(), None, false), T).await;
        assert_eq!(r.outcome, ProbeOutcome::Success, "{r:?}");
        assert_eq!(r.cert_valid, Some(false));
    }

    #[tokio::test]
    async fn get_reads_status_code() {
        let addr = tls_server().await;
        let r = probe("localhost", addr.ip(), &spec(addr.port(), None, true), T).await;
        assert_eq!(r.outcome, ProbeOutcome::Success, "{r:?}");
        assert_eq!(r.http_status, Some(418), "{r:?}");
        assert!(r.detail.unwrap().contains("GET / -> HTTP 418"));
    }

    /// Start a plain TCP server that runs `serve` on every connection.
    async fn tcp_server<F, Fut>(serve: F) -> SocketAddr
    where
        F: Fn(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (s, _) = listener.accept().await.unwrap();
                tokio::spawn(serve(s));
            }
        });
        addr
    }

    #[tokio::test]
    async fn close_during_handshake_is_handshake_reset() {
        // Read the ClientHello, then close normally (FIN).
        let addr = tcp_server(|mut s| async move {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
        })
        .await;
        let r = probe("127.0.0.1", addr.ip(), &spec(addr.port(), None, false), T).await;
        assert_eq!(r.failure, Some(FailureReason::HandshakeReset), "{r:?}");
        let d = r.detail.unwrap();
        assert!(d.contains("connection closed during TLS handshake"), "{d}");
    }

    #[tokio::test]
    async fn rst_during_handshake_is_handshake_reset() {
        // Wait for the ClientHello, then abort the connection with a RST.
        let addr = tcp_server(|mut s| async move {
            let mut buf = [0u8; 1];
            let _ = s.read(&mut buf).await;
            s.set_zero_linger().unwrap();
        })
        .await;
        let r = probe("127.0.0.1", addr.ip(), &spec(addr.port(), None, false), T).await;
        assert_eq!(r.failure, Some(FailureReason::HandshakeReset), "{r:?}");
        let d = r.detail.unwrap();
        assert!(d.contains("connection reset during TLS handshake"), "{d}");
    }

    /// `ResolvesServerCert` that presents certificate A but signs with the key of
    /// certificate B, so the handshake signature cannot match A's public key.
    #[derive(Debug)]
    struct MismatchedResolver(Arc<rustls::sign::CertifiedKey>);

    impl rustls::server::ResolvesServerCert for MismatchedResolver {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    #[tokio::test]
    async fn recording_verifier_still_rejects_a_bad_handshake_signature() {
        let a = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let b = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let key_b = PrivateKeyDer::Pkcs8(b.signing_key.serialize_der().into());
        let signer = rustls::crypto::ring::sign::any_supported_type(&key_b).unwrap();
        let certified = rustls::sign::CertifiedKey::new(vec![a.cert.der().clone()], signer);
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(MismatchedResolver(Arc::new(certified))));
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(tcp).await;
                });
            }
        });

        let r = probe(
            "localhost",
            addr.ip(),
            &spec(addr.port(), Some("localhost"), false),
            T,
        )
        .await;
        assert_eq!(r.failure, Some(FailureReason::HandshakeError), "{r:?}");
        let d = r.detail.unwrap();
        assert!(d.contains("handshake signature did not verify"), "{d}");
    }

    #[tokio::test]
    async fn ca_certificate_as_server_certificate_is_described() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(tcp).await;
                });
            }
        });
        let r = probe(
            "localhost",
            addr.ip(),
            &spec(addr.port(), Some("localhost"), false),
            T,
        )
        .await;
        assert_eq!(r.outcome, ProbeOutcome::Success, "{r:?}");
        assert_eq!(r.cert_valid, Some(false));
        let d = r.detail.unwrap();
        assert!(
            d.contains("self-signed CA certificate used as server"),
            "{d}"
        );
    }

    #[tokio::test]
    async fn get_on_non_http_reply_keeps_the_handshake_success() {
        let addr = tls_server_replying(b"SSH-2.0-not-http\r\n").await;
        let r = probe("localhost", addr.ip(), &spec(addr.port(), None, true), T).await;
        assert_eq!(r.outcome, ProbeOutcome::Success, "{r:?}");
        assert_eq!(r.http_status, None);
        let d = r.detail.unwrap();
        assert!(d.contains("GET / failed: not an HTTP response"), "{d}");
    }

    #[tokio::test]
    async fn get_on_oversized_status_line_keeps_the_handshake_success() {
        let addr = tls_server_replying(&[b'a'; 2000]).await;
        let r = probe("localhost", addr.ip(), &spec(addr.port(), None, true), T).await;
        assert_eq!(r.outcome, ProbeOutcome::Success, "{r:?}");
        assert_eq!(r.http_status, None);
        let d = r.detail.unwrap();
        assert!(d.contains("status line longer than 1024 bytes"), "{d}");
    }

    #[tokio::test]
    async fn silent_server_is_handshake_timeout() {
        let addr = tcp_server(|s| async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            drop(s);
        })
        .await;
        let r = probe(
            "127.0.0.1",
            addr.ip(),
            &spec(addr.port(), None, false),
            Duration::from_millis(300),
        )
        .await;
        assert_eq!(r.failure, Some(FailureReason::HandshakeTimeout), "{r:?}");
        assert!(r.rtt_ms.is_some());
    }

    /// A TLS 1.2 server that sends its whole first flight (including the
    /// certificate) and then goes silent: the client has checked the certificate
    /// but never gets the server's `Finished`. TLS 1.3 cannot be stalled this way
    /// because rustls puts the certificate and `Finished` in one encrypted record,
    /// so the server side drives `rustls::ServerConnection` by hand.
    #[tokio::test]
    async fn handshake_timeout_keeps_the_certificate_verdict() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let key = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key)
        .unwrap();
        let config = Arc::new(config);
        let addr = tcp_server(move |mut s| {
            let config = config.clone();
            async move {
                let mut conn = rustls::ServerConnection::new(config).unwrap();
                let mut buf = [0u8; 2048];
                while !conn.wants_write() {
                    let n = s.read(&mut buf).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    conn.read_tls(&mut &buf[..n]).unwrap();
                    conn.process_new_packets().unwrap();
                }
                let mut flight = Vec::new();
                conn.write_tls(&mut flight).unwrap();
                s.write_all(&flight).await.unwrap();
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        })
        .await;
        let r = probe(
            "localhost",
            addr.ip(),
            &spec(addr.port(), None, false),
            Duration::from_millis(500),
        )
        .await;
        assert_eq!(r.failure, Some(FailureReason::HandshakeTimeout), "{r:?}");
        assert_eq!(r.cert_valid, Some(false), "{r:?}");
        let d = r.detail.unwrap();
        assert!(d.contains("certificate invalid"), "{d}");
    }

    #[tokio::test]
    async fn non_tls_server_is_handshake_error() {
        let addr = tcp_server(|mut s| async move {
            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        })
        .await;
        let r = probe("127.0.0.1", addr.ip(), &spec(addr.port(), None, false), T).await;
        assert_eq!(r.failure, Some(FailureReason::HandshakeError), "{r:?}");
    }
}
