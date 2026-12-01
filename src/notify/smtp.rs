//! SMTP client built on `lettre` (async, tokio, rustls with the ring provider).
//!
//! Three connection modes ([`TlsMode`]):
//!
//! - `implicit`: TLS from the first byte, port 465.
//! - `starttls`: plain connect, then upgrade with `STARTTLS`, port 587. The upgrade is
//!   mandatory: if the server does not offer it, sending fails.
//! - `none`: no encryption. For tests and a trusted LAN relay only.
//!
//! Certificates are checked against the Mozilla roots in `webpki-roots` (the `lettre`
//! feature of the same name), so no system certificate store is needed.
//!
//! Failures are mapped to the short messages the dashboard shows:
//! `SMTP auth failed`, `TLS handshake failed`, `connection timed out`,
//! `connection refused`.

use std::time::Duration;

use lettre::message::{Mailbox, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use super::config::{SmtpConfig, TlsMode};

/// Time allowed for each step of an SMTP conversation (connect, each command).
pub const SMTP_TIMEOUT: Duration = Duration::from_secs(15);
/// Time allowed for the whole send. The per-step timeout alone is not enough: a server
/// that answers slowly but steadily could keep a conversation going for minutes, and
/// the notifier holds a lock while it sends.
pub const SMTP_OVERALL_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SmtpError {
    #[error("SMTP is not configured (host, from or to missing)")]
    NotConfigured,
    #[error("invalid {field} address")]
    Address { field: &'static str },
    #[error("SMTP auth failed ({0})")]
    Auth(String),
    #[error("TLS handshake failed: {0}")]
    Tls(String),
    #[error("connection timed out")]
    Timeout,
    #[error("connection refused")]
    Refused,
    #[error("SMTP error: {0}")]
    Other(String),
}

/// Send one plain-text email using `cfg`. The `enabled` flag is ignored: the caller
/// decides whether the channel should be used (a "Send test" works while disabled).
#[cfg(test)]
pub async fn send_email(cfg: &SmtpConfig, subject: &str, body: &str) -> Result<(), SmtpError> {
    send_email_with_timeout(cfg, subject, body, SMTP_OVERALL_TIMEOUT).await
}

/// Like [`send_email`] with an explicit overall time limit (tests use a short one).
/// When it runs out, the send future is dropped (which closes the connection) and
/// [`SmtpError::Timeout`] is returned.
pub async fn send_email_with_timeout(
    cfg: &SmtpConfig,
    subject: &str,
    body: &str,
    overall: Duration,
) -> Result<(), SmtpError> {
    tokio::time::timeout(overall, send_inner(cfg, subject, body))
        .await
        .unwrap_or(Err(SmtpError::Timeout))
}

async fn send_inner(cfg: &SmtpConfig, subject: &str, body: &str) -> Result<(), SmtpError> {
    if !cfg.is_complete() {
        return Err(SmtpError::NotConfigured);
    }
    let from: Mailbox = cfg
        .from
        .parse()
        .map_err(|_| SmtpError::Address { field: "from" })?;
    let to: Mailbox = cfg
        .to
        .parse()
        .map_err(|_| SmtpError::Address { field: "to" })?;
    // Subjects must be a single line.
    let subject = subject.replace(['\r', '\n'], " ");
    let message = Message::builder()
        .from(from)
        .to(to)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body.to_owned())
        .map_err(|e| SmtpError::Other(e.to_string()))?;

    let mailer = transport(cfg)?;
    mailer
        .send(message)
        .await
        .map(|_| ())
        .map_err(|e| classify(&e, cfg.tls))
}

fn transport(cfg: &SmtpConfig) -> Result<AsyncSmtpTransport<Tokio1Executor>, SmtpError> {
    let builder = match cfg.tls {
        TlsMode::Implicit => AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.host),
        TlsMode::StartTls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.host),
        TlsMode::None => Ok(AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(
            &cfg.host,
        )),
    }
    .map_err(|e| SmtpError::Tls(e.to_string()))?;
    let mut builder = builder.port(cfg.port).timeout(Some(SMTP_TIMEOUT));
    if !cfg.username.is_empty() {
        let password = cfg
            .password
            .as_ref()
            .map(|p| p.expose().clone())
            .unwrap_or_default();
        builder = builder.credentials(Credentials::new(cfg.username.clone(), password));
    }
    Ok(builder.build())
}

/// Turn a lettre error into one of our short messages.
fn classify(e: &lettre::transport::smtp::Error, mode: TlsMode) -> SmtpError {
    if e.is_timeout() {
        return SmtpError::Timeout;
    }
    if e.is_tls() {
        return SmtpError::Tls(root_cause(e));
    }
    // Authentication rejected: 530 (auth required), 534, 535 (bad credentials), 538.
    if let Some(code) = e.status() {
        let code: u16 = code.into();
        if matches!(code, 530 | 534 | 535 | 538) {
            return SmtpError::Auth(format!("server replied {code}"));
        }
    }
    let cause = root_cause(e);
    if has_io_kind(e, std::io::ErrorKind::ConnectionRefused) {
        return SmtpError::Refused;
    }
    if has_io_kind(e, std::io::ErrorKind::TimedOut) {
        return SmtpError::Timeout;
    }
    // Handshake problems surface as plain I/O errors with rustls' wording, for example
    // `received corrupt message of type InvalidContentType` when the server answers a
    // TLS hello in clear text, or a certificate error.
    let lower = cause.to_ascii_lowercase();
    let tls_words = [
        "tls",
        "certificate",
        "corrupt message",
        "handshake",
        "alert",
    ];
    let closed_early = mode != TlsMode::None
        && (lower.contains("close_notify") || lower.contains("unexpected eof"));
    if tls_words.iter().any(|w| lower.contains(w)) || closed_early {
        return SmtpError::Tls(cause);
    }
    SmtpError::Other(cause)
}

/// The innermost error message (the most specific one).
fn root_cause(e: &(dyn std::error::Error + 'static)) -> String {
    let mut last = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        last = s.to_string();
        source = s.source();
    }
    last
}

fn has_io_kind(e: &(dyn std::error::Error + 'static), kind: std::io::ErrorKind) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = current {
        if let Some(io) = err.downcast_ref::<std::io::Error>()
            && io.kind() == kind
        {
            return true;
        }
        current = err.source();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Secret;
    use crate::notify::test_support::{Behavior, FakeSmtp};

    pub(crate) fn cfg_for(port: u16) -> SmtpConfig {
        SmtpConfig {
            enabled: true,
            host: "127.0.0.1".into(),
            port,
            tls: TlsMode::None,
            username: "user".into(),
            password: Some(Secret::new("pw-secret".into())),
            from: "pingwin@example.org".into(),
            to: "owner@example.org".into(),
        }
    }

    #[tokio::test]
    async fn delivers_a_message() {
        let server = FakeSmtp::start(Behavior::Accept).await;
        send_email(
            &cfg_for(server.port()),
            "Subject line",
            "Body text\nsecond line",
        )
        .await
        .unwrap();
        let mails = server.messages();
        assert_eq!(mails.len(), 1);
        assert!(mails[0].contains("Subject: Subject line"), "{}", mails[0]);
        assert!(mails[0].contains("Body text"));
        assert!(mails[0].contains("owner@example.org"));
        assert_eq!(server.auth_attempts(), 1);
    }

    #[tokio::test]
    async fn bad_credentials_are_reported_as_auth_failure() {
        let server = FakeSmtp::start(Behavior::RejectAuth).await;
        let err = send_email(&cfg_for(server.port()), "s", "b")
            .await
            .unwrap_err();
        assert!(matches!(err, SmtpError::Auth(_)), "{err:?}");
        assert!(err.to_string().starts_with("SMTP auth failed"));
        assert!(!err.to_string().contains("pw-secret"));
        assert!(server.messages().is_empty());
    }

    #[tokio::test]
    async fn refused_connection() {
        // Bind and drop to get a port nobody listens on.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let err = send_email(&cfg_for(port), "s", "b").await.unwrap_err();
        assert_eq!(err, SmtpError::Refused);
        assert_eq!(err.to_string(), "connection refused");
    }

    #[tokio::test]
    async fn dropped_connection_is_an_error() {
        let server = FakeSmtp::start(Behavior::DropConnection).await;
        let err = send_email(&cfg_for(server.port()), "s", "b")
            .await
            .unwrap_err();
        assert!(
            matches!(err, SmtpError::Other(_) | SmtpError::Timeout),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn tls_handshake_failure_against_a_plain_server() {
        // Implicit TLS against a server that speaks plain SMTP: the handshake fails.
        let server = FakeSmtp::start(Behavior::Accept).await;
        let mut cfg = cfg_for(server.port());
        cfg.tls = TlsMode::Implicit;
        let err = send_email(&cfg, "s", "b").await.unwrap_err();
        assert!(matches!(err, SmtpError::Tls(_)), "{err:?}");
        assert!(err.to_string().starts_with("TLS handshake failed"));
    }

    /// A real TLS handshake (rustls + ring) against a server with a self-signed
    /// certificate: the certificate is not trusted, so sending fails with a TLS error.
    /// This also proves the TLS stack works without any system certificate store.
    #[tokio::test]
    async fn untrusted_certificate_is_a_tls_error() {
        use std::sync::Arc;
        use tokio_rustls::TlsAcceptor;
        use tokio_rustls::rustls::pki_types::PrivateKeyDer;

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
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(tcp).await;
                });
            }
        });

        let mut cfg = cfg_for(port);
        cfg.host = "localhost".into();
        cfg.tls = TlsMode::Implicit;
        let err = send_email(&cfg, "s", "b").await.unwrap_err();
        assert!(matches!(err, SmtpError::Tls(_)), "{err:?}");
        assert!(err.to_string().starts_with("TLS handshake failed"));
    }

    /// The overall limit turns a stalled server into `Timeout` (the per-step limit is
    /// 15 s, far longer than this test waits).
    #[tokio::test]
    async fn overall_timeout_stops_a_stalling_server() {
        let server = FakeSmtp::start(Behavior::Silent).await;
        let started = std::time::Instant::now();
        let err = send_email_with_timeout(
            &cfg_for(server.port()),
            "s",
            "b",
            Duration::from_millis(300),
        )
        .await
        .unwrap_err();
        assert_eq!(err, SmtpError::Timeout);
        assert_eq!(err.to_string(), "connection timed out");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// STARTTLS is mandatory: a server that does not offer it is never sent
    /// credentials or mail in clear text.
    #[tokio::test]
    async fn starttls_without_server_support_fails_before_authenticating() {
        let server = FakeSmtp::start(Behavior::Accept).await;
        let mut cfg = cfg_for(server.port());
        cfg.tls = TlsMode::StartTls;
        let err = send_email(&cfg, "s", "b").await.unwrap_err();
        assert!(matches!(err, SmtpError::Tls(_)), "{err:?}");
        assert_eq!(server.auth_attempts(), 0);
        assert!(server.messages().is_empty());
    }

    #[tokio::test]
    async fn incomplete_or_invalid_config() {
        let mut cfg = cfg_for(25);
        cfg.host.clear();
        assert_eq!(
            send_email(&cfg, "s", "b").await.unwrap_err(),
            SmtpError::NotConfigured
        );
        let mut cfg = cfg_for(25);
        cfg.to = "nonsense".into();
        assert_eq!(
            send_email(&cfg, "s", "b").await.unwrap_err(),
            SmtpError::Address { field: "to" }
        );
    }
}
