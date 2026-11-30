//! Helper subcommands that do not need the full configuration:
//! `hash-password`, `gen-key` and `healthcheck`.

use std::io::{BufRead, IsTerminal};
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, bail};
use argon2::Argon2;
use argon2::password_hash::PasswordHasher;
use base64::prelude::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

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

/// `pingwin healthcheck`: `GET /healthz` on the local server; Ok only on HTTP 200.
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
    let request = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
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

fn parse_status_line(line: &str) -> Option<u16> {
    let mut parts = line.split_whitespace();
    if !parts.next()?.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse().ok()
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
    fn status_line_parsing() {
        assert_eq!(parse_status_line("HTTP/1.1 200 OK\r\n"), Some(200));
        assert_eq!(
            parse_status_line("HTTP/1.0 503 Service Unavailable"),
            Some(503)
        );
        assert_eq!(parse_status_line("SSH-2.0-OpenSSH"), None);
        assert_eq!(parse_status_line(""), None);
    }

    #[tokio::test]
    async fn healthcheck_against_real_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, crate::web::router()).await.unwrap();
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
