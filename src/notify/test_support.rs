//! Test helpers shared by the notify tests: a tiny in-process SMTP server.
//!
//! It speaks just enough plain SMTP (no TLS, so use `TlsMode::None`) to receive a
//! message from `lettre`, records every message, and can be told to reject
//! authentication, drop connections or stay silent. The behaviour can be changed
//! while the server runs, to simulate an outage that ends.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behavior {
    /// Accept everything.
    Accept,
    /// Answer `AUTH` with `535 authentication failed`.
    RejectAuth,
    /// Accept the TCP connection and close it at once.
    DropConnection,
    /// Accept the TCP connection and never say anything.
    Silent,
}

#[derive(Default)]
struct Inner {
    messages: Vec<String>,
    auth_attempts: usize,
    connections: usize,
}

pub struct FakeSmtp {
    port: u16,
    behavior: Arc<Mutex<Behavior>>,
    inner: Arc<Mutex<Inner>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeSmtp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeSmtp {
    pub async fn start(behavior: Behavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let behavior = Arc::new(Mutex::new(behavior));
        let inner = Arc::new(Mutex::new(Inner::default()));
        let (b, i) = (Arc::clone(&behavior), Arc::clone(&inner));
        let task = tokio::spawn(async move {
            let mut silent = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                i.lock().unwrap().connections += 1;
                let mode = *b.lock().unwrap();
                match mode {
                    Behavior::DropConnection => drop(stream),
                    Behavior::Silent => silent.push(stream),
                    _ => {
                        let i = Arc::clone(&i);
                        tokio::spawn(async move {
                            let _ = serve_connection(stream, mode, i).await;
                        });
                    }
                }
            }
        });
        Self {
            port,
            behavior,
            inner,
            task,
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn set_behavior(&self, behavior: Behavior) {
        *self.behavior.lock().unwrap() = behavior;
    }

    /// Full text (headers and body) of every message received.
    pub fn messages(&self) -> Vec<String> {
        self.inner.lock().unwrap().messages.clone()
    }

    pub fn auth_attempts(&self) -> usize {
        self.inner.lock().unwrap().auth_attempts
    }

    pub fn connections(&self) -> usize {
        self.inner.lock().unwrap().connections
    }
}

async fn serve_connection(
    stream: TcpStream,
    mode: Behavior,
    inner: Arc<Mutex<Inner>>,
) -> std::io::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    write.write_all(b"220 fake ESMTP ready\r\n").await?;
    while let Some(line) = lines.next_line().await? {
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            write.write_all(b"250-fake\r\n250 AUTH PLAIN\r\n").await?;
        } else if upper.starts_with("AUTH") {
            inner.lock().unwrap().auth_attempts += 1;
            if mode == Behavior::RejectAuth {
                write
                    .write_all(b"535 5.7.8 authentication failed\r\n")
                    .await?;
            } else {
                if upper.trim() == "AUTH PLAIN" {
                    write.write_all(b"334 \r\n").await?;
                    lines.next_line().await?;
                }
                write.write_all(b"235 2.7.0 ok\r\n").await?;
            }
        } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
            write.write_all(b"250 ok\r\n").await?;
        } else if upper.starts_with("DATA") {
            write.write_all(b"354 go ahead\r\n").await?;
            let mut data = String::new();
            while let Some(l) = lines.next_line().await? {
                if l == "." {
                    break;
                }
                data.push_str(&l);
                data.push('\n');
            }
            inner.lock().unwrap().messages.push(data);
            write.write_all(b"250 queued\r\n").await?;
        } else if upper.starts_with("QUIT") {
            write.write_all(b"221 bye\r\n").await?;
            break;
        } else {
            write.write_all(b"250 ok\r\n").await?;
        }
    }
    Ok(())
}
