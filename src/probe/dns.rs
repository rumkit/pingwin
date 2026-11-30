//! Host name resolution.
//!
//! `tokio::net::lookup_host` calls the C library's `getaddrinfo` on a blocking
//! thread. In the static musl build that is musl's own resolver, which reads the
//! `/etc/resolv.conf` Docker puts into the container, so names resolve even in a
//! `FROM scratch` image.

use std::net::IpAddr;
use std::time::Duration;

/// Turn `host` into one IP address.
///
/// IP literals (`192.0.2.1`, `2001:db8::1`, `[2001:db8::1]`) are used as they are,
/// without a lookup. For a name, the first address returned by the system resolver
/// is used; `getaddrinfo` already sorts the list by preference (RFC 6724), so this
/// is the same address other tools on the host would try first. The error is a
/// readable message for the `resolve_failed` detail.
pub async fn resolve(host: &str, timeout: Duration) -> Result<IpAddr, String> {
    let host = strip_brackets(host.trim());
    if host.is_empty() {
        return Err("empty host name".into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    // Port 0 is a placeholder: `lookup_host` wants a socket address, we only need the IP.
    match tokio::time::timeout(timeout, tokio::net::lookup_host((host, 0))).await {
        Err(_) => Err(format!(
            "cannot resolve {host}: no answer within {timeout:?}"
        )),
        Ok(Err(e)) => Err(format!("cannot resolve {host}: {e}")),
        Ok(Ok(mut addrs)) => addrs
            .next()
            .map(|a| a.ip())
            .ok_or_else(|| format!("cannot resolve {host}: no addresses")),
    }
}

/// `[2001:db8::1]` → `2001:db8::1`; anything else is returned unchanged.
pub fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn ip_literals_need_no_lookup() {
        assert_eq!(
            resolve("192.0.2.7", T).await.unwrap(),
            "192.0.2.7".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            resolve("2001:db8::1", T).await.unwrap(),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            resolve(" [::1] ", T).await.unwrap(),
            "::1".parse::<IpAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn localhost_resolves_to_loopback() {
        assert!(resolve("localhost", T).await.unwrap().is_loopback());
    }

    #[tokio::test]
    async fn unknown_name_fails_with_message() {
        // `.invalid` is reserved and never resolves (RFC 2606).
        let err = resolve("no-such-host.invalid", T).await.unwrap_err();
        assert!(err.contains("no-such-host.invalid"), "{err}");
        assert!(resolve("", T).await.is_err());
    }
}
