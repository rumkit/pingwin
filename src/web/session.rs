//! Stateless signed cookies: the session cookie and the pre-login CSRF cookie.
//!
//! # How a signed cookie works
//!
//! The server keeps no list of sessions. Instead the cookie itself carries the
//! facts (here: the expiry time and a CSRF token) plus a *tag*: an HMAC-SHA256
//! of those facts, computed with the session secret stored in the database. The cookie
//! value is `<payload>.<tag>`, both base64url.
//!
//! The browser can read and resend the cookie but cannot change the payload
//! without invalidating the tag, because it does not know the secret. On every
//! request we recompute the tag and compare.
//!
//! # Why a constant-time comparison
//!
//! A normal `==` on byte strings stops at the first differing byte. An attacker
//! who can time responses precisely could then guess a tag one byte at a time.
//! [`Mac::verify_slice`] compares every byte regardless, so the time taken does
//! not depend on how much of the guess was right.
//!
//! # Limits
//!
//! Stateless means a session cannot be revoked server-side: logout only asks the
//! browser to delete its cookie. Rotating the secret invalidates every cookie.

use base64::prelude::*;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Name of the session cookie.
pub const SESSION_COOKIE: &str = "pingwin_session";
/// Name of the pre-login (double-submit) CSRF cookie.
pub const LOGIN_COOKIE: &str = "pingwin_login";

/// Payload prefixes. They make a cookie of one kind useless as the other kind
/// even though both are signed with the same key.
const SESSION_TAG: &str = "s1";
const LOGIN_TAG: &str = "l1";

/// A valid, unexpired session.
#[derive(Debug, Clone)]
pub struct Session {
    /// Unix seconds after which the session is invalid.
    pub expires_at: u64,
    /// Per-session CSRF token: must accompany every POST.
    pub csrf_token: String,
}

/// 32 random bytes from the OS RNG, base64url (43 characters).
pub fn random_token() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(BASE64_URL_SAFE_NO_PAD.encode(bytes))
}

fn mac_for(secret: &[u8]) -> Option<HmacSha256> {
    // HMAC accepts keys of any length, so this only fails in theory.
    HmacSha256::new_from_slice(secret).ok()
}

/// `<base64url(payload)>.<base64url(tag)>`
fn seal(secret: &[u8], payload: &str) -> Option<String> {
    let mut mac = mac_for(secret)?;
    mac.update(payload.as_bytes());
    let tag = mac.finalize().into_bytes();
    Some(format!(
        "{}.{}",
        BASE64_URL_SAFE_NO_PAD.encode(payload),
        BASE64_URL_SAFE_NO_PAD.encode(tag)
    ))
}

/// Check the tag (in constant time) and return the payload.
fn open(secret: &[u8], value: &str) -> Option<String> {
    let (payload_b64, tag_b64) = value.split_once('.')?;
    let payload = BASE64_URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let tag = BASE64_URL_SAFE_NO_PAD.decode(tag_b64).ok()?;
    let mut mac = mac_for(secret)?;
    mac.update(&payload);
    mac.verify_slice(&tag).ok()?;
    String::from_utf8(payload).ok()
}

/// Create a session cookie value valid until `now + lifetime_secs`.
pub fn issue_session(secret: &[u8], now: u64, lifetime_secs: u64) -> Option<(Session, String)> {
    let session = Session {
        expires_at: now.saturating_add(lifetime_secs),
        csrf_token: random_token().ok()?,
    };
    let value = seal(
        secret,
        &format!(
            "{SESSION_TAG}.{}.{}",
            session.expires_at, session.csrf_token
        ),
    )?;
    Some((session, value))
}

/// Validate a session cookie value; `None` if tampered, malformed or expired.
pub fn read_session(secret: &[u8], value: &str, now: u64) -> Option<Session> {
    let payload = open(secret, value)?;
    let mut parts = payload.splitn(3, '.');
    if parts.next()? != SESSION_TAG {
        return None;
    }
    let expires_at: u64 = parts.next()?.parse().ok()?;
    let csrf_token = parts.next()?.to_string();
    if expires_at <= now {
        return None;
    }
    Some(Session {
        expires_at,
        csrf_token,
    })
}

/// Create the pre-login CSRF token and the signed cookie value that carries it.
pub fn issue_login_token(secret: &[u8]) -> Option<(String, String)> {
    let token = random_token().ok()?;
    let value = seal(secret, &format!("{LOGIN_TAG}.{token}"))?;
    Some((token, value))
}

/// The token inside a valid pre-login cookie value.
pub fn read_login_token(secret: &[u8], value: &str) -> Option<String> {
    let payload = open(secret, value)?;
    let (tag, token) = payload.split_once('.')?;
    (tag == LOGIN_TAG).then(|| token.to_string())
}

/// Every value of cookie `name` in the request's `Cookie` headers.
///
/// There can be several: a page on a sibling subdomain (or a more specific
/// `Path`) can set a cookie with the same name ("cookie tossing"), and the
/// browser then sends both. Callers must therefore try each value and accept
/// the first one that verifies, rather than trusting whichever comes first.
pub fn cookie_values<'a>(
    headers: &'a axum::http::HeaderMap,
    name: &'a str,
) -> impl Iterator<Item = &'a str> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|h| h.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(move |(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// The first valid session among the request's session cookies.
pub fn find_session(headers: &axum::http::HeaderMap, secret: &[u8], now: u64) -> Option<Session> {
    cookie_values(headers, SESSION_COOKIE).find_map(|v| read_session(secret, v, now))
}

/// A `Set-Cookie` header value with the flags every pingwin cookie has:
/// `HttpOnly` (no JavaScript access), `SameSite=Strict` (never sent on
/// cross-site requests), `Path=/`, and `Secure` when configured.
/// `max_age_secs == 0` deletes the cookie.
pub fn set_cookie(name: &str, value: &str, max_age_secs: u64, secure: bool) -> String {
    let mut c =
        format!("{name}={value}; Max-Age={max_age_secs}; Path=/; HttpOnly; SameSite=Strict");
    if secure {
        c.push_str("; Secure");
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    #[test]
    fn session_round_trip() {
        let (s, v) = issue_session(SECRET, 1000, 60).unwrap();
        let r = read_session(SECRET, &v, 1059).unwrap();
        assert_eq!(r.csrf_token, s.csrf_token);
        assert_eq!(r.expires_at, 1060);
    }

    #[test]
    fn expired_wrong_key_and_tampered_are_rejected() {
        let (_, v) = issue_session(SECRET, 1000, 60).unwrap();
        assert!(read_session(SECRET, &v, 1060).is_none());
        assert!(read_session(b"another-secret-another-secret-xx", &v, 1000).is_none());
        let mut bad = v.clone();
        bad.insert(0, 'A');
        assert!(read_session(SECRET, &bad, 1000).is_none());
        assert!(read_session(SECRET, "", 1000).is_none());
        assert!(read_session(SECRET, "garbage", 1000).is_none());
        assert!(read_session(SECRET, "a.b", 1000).is_none());
    }

    #[test]
    fn kinds_are_not_interchangeable() {
        let (_, login) = issue_login_token(SECRET).unwrap();
        assert!(read_session(SECRET, &login, 0).is_none());
        let (_, sess) = issue_session(SECRET, 0, 60).unwrap();
        assert!(read_login_token(SECRET, &sess).is_none());
    }

    #[test]
    fn login_token_round_trip() {
        let (t, v) = issue_login_token(SECRET).unwrap();
        assert_eq!(read_login_token(SECRET, &v).unwrap(), t);
    }

    #[test]
    fn cookie_parsing() {
        let mut h = axum::http::HeaderMap::new();
        h.insert("cookie", "a=1; pingwin_session=xyz; b=2".parse().unwrap());
        let found: Vec<_> = cookie_values(&h, "pingwin_session").collect();
        assert_eq!(found, ["xyz"]);
        assert_eq!(cookie_values(&h, "missing").count(), 0);
    }

    #[test]
    fn duplicate_cookies_are_all_tried() {
        let (s, good) = issue_session(SECRET, 0, 60).unwrap();
        let mut h = axum::http::HeaderMap::new();
        // Junk first (as a tossed cookie would be), the real one last, spread
        // over two headers.
        h.append("cookie", "pingwin_session=junk; a=1".parse().unwrap());
        h.append(
            "cookie",
            format!("pingwin_session=also.bad; pingwin_session={good}")
                .parse()
                .unwrap(),
        );
        assert_eq!(cookie_values(&h, SESSION_COOKIE).count(), 3);
        let found = find_session(&h, SECRET, 1).unwrap();
        assert_eq!(found.csrf_token, s.csrf_token);
        // Only junk: nothing verifies.
        let mut bad = axum::http::HeaderMap::new();
        bad.append("cookie", "pingwin_session=junk".parse().unwrap());
        assert!(find_session(&bad, SECRET, 1).is_none());
    }
}
