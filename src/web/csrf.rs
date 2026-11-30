//! CSRF protection for state-changing (POST) requests.
//!
//! # The attack
//!
//! Browsers attach cookies automatically. A malicious page could make your
//! browser send `POST /logout` (or later "delete target") to pingwin, and the
//! session cookie would ride along. CSRF protection makes the request prove it
//! was produced by one of *our* pages.
//!
//! # Two layers
//!
//! 1. `SameSite=Strict` on the cookies: the browser does not send them on
//!    cross-site requests at all.
//! 2. A per-session token (belt and braces, and it covers browsers or setups
//!    where SameSite is weaker). The token lives inside the signed session
//!    cookie, which JavaScript cannot read (`HttpOnly`), and the server also
//!    writes it into our own pages (hidden form field `csrf_token`, and a
//!    `<meta>` tag that `pingwin.js` copies into the `X-CSRF-Token` header of
//!    every htmx request). A foreign page cannot read our pages (same-origin
//!    policy), so it cannot learn the token and cannot forge a matching request.
//!
//! The token is compared in constant time, like the cookie signature.
//!
//! # Login (no session yet)
//!
//! `POST /login` uses *double submit*: `GET /login` sets a signed cookie
//! containing a random token and puts the same token in a hidden field. The
//! POST must carry both and they must match (see `auth.rs`). Signing the cookie
//! prevents an attacker from planting their own cookie/field pair.

use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{Method, header};
use subtle::ConstantTimeEq;

/// Header htmx sends (set up by `assets/pingwin.js`).
pub const HEADER: &str = "x-csrf-token";
/// Hidden form field name.
pub const FIELD: &str = "csrf_token";
/// Largest form body the CSRF check will buffer.
const MAX_FORM_BYTES: usize = 64 * 1024;

/// Constant-time equality of two tokens. Empty never matches.
pub fn tokens_match(expected: &str, given: &str) -> bool {
    !expected.is_empty() && bool::from(expected.as_bytes().ct_eq(given.as_bytes()))
}

/// Methods that never change state and need no token.
pub fn is_safe(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Check the request's token against `expected`. On success the request is
/// returned (its body was read to find the form field, so it is rebuilt).
pub async fn verify(req: Request, expected: &str) -> Result<Request, ()> {
    let (parts, body) = req.into_parts();

    // Header first: htmx requests carry it, no need to read the body.
    if let Some(given) = parts.headers.get(HEADER).and_then(|v| v.to_str().ok()) {
        return if tokens_match(expected, given) {
            Ok(Request::from_parts(parts, body))
        } else {
            Err(())
        };
    }

    let is_form = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"));
    if !is_form {
        return Err(());
    }
    let bytes = to_bytes(body, MAX_FORM_BYTES).await.map_err(|_| ())?;
    let fields: Vec<(String, String)> = serde_urlencoded::from_bytes(&bytes).map_err(|_| ())?;
    let ok = fields
        .iter()
        .find(|(k, _)| k == FIELD)
        .is_some_and(|(_, v)| tokens_match(expected, v));
    if ok {
        Ok(Request::from_parts(parts, Body::from(bytes)))
    } else {
        Err(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching() {
        assert!(tokens_match("abc", "abc"));
        assert!(!tokens_match("abc", "abd"));
        assert!(!tokens_match("abc", "ab"));
        assert!(!tokens_match("", ""));
    }
}
