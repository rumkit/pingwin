//! Encryption of secrets at rest (bot token, SMTP password).
//!
//! # Why encrypt at all?
//!
//! The database file lives in a Docker volume and ends up in backups, in `pingwin dump`
//! exports and in the `.bak-vN` copies made before migrations. Whoever gets a copy of
//! the file should not automatically get the Telegram bot token or the mail password.
//! The key lives in a separate key file (`PINGWIN_KEY_FILE`, see `keyfile.rs`), never in
//! the database, so the database file alone is useless for reading secrets.
//!
//! # Scheme
//!
//! - Cipher: XChaCha20-Poly1305 (an AEAD: it encrypts *and* authenticates, so a wrong
//!   key or a modified value is detected instead of producing garbage).
//! - Key: the 32 bytes from the key file.
//! - Nonce: 24 random bytes per value, from the OS random number generator. XChaCha's
//!   nonce is long enough that random nonces never realistically collide, so there is
//!   no counter to store or get wrong.
//! - Stored form: `v1:` followed by `base64(nonce || ciphertext_with_tag)`, one string
//!   in the settings table. The `v1:` prefix names the format, so the cipher, the key
//!   or the layout can be changed later (`v2:`) while old values stay readable.
//! - Associated data: the settings key the value is stored under (for example
//!   `notify.smtp.password`). It is not stored in the value but is authenticated, so
//!   copying the encrypted bot token into the SMTP password row makes decryption fail
//!   instead of silently working.
//!
//! Decrypted values are returned as [`Secret<String>`] so they print as `[redacted]`.

use base64::prelude::*;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};

use crate::config::Secret;

/// Prefix of every stored value: the format version.
const PREFIX: &str = "v1:";

/// Length of the XChaCha20 nonce in bytes.
const NONCE_LEN: usize = 24;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("the OS random number generator failed")]
    Random,
    #[error("encryption failed")]
    Encrypt,
    #[error("stored secret is not valid base64 or is too short")]
    Malformed,
    /// The value has no `v1:` prefix (or a prefix this version does not know).
    #[error("stored secret has an unknown format (expected the `v1:` prefix)")]
    UnknownFormat,
    /// Wrong key, a value that was modified, or a value stored under another name.
    /// The cipher cannot tell these apart, and neither can we.
    #[error(
        "cannot decrypt the stored secret: the encryption key does not match the key it \
         was encrypted with (or the stored value is damaged). Restore the original key file, \
         or run `pingwin reset-secrets` and enter the secrets again"
    )]
    WrongKey,
    #[error("decrypted secret is not valid UTF-8")]
    NotUtf8,
}

/// Encrypt `plaintext` for storage under the settings key `name`.
pub fn encrypt(key: &Secret<[u8; 32]>, name: &str, plaintext: &str) -> Result<String, CryptoError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| CryptoError::Random)?;
    encrypt_with_nonce(key, name, plaintext, nonce)
}

fn encrypt_with_nonce(
    key: &Secret<[u8; 32]>,
    name: &str,
    plaintext: &str,
    nonce: [u8; NONCE_LEN],
) -> Result<String, CryptoError> {
    let cipher = XChaCha20Poly1305::new(&(*key.expose()).into());
    let ciphertext = cipher
        .encrypt(
            &nonce.into(),
            Payload {
                msg: plaintext.as_bytes(),
                aad: name.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::Encrypt)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(format!("{PREFIX}{}", BASE64_STANDARD.encode(out)))
}

/// Decrypt a value produced by [`encrypt`] under the same `name`.
pub fn decrypt(
    key: &Secret<[u8; 32]>,
    name: &str,
    stored: &str,
) -> Result<Secret<String>, CryptoError> {
    let encoded = stored
        .trim()
        .strip_prefix(PREFIX)
        .ok_or(CryptoError::UnknownFormat)?;
    let raw = BASE64_STANDARD
        .decode(encoded)
        .map_err(|_| CryptoError::Malformed)?;
    // A valid value has at least the nonce and the 16-byte authentication tag.
    if raw.len() < NONCE_LEN + 16 {
        return Err(CryptoError::Malformed);
    }
    let (nonce, ciphertext) = raw.split_at(NONCE_LEN);
    let mut nonce_arr = [0u8; NONCE_LEN];
    nonce_arr.copy_from_slice(nonce);

    let cipher = XChaCha20Poly1305::new(&(*key.expose()).into());
    let plaintext = cipher
        .decrypt(
            &nonce_arr.into(),
            Payload {
                msg: ciphertext,
                aad: name.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::WrongKey)?;
    String::from_utf8(plaintext)
        .map(Secret::new)
        .map_err(|_| CryptoError::NotUtf8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> Secret<[u8; 32]> {
        Secret::new([byte; 32])
    }

    #[test]
    fn round_trip() {
        let stored = encrypt(&key(1), "notify.smtp.password", "hunter2 äöü").unwrap();
        let back = decrypt(&key(1), "notify.smtp.password", &stored).unwrap();
        assert_eq!(back.expose(), "hunter2 äöü");
        // The stored form never contains the plaintext.
        assert!(!stored.contains("hunter2"));
        assert!(stored.starts_with("v1:"));
    }

    #[test]
    fn nonce_is_random_per_value() {
        let a = encrypt(&key(1), "n", "same").unwrap();
        let b = encrypt(&key(1), "n", "same").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn empty_string_round_trips() {
        let stored = encrypt(&key(1), "n", "").unwrap();
        assert_eq!(decrypt(&key(1), "n", &stored).unwrap().expose(), "");
    }

    #[test]
    fn wrong_key_is_a_clear_error() {
        let stored = encrypt(&key(1), "n", "secret").unwrap();
        let err = decrypt(&key(2), "n", &stored).unwrap_err();
        assert!(matches!(err, CryptoError::WrongKey));
        assert!(err.to_string().contains("encryption key"));
    }

    #[test]
    fn value_is_bound_to_its_name() {
        let stored = encrypt(&key(1), "notify.telegram.bot_token", "secret").unwrap();
        let err = decrypt(&key(1), "notify.smtp.password", &stored).unwrap_err();
        assert!(matches!(err, CryptoError::WrongKey));
    }

    #[test]
    fn tampering_and_garbage_are_detected() {
        let stored = encrypt(&key(1), "n", "secret").unwrap();
        let mut raw = BASE64_STANDARD
            .decode(stored.strip_prefix("v1:").unwrap())
            .unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        let tampered = format!("v1:{}", BASE64_STANDARD.encode(raw));
        assert!(matches!(
            decrypt(&key(1), "n", &tampered),
            Err(CryptoError::WrongKey)
        ));
        assert!(matches!(
            decrypt(&key(1), "n", "v1:not base64!!"),
            Err(CryptoError::Malformed)
        ));
        assert!(matches!(
            decrypt(&key(1), "n", "v1:AAAA"),
            Err(CryptoError::Malformed)
        ));
        // No prefix (or another version): refused, not guessed at.
        let bare = stored.strip_prefix("v1:").unwrap();
        assert!(matches!(
            decrypt(&key(1), "n", bare),
            Err(CryptoError::UnknownFormat)
        ));
        assert!(matches!(
            decrypt(&key(1), "n", &format!("v2:{bare}")),
            Err(CryptoError::UnknownFormat)
        ));
    }

    #[test]
    fn debug_output_is_redacted() {
        let stored = encrypt(&key(1), "n", "topsecret").unwrap();
        let s = decrypt(&key(1), "n", &stored).unwrap();
        assert!(!format!("{s:?} {s}").contains("topsecret"));
    }
}
