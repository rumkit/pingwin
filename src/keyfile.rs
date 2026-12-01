//! The encryption key file: where the key for stored secrets (bot token, SMTP password,
//! proxy URL) comes from.
//!
//! # Why a file and not an environment variable
//!
//! The key must not sit next to the database it protects. With a separate key file
//! (the compose example mounts it from its own `/keys` volume) a backup of the data
//! volume contains the encrypted values but not the key.
//!
//! # Format
//!
//! One line of standard base64 text that decodes to exactly 32 bytes, plus a newline.
//! Text rather than raw bytes, so it can be copied, printed or restored by hand.
//! Surrounding whitespace is ignored when reading.
//!
//! # What happens at startup ([`load_or_create`])
//!
//! | key file | encrypted values in the database | result |
//! |---|---|---|
//! | exists | none | use it |
//! | exists | all decrypt with it | use it |
//! | exists | some do not decrypt | **refuse to start** ([`KeyError::Mismatch`]) |
//! | missing | none | generate a new key, write the file (mode 0600), use it |
//! | missing | some | **refuse to start** ([`KeyError::Missing`]) |
//!
//! A missing key is only ever generated when nothing in the database depends on it.
//! Silently generating a new one next to existing secrets would turn "lost the key
//! file" into "channels quietly stopped working". Both refusals name the two ways out:
//! restore the original file, or `pingwin reset-secrets` and enter the secrets again.

use std::path::{Path, PathBuf};

use base64::prelude::*;

use crate::config::Secret;
use crate::crypto;
use crate::notify::config::stored_secrets;
use crate::store::{Store, StoreError};

/// The two ways out, shared by both refusal messages.
const FIXES: &str = "Either restore the original key file and start again, or run \
     `pingwin reset-secrets` (in docker compose: `docker compose run --rm pingwin reset-secrets`) \
     and enter the Telegram token, SMTP password and proxy URL again";

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error(
        "the database holds encrypted secrets but the key file {} does not exist. {FIXES}",
        .path.display()
    )]
    Missing { path: PathBuf },
    #[error(
        "the key file {} does not match the key the stored secrets were encrypted with \
         (or a stored value is damaged). {FIXES}",
        .path.display()
    )]
    Mismatch { path: PathBuf },
    #[error(
        "the key file {} is not valid: {reason}. If the database holds no notification          secrets, deleting the file is safe and a new key is created at the next start",
        .path.display()
    )]
    Invalid { path: PathBuf, reason: String },
    /// Only for commands that must not create keys (everything except `serve`).
    #[error(
        "the encryption key file {} does not exist; start `pingwin serve` once (with the          same volumes and PINGWIN_KEY_FILE) to create it",
        .path.display()
    )]
    NotCreated { path: PathBuf },
    #[error("cannot access the key file {}: {source}", .path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("the OS random number generator failed: {0}")]
    Random(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Find the encryption key as described in the module docs, creating the key file if
/// that is safe. Logs (never the key itself) when a new key was created.
pub async fn load_or_create(store: &Store, path: &Path) -> Result<Secret<[u8; 32]>, KeyError> {
    resolve(store, path, true).await
}

/// Like [`load_or_create`] but never creates a key: a missing file (with no secrets in
/// the database) is [`KeyError::NotCreated`]. Used by the CLI commands, so a run
/// without the right volumes cannot create a key in a throwaway container layer and
/// encrypt secrets with it. Only `serve` creates keys.
pub async fn load_existing(store: &Store, path: &Path) -> Result<Secret<[u8; 32]>, KeyError> {
    resolve(store, path, false).await
}

async fn resolve(
    store: &Store,
    path: &Path,
    may_create: bool,
) -> Result<Secret<[u8; 32]>, KeyError> {
    let stored = stored_secrets(store).await?;
    let owned = path.to_owned();
    let existing = tokio::task::spawn_blocking(move || read(&owned))
        .await
        .map_err(|e| KeyError::Io {
            path: path.to_owned(),
            source: std::io::Error::other(e),
        })??;

    match existing {
        Some(key) => {
            // Check every stored value now: decrypting with the wrong key would
            // otherwise only show up later, one channel at a time.
            for (name, value) in &stored {
                if crypto::decrypt(&key, name, value).is_err() {
                    return Err(KeyError::Mismatch {
                        path: path.to_owned(),
                    });
                }
            }
            Ok(key)
        }
        None if !stored.is_empty() => Err(KeyError::Missing {
            path: path.to_owned(),
        }),
        None if !may_create => Err(KeyError::NotCreated {
            path: path.to_owned(),
        }),
        None => {
            let owned = path.to_owned();
            let key = tokio::task::spawn_blocking(move || create(&owned))
                .await
                .map_err(|e| KeyError::Io {
                    path: path.to_owned(),
                    source: std::io::Error::other(e),
                })??;
            tracing::info!(path = %path.display(), "created a new encryption key file");
            Ok(key)
        }
    }
}

/// Read the key file. `Ok(None)` if it does not exist.
fn read(path: &Path) -> Result<Option<Secret<[u8; 32]>>, KeyError> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(KeyError::Io {
                path: path.to_owned(),
                source,
            });
        }
    };
    let invalid = |reason: String| KeyError::Invalid {
        path: path.to_owned(),
        reason,
    };
    let bytes = BASE64_STANDARD
        .decode(text.trim())
        .map_err(|_| invalid("expected one line of base64 text".into()))?;
    let len = bytes.len();
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|_| invalid(format!("must decode to exactly 32 bytes, got {len}")))?;
    Ok(Some(Secret::new(key)))
}

/// Generate a key and write it to `path`, which must not exist yet. Creates missing
/// parent directories. On Unix the file is readable by its owner only (0600).
///
/// The key is first written completely to `<path>.tmp` and then hard-linked to `path`.
/// A crash or a full disk while writing can therefore only leave a stray `.tmp`, never
/// an empty or partial key file that would block every later start. `hard_link` fails
/// if `path` exists, so an existing key is never overwritten.
fn create(path: &Path) -> Result<Secret<[u8; 32]>, KeyError> {
    use std::io::Write;

    let io = |source| KeyError::Io {
        path: path.to_owned(),
        source,
    };
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|e| KeyError::Random(e.to_string()))?;

    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(io)?;
    }
    let mut tmp_name = path.as_os_str().to_owned();
    tmp_name.push(".tmp");
    let tmp = PathBuf::from(tmp_name);
    // A leftover from an earlier crash never held a key that was in use.
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io(e)),
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp).map_err(io)?;
    file.write_all(
        format!(
            "{}
",
            BASE64_STANDARD.encode(key)
        )
        .as_bytes(),
    )
    .map_err(io)?;
    file.sync_all().map_err(io)?;
    drop(file);
    let linked = std::fs::hard_link(&tmp, path);
    // The temporary name is not needed any more, whatever the outcome.
    let _ = std::fs::remove_file(&tmp);
    linked.map_err(io)?;
    Ok(Secret::new(key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::config::{
        SmtpConfig, TelegramConfig, clear_secrets, load_smtp, load_telegram, save_smtp,
        save_telegram,
    };

    fn open() -> (tempfile::TempDir, Store, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("pingwin.redb")).unwrap();
        // In a subdirectory that does not exist yet: creating it is part of the job.
        let key_path = dir.path().join("keys").join("encryption.key");
        (dir, store, key_path)
    }

    /// Save a Telegram config with a bot token, encrypted with `key`.
    async fn save_secret(store: &Store, key: &Secret<[u8; 32]>) {
        let cfg = TelegramConfig {
            enabled: true,
            bot_token: Some(Secret::new("1:token".into())),
            chat_id: "42".into(),
            proxy_url: None,
        };
        save_telegram(store, key, &cfg).await.unwrap();
    }

    #[tokio::test]
    async fn creates_the_file_when_missing_and_database_is_empty() {
        let (_dir, store, path) = open();
        let key = load_or_create(&store, &path).await.unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(BASE64_STANDARD.decode(text.trim()).unwrap(), key.expose());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // The next start reads the same key back.
        let again = load_or_create(&store, &path).await.unwrap();
        assert_eq!(again.expose(), key.expose());
    }

    #[tokio::test]
    async fn existing_key_with_matching_secrets_is_accepted() {
        let (_dir, store, path) = open();
        let key = load_or_create(&store, &path).await.unwrap();
        save_secret(&store, &key).await;
        let again = load_or_create(&store, &path).await.unwrap();
        assert_eq!(again.expose(), key.expose());
    }

    #[tokio::test]
    async fn refuses_to_start_when_secrets_exist_but_the_key_file_is_missing() {
        let (_dir, store, path) = open();
        let key = load_or_create(&store, &path).await.unwrap();
        save_secret(&store, &key).await;
        std::fs::remove_file(&path).unwrap();

        let err = load_or_create(&store, &path).await.unwrap_err();
        assert!(matches!(err, KeyError::Missing { .. }), "{err}");
        let text = err.to_string();
        // The message names the file and both fixes.
        assert!(text.contains(&path.display().to_string()), "{text}");
        assert!(text.contains("restore the original key file"), "{text}");
        assert!(text.contains("reset-secrets"), "{text}");
        // And it did not invent a replacement key.
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn refuses_to_start_when_the_key_differs() {
        let (_dir, store, path) = open();
        let key = load_or_create(&store, &path).await.unwrap();
        save_secret(&store, &key).await;
        let other = Secret::new([7u8; 32]);
        std::fs::write(
            &path,
            format!("{}\n", BASE64_STANDARD.encode(other.expose())),
        )
        .unwrap();

        let err = load_or_create(&store, &path).await.unwrap_err();
        assert!(matches!(err, KeyError::Mismatch { .. }), "{err}");
        assert!(err.to_string().contains("reset-secrets"));
        // The foreign key file is left alone.
        assert_eq!(
            std::fs::read_to_string(&path).unwrap().trim(),
            BASE64_STANDARD.encode(other.expose())
        );
    }

    #[tokio::test]
    async fn zero_length_key_file_is_a_clear_error() {
        let (_dir, store, path) = open();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "").unwrap();
        let err = load_or_create(&store, &path).await.unwrap_err();
        assert!(matches!(err, KeyError::Invalid { .. }), "{err}");
        assert!(
            err.to_string().contains("deleting the file is safe"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn stale_tmp_file_does_not_block_creation() {
        let (_dir, store, path) = open();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let tmp = path.with_file_name("encryption.key.tmp");
        std::fs::write(&tmp, "left over from a crash").unwrap();
        let key = load_or_create(&store, &path).await.unwrap();
        assert!(!tmp.exists(), "tmp is cleaned up");
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(BASE64_STANDARD.decode(text.trim()).unwrap(), key.expose());
    }

    #[test]
    fn create_never_overwrites_an_existing_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("encryption.key");
        std::fs::write(&path, "original").unwrap();
        assert!(create(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original");
    }

    #[tokio::test]
    async fn load_existing_never_creates_a_key() {
        let (_dir, store, path) = open();
        let err = load_existing(&store, &path).await.unwrap_err();
        assert!(matches!(err, KeyError::NotCreated { .. }), "{err}");
        assert!(err.to_string().contains("pingwin serve"), "{err}");
        assert!(!path.exists());
        // Once serve has created it, the CLI path reads it.
        let key = load_or_create(&store, &path).await.unwrap();
        let loaded = load_existing(&store, &path).await.unwrap();
        assert_eq!(loaded.expose(), key.expose());
    }

    #[tokio::test]
    async fn malformed_key_files_are_rejected() {
        let (_dir, store, path) = open();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        for bad in ["!!!not base64!!!", "c2hvcnRrZXk=", ""] {
            std::fs::write(&path, bad).unwrap();
            let err = load_or_create(&store, &path).await.unwrap_err();
            assert!(matches!(err, KeyError::Invalid { .. }), "{bad}: {err}");
        }
    }

    #[tokio::test]
    async fn reset_secrets_clears_only_the_encrypted_values() {
        let (_dir, store, path) = open();
        let key = load_or_create(&store, &path).await.unwrap();
        save_telegram(
            &store,
            &key,
            &TelegramConfig {
                enabled: true,
                bot_token: Some(Secret::new("1:token".into())),
                chat_id: "42".into(),
                proxy_url: Some("socks5h://u:pw@proxy:1080".into()),
            },
        )
        .await
        .unwrap();
        save_smtp(
            &store,
            &key,
            &SmtpConfig {
                enabled: true,
                host: "mail.example.org".into(),
                username: "user".into(),
                password: Some(Secret::new("smtp-pw".into())),
                from: "a@example.org".into(),
                to: "b@example.org".into(),
                ..SmtpConfig::default()
            },
        )
        .await
        .unwrap();

        // Works without any key: it never decrypts.
        let cleared = clear_secrets(&store).await.unwrap();
        assert_eq!(cleared.len(), 3, "{cleared:?}");

        let other = Secret::new([9u8; 32]);
        let tg = load_telegram(&store, &other).await.unwrap();
        assert!(tg.enabled);
        assert_eq!(tg.chat_id, "42");
        assert!(tg.bot_token.is_none() && tg.proxy_url.is_none());
        let smtp = load_smtp(&store, &other).await.unwrap();
        assert!(smtp.enabled);
        assert_eq!(
            (smtp.host.as_str(), smtp.username.as_str()),
            ("mail.example.org", "user")
        );
        assert_eq!(
            (smtp.from.as_str(), smtp.to.as_str()),
            ("a@example.org", "b@example.org")
        );
        assert!(smtp.password.is_none());

        // A second run has nothing left to clear.
        assert!(clear_secrets(&store).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn after_a_reset_a_new_key_works() {
        let (_dir, store, path) = open();
        let old = load_or_create(&store, &path).await.unwrap();
        save_secret(&store, &old).await;
        // The key file is lost, so serve refuses; the owner runs reset-secrets.
        std::fs::remove_file(&path).unwrap();
        assert!(load_or_create(&store, &path).await.is_err());
        clear_secrets(&store).await.unwrap();

        // Now a fresh key is generated and new secrets can be saved and read back.
        let fresh = load_or_create(&store, &path).await.unwrap();
        assert_ne!(fresh.expose(), old.expose());
        save_secret(&store, &fresh).await;
        let tg = load_telegram(&store, &fresh).await.unwrap();
        assert_eq!(tg.bot_token.unwrap().expose(), "1:token");
        assert_eq!(
            load_or_create(&store, &path).await.unwrap().expose(),
            fresh.expose()
        );
    }
}
