//! Command-line helpers that open the database directly: `pingwin reset-secrets`,
//! and the store-opening functions shared with `dump`.
//!
//! They open the database file directly. redb takes an exclusive lock on the file,
//! so they only work while `pingwin serve` is **stopped**; otherwise opening fails
//! with a message saying so ([`crate::store::StoreError::AlreadyOpen`]).

use std::path::PathBuf;

use anyhow::{Context, bail};

use crate::config;
use crate::store::Store;

/// `PINGWIN_DATA_DIR` (default `/data`).
pub fn data_dir() -> PathBuf {
    config::data_dir_from_lookup(|name| std::env::var(name).ok())
}

/// Open the database in `dir`, which must already contain one: a missing file is an
/// error, instead of `Store::open` creating an empty database. A locked file gives
/// `StoreError::AlreadyOpen`, whose message says to stop `serve`. For
/// read-only commands such as `dump`, where a typo in `PINGWIN_DATA_DIR` should be
/// reported, not answered with an empty result.
pub async fn open_existing_store_in(dir: PathBuf) -> anyhow::Result<Store> {
    let path = dir.join("pingwin.redb");
    if !path.is_file() {
        bail!(
            "there is no database at {} (is PINGWIN_DATA_DIR set correctly?)",
            path.display()
        );
    }
    tokio::task::spawn_blocking(move || Store::open(&path))
        .await?
        .with_context(|| format!("cannot open the database in {}", dir.display()))
}

/// `pingwin reset-secrets`: delete the encrypted values (bot token, SMTP password, proxy
/// URL) from the database, keeping every other channel setting.
///
/// This never decrypts anything, so it works without a valid key file; that is the
/// whole point, it is the way out when the key is lost. It is a command and not an
/// environment flag on purpose: a flag would stay set and wipe the secrets again on
/// every later start. The key file is not touched.
pub async fn reset_secrets() -> anyhow::Result<()> {
    let store = open_existing_store_in(data_dir()).await?;
    let cleared = crate::notify::config::clear_secrets(&store).await?;
    if cleared.is_empty() {
        println!("No encrypted values were stored; nothing to reset.");
    } else {
        println!("Cleared the encrypted values of:");
        for name in cleared {
            println!("  {name}");
        }
        println!(
            "Other settings were kept. Start pingwin again (a new key file is created if the old one is missing) and enter the secrets again."
        );
    }
    Ok(())
}
