//! pingwin: a small self-hosted reachability monitor.
//!
//! This is the bootstrap skeleton: the CLI shape is in place, the
//! subcommands are implemented milestone by milestone.

// Module stubs are empty until their milestone lands.
#[allow(dead_code)]
mod config;
#[allow(dead_code)]
mod notify;
#[allow(dead_code)]
mod probe;
#[allow(dead_code)]
mod scheduler;
#[allow(dead_code)]
mod state;
#[allow(dead_code)]
mod store;
#[allow(dead_code)]
mod web;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "pingwin", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the monitor and web dashboard (default).
    Serve,
    /// Read a password and print its argon2 hash for PINGWIN_PASSWORD_HASH.
    HashPassword,
    /// Print a random 32-byte base64 key for PINGWIN_ENCRYPTION_KEY.
    GenKey,
    /// Exit 0 if the local web server responds (used by Docker HEALTHCHECK).
    Healthcheck,
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().init();

    let cli = Cli::parse();
    let command = cli.command.unwrap_or(Command::Serve);
    tracing::info!(?command, "pingwin {}", env!("CARGO_PKG_VERSION"));
    anyhow::bail!("{command:?} is not implemented yet")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn no_subcommand_means_serve() {
        let cli = Cli::try_parse_from(["pingwin"]).unwrap();
        assert!(cli.command.is_none());
    }
}
