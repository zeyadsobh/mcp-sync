#![cfg_attr(windows, windows_subsystem = "windows")]

use clap::Parser;
use mcp_sync::args::GlobalArgs;
use mcp_sync::error::{EXIT_ERROR, EXIT_OK};
use mcp_sync::paths::SyncPaths;
use mcp_sync::watch::{DEFAULT_DEBOUNCE_MS, run_daemon};

#[derive(Debug, Parser)]
#[command(
    name = "mcp-sync-daemon",
    version,
    about = "Background watcher for mcp-sync (no console window)"
)]
struct DaemonCli {
    #[command(flatten)]
    args: GlobalArgs,

    /// Milliseconds to wait for changes to settle before syncing
    #[arg(long, default_value_t = DEFAULT_DEBOUNCE_MS)]
    debounce_ms: u64,
}

fn main() {
    let cli = DaemonCli::parse();
    let paths = SyncPaths::from_os();
    // stderr too, so a service manager (systemd, launchd) captures the same lines. On
    // Windows this binary has no console and stderr goes nowhere.
    let _ = mcp_sync::logging::init(&paths.log_dir(), true);
    let result = cli
        .args
        .open_vault(&paths)
        .and_then(|vault| run_daemon(&paths, vault.as_ref(), cli.debounce_ms));
    match result {
        Ok(()) => std::process::exit(EXIT_OK),
        Err(err) => {
            // On Windows this binary has no console, so the log file is the only place
            // a fatal startup error (lock already held, unreadable data dir, ...) shows.
            tracing::error!("daemon exiting: {err}");
            std::process::exit(EXIT_ERROR);
        }
    }
}
