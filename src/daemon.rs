//! The background watcher as an OS service: install, uninstall, start, stop and
//! status. The OS service manager owns the process (see [`crate::platform::Service`]);
//! this module decides what command it runs and adds the clean-stop request on
//! Windows.

use crate::args::GlobalArgs;
use crate::error::{Result, SyncError};
use crate::paths::SyncPaths;
use crate::platform::{self, LaunchSpec, Service, ServiceState};
use crate::watch::is_watch_lock_held;
use std::path::Path;
use std::time::{Duration, Instant};

/// How long `daemon stop` waits for a clean exit on Windows before Task Scheduler
/// ends the process.
pub const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// Work out the command the service runs: `mcp-sync-daemon` next to `current_exe` if it
/// exists, else `<current_exe> watch`. A one-run `--secret-store` is passed on, because
/// a service runs without the shell's variables.
///
/// A program path that isn't valid Unicode is rejected: the task XML, the systemd unit
/// and the plist all store text, so it couldn't be written faithfully.
pub fn resolve_daemon_launch(current_exe: &Path, args: &GlobalArgs) -> Result<LaunchSpec> {
    let sibling = current_exe
        .parent()
        .map(|dir| dir.join(platform::DAEMON_EXE))
        .filter(|p| p.is_file());

    let (program, mut launch_args) = match sibling {
        Some(daemon) => (daemon, Vec::new()),
        None => (current_exe.to_path_buf(), vec!["watch".to_string()]),
    };
    if program.to_str().is_none() {
        return Err(SyncError::Daemon(format!(
            "{} is not valid Unicode, so it can't be stored in the service definition",
            program.display()
        )));
    }
    if let Some(kind) = args.secret_store {
        launch_args.push("--secret-store".into());
        launch_args.push(kind.as_str().into());
    }
    Ok(LaunchSpec {
        program,
        args: launch_args,
    })
}

/// Snapshot of the watcher's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonStatus {
    /// Where the service definition lives.
    pub location: String,
    /// The installed command, if any.
    pub command: Option<String>,
    /// What the service manager reports.
    pub service: ServiceState,
    /// Whether any watcher (service or `mcp-sync watch`) holds this data folder.
    pub watcher_running: bool,
    pub log_path: std::path::PathBuf,
}

pub fn daemon_status(paths: &SyncPaths, service: &dyn Service) -> Result<DaemonStatus> {
    Ok(DaemonStatus {
        location: service.location(),
        command: service.command()?,
        service: service.state()?,
        watcher_running: is_watch_lock_held(&paths.watch_lock_path()),
        log_path: crate::logging::current_log_file(&paths.log_dir()),
    })
}

/// Write the service definition, enable it at login and start it.
pub fn daemon_install(
    service: &dyn Service,
    args: &GlobalArgs,
    current_exe: &Path,
) -> Result<LaunchSpec> {
    let spec = resolve_daemon_launch(current_exe, args)?;
    service.install(&spec)?;
    service.start()?;
    Ok(spec)
}

/// Stop the watcher and remove the service. Returns `true` if one was installed.
pub fn daemon_uninstall(paths: &SyncPaths, service: &dyn Service) -> Result<bool> {
    request_clean_stop(paths);
    service.uninstall()
}

/// Stop the service. Returns `true` if it was running.
pub fn daemon_stop(paths: &SyncPaths, service: &dyn Service) -> Result<bool> {
    let was_running = matches!(service.state()?, ServiceState::Running { .. });
    request_clean_stop(paths);
    service.stop()?;
    Ok(was_running)
}

/// On Windows, Task Scheduler ends a task by killing it, so first ask the watcher to
/// finish its sync and exit, and wait up to [`GRACEFUL_STOP_TIMEOUT`] for it to release
/// its lock. systemd and launchd send SIGTERM themselves, so this does nothing there.
fn request_clean_stop(paths: &SyncPaths) {
    if !platform::request_stop(&paths.data_dir) {
        return;
    }
    let deadline = Instant::now() + GRACEFUL_STOP_TIMEOUT;
    while is_watch_lock_held(&paths.watch_lock_path()) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
}
