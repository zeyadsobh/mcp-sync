//! Everything that differs between operating systems.
//!
//! The sync engine, adapters and CLI only call the functions and traits in this
//! module. Each OS has its own implementation:
//!
//! - `windows/mod.rs`: a Task Scheduler logon task (`schtasks`), `MoveFileExW`;
//! - `windows/acl.rs`: owner-only DACLs;
//! - `unix.rs`: signals, shared by Linux and macOS;
//! - `linux.rs`: a systemd user unit (`systemctl --user`);
//! - `macos.rs`: a LaunchAgent (`launchctl`).
//!
//! The background watcher is owned by the OS service manager on every OS: it
//! starts it at login, keeps one copy running, restarts it if it crashes and stops
//! it. mcp-sync only writes the service definition and asks the manager to start,
//! stop or describe it ([`Service`]).
//!
//! It also provides atomic file replace and owner-only permissions for
//! [`crate::fs_atomic`]. Secret stores live in [`crate::vault`].

use crate::error::Result;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

#[cfg(not(any(windows, unix)))]
compile_error!("mcp-sync supports Windows, macOS and Linux (and other Unix systems)");

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use unix as sys;
#[cfg(windows)]
use windows as sys;

/// Name of the service on every OS: the `mcp-sync` scheduled task on Windows,
/// `mcp-sync.service` on Linux and the `dev.mcp-sync.daemon` label on macOS.
pub const SERVICE_NAME: &str = "mcp-sync";

/// Default directories for this OS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultDirs {
    /// The user's home folder.
    pub home: PathBuf,
    /// Hermes' home folder.
    pub hermes_home: PathBuf,
    /// mcp-sync's own data folder (lock, logs, settings).
    pub data_dir: PathBuf,
}

/// Work out the default directories from the OS.
///
/// - Windows: home is the profile folder; Hermes lives in `%LOCALAPPDATA%\hermes`;
///   data goes in `%LOCALAPPDATA%\mcp-sync`.
/// - macOS: Hermes lives in `~/.hermes`; data goes in
///   `~/Library/Application Support/mcp-sync`.
/// - Linux and other Unix: Hermes lives in `~/.hermes`; data goes in
///   `$XDG_DATA_HOME/mcp-sync` (default `~/.local/share/mcp-sync`).
///
/// If the OS can't report a folder the current directory is used, which only happens in
/// broken environments.
pub fn default_dirs() -> DefaultDirs {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    let local_data = dirs::data_local_dir().unwrap_or_else(|| home.join(".local").join("share"));

    #[cfg(windows)]
    let hermes_home = local_data.join("hermes");
    #[cfg(not(windows))]
    let hermes_home = home.join(".hermes");

    DefaultDirs {
        data_dir: local_data.join("mcp-sync"),
        hermes_home,
        home,
    }
}

/// The command the service manager runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    /// Program to run.
    pub program: PathBuf,
    /// Arguments after the program.
    pub args: Vec<String>,
}

impl LaunchSpec {
    /// The command as one line, with every part quoted when needed. For display only.
    pub fn display_command(&self) -> String {
        let mut parts = vec![quote_for_display(&self.program.to_string_lossy())];
        parts.extend(self.args.iter().map(|a| quote_for_display(a)));
        parts.join(" ")
    }
}

fn quote_for_display(s: &str) -> String {
    if !s.is_empty() && !s.contains([' ', '\t', '"', '\'']) {
        return s.to_string();
    }
    format!("\"{}\"", s.replace('"', "\\\""))
}

/// What the service manager reports about the watcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceState {
    /// No service definition is installed.
    NotInstalled,
    /// Installed and not running.
    Stopped,
    /// Installed and running, with its PID when the manager reports one.
    Running { pid: Option<u32> },
}

/// The OS service manager's view of the watcher. The manager starts it at login,
/// keeps exactly one copy running, restarts it after a crash, and stops it. Tests use
/// `MemoryService`.
///
/// - Windows: a Task Scheduler task with a logon trigger, run as the current user
///   without elevation (`schtasks`). Restarts after a crash up to 3 times a minute.
/// - Linux: a systemd user unit (`systemctl --user`), `Restart=on-failure`.
/// - macOS: a LaunchAgent (`launchctl`), `KeepAlive` on a crash.
pub trait Service: Send + Sync {
    /// Where the definition lives, for status output.
    fn location(&self) -> String;
    /// Write (or replace) the definition and enable it at login. Does not start it.
    fn install(&self, spec: &LaunchSpec) -> Result<()>;
    /// Stop the watcher if it runs and remove the definition. Returns `true` if one
    /// was installed.
    fn uninstall(&self) -> Result<bool>;
    /// Start the watcher now. Starting a running watcher is a no-op.
    fn start(&self) -> Result<()>;
    /// Stop the watcher. Stopping a stopped watcher is a no-op.
    fn stop(&self) -> Result<()>;
    /// The installed command, if any, as one display line.
    fn command(&self) -> Result<Option<String>>;
    /// Whether it is installed and running.
    fn state(&self) -> Result<ServiceState>;
}

/// The service manager for this OS.
pub fn system_service() -> Box<dyn Service> {
    sys::system_service()
}

/// In-memory [`Service`] for tests. `start` and `stop` only flip a flag.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct MemoryService {
    inner: std::sync::Mutex<(Option<LaunchSpec>, bool)>,
}

impl MemoryService {
    pub fn new() -> Self {
        Self::default()
    }

    /// The installed spec, if any.
    pub fn spec(&self) -> Option<LaunchSpec> {
        self.lock().0.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, (Option<LaunchSpec>, bool)> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl Service for MemoryService {
    fn location(&self) -> String {
        "memory".into()
    }
    fn install(&self, spec: &LaunchSpec) -> Result<()> {
        self.lock().0 = Some(spec.clone());
        Ok(())
    }
    fn uninstall(&self) -> Result<bool> {
        let mut g = self.lock();
        g.1 = false;
        Ok(g.0.take().is_some())
    }
    fn start(&self) -> Result<()> {
        let mut g = self.lock();
        if g.0.is_none() {
            return Err(crate::error::SyncError::Daemon(
                "the service is not installed; run `mcp-sync daemon install`".into(),
            ));
        }
        g.1 = true;
        Ok(())
    }
    fn stop(&self) -> Result<()> {
        self.lock().1 = false;
        Ok(())
    }
    fn command(&self) -> Result<Option<String>> {
        Ok(self.spec().map(|s| s.display_command()))
    }
    fn state(&self) -> Result<ServiceState> {
        let g = self.lock();
        Ok(match (&g.0, g.1) {
            (None, _) => ServiceState::NotInstalled,
            (Some(_), false) => ServiceState::Stopped,
            (Some(_), true) => ServiceState::Running { pid: None },
        })
    }
}

/// Run a service-manager command and turn a failure into an error that names it.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn run_tool(program: &str, args: &[&str]) -> Result<std::process::Output> {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|e| crate::error::SyncError::Daemon(format!("failed to run {program}: {e}")))?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr);
        let msg = if msg.trim().is_empty() {
            String::from_utf8_lossy(&out.stdout)
        } else {
            msg
        };
        return Err(crate::error::SyncError::Daemon(format!(
            "`{program} {}` failed: {}",
            args.join(" "),
            msg.trim()
        )));
    }
    Ok(out)
}

/// Escape text for the task XML and the plist.
#[cfg(any(windows, target_os = "macos"))]
fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Reverse [`escape_xml`].
#[cfg(any(windows, target_os = "macos"))]
fn unescape_xml(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&")
}

/// Keeps the stop listener installed by [`install_stop_handler`] alive.
pub struct StopHandler {
    _inner: sys::StopListener,
}

/// Set `stop` when the watcher is asked to shut down: Ctrl+C or the console closing
/// for `mcp-sync watch`, `SIGTERM`/`SIGHUP`/`SIGINT` on Unix (systemd and launchd
/// send `SIGTERM`), or `daemon stop` on Windows.
pub fn install_stop_handler(data_dir: &Path, stop: Arc<AtomicBool>) -> Result<StopHandler> {
    Ok(StopHandler {
        _inner: sys::StopListener::install(data_dir, stop)?,
    })
}

/// Ask the watcher for `data_dir` to stop cleanly, if one is listening. Only used on
/// Windows, where Task Scheduler's own stop kills the process: `daemon stop` sends
/// this first so the watcher can finish its sync. Returns `true` if it was delivered.
pub fn request_stop(data_dir: &Path) -> bool {
    sys::request_stop(data_dir)
}

/// Tell the stop handler the watcher has finished shutting down. On Windows a console
/// close waits for this before letting the process end; elsewhere it does nothing.
pub fn mark_stopped() {
    sys::mark_stopped();
}

/// Atomically replace `to` with `from`. Both must be on the same volume.
/// `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)` on Windows, `rename(2)` on Unix.
pub(crate) fn replace_file(from: &Path, to: &Path) -> std::io::Result<()> {
    sys::replace_file(from, to)
}

/// Create a new file (failing if it exists) that is owner-only from the moment it
/// exists: created with the owner-only DACL on Windows, with mode `0600` on Unix.
pub(crate) fn create_new_owner_only(path: &Path) -> Result<std::fs::File> {
    sys::create_new_owner_only(path)
}

#[cfg(windows)]
pub use windows::{DaclAudit, verify_owner_only_dacl};

/// File name of the daemon binary on this OS.
pub const DAEMON_EXE: &str = if cfg!(windows) {
    "mcp-sync-daemon.exe"
} else {
    "mcp-sync-daemon"
};
