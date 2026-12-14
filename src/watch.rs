use crate::error::{Result, SyncError};
use crate::fs_atomic::{WriteTracker, path_key};
use crate::paths::SyncPaths;
use crate::reconcile::{SyncOptions, SyncReport, reconcile};
use crate::vault::SecretVault;
use notify_debouncer_full::notify::{EventKind, RecommendedWatcher, RecursiveMode};
use notify_debouncer_full::{
    DebounceEventResult, DebouncedEvent, Debouncer, RecommendedCache, new_debouncer,
};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const DEFAULT_DEBOUNCE_MS: u64 = 500;

/// The exclusive watcher lock (`watch.lock` in the data folder). One watcher per data
/// folder: the service and a `mcp-sync watch` in a terminal can't both run. The OS
/// releases it when the process exits, however it exits.
pub struct DaemonLock {
    _lock_file: File,
}

impl DaemonLock {
    /// Take the lock. Fails with [`SyncError::AlreadyRunning`] if another watcher has it.
    pub fn acquire(paths: &SyncPaths) -> Result<Self> {
        fs::create_dir_all(&paths.data_dir).map_err(|e| SyncError::io_path(&paths.data_dir, e))?;

        let lock_path = paths.watch_lock_path();
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| SyncError::io_path(&lock_path, e))?;

        match lock_file.try_lock() {
            Ok(()) => Ok(Self {
                _lock_file: lock_file,
            }),
            Err(std::fs::TryLockError::WouldBlock) => Err(SyncError::AlreadyRunning(lock_path)),
            Err(std::fs::TryLockError::Error(e)) => Err(SyncError::io_path(&lock_path, e)),
        }
    }
}

/// Returns `true` if another process currently holds `watch.lock`.
pub fn is_watch_lock_held(lock_path: &Path) -> bool {
    let Ok(file) = OpenOptions::new().read(true).write(true).open(lock_path) else {
        return false;
    };
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(std::fs::TryLockError::WouldBlock) => true,
        Err(std::fs::TryLockError::Error(e)) => e.kind() == ErrorKind::WouldBlock,
    }
}

/// Classification of filesystem events relevant to `mcp-sync`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelevantChange {
    ConfigFile,
    ClientDir,
}

/// Filter determining which filesystem paths correspond to watched MCP configs or client dirs.
#[derive(Debug, Clone)]
pub struct WatchFilter {
    config_files: HashSet<PathBuf>,
    client_dirs: HashSet<PathBuf>,
    parent_dirs: Vec<PathBuf>,
}

impl WatchFilter {
    pub fn from_paths(paths: &SyncPaths) -> Self {
        let mut config_files = HashSet::new();
        for p in [
            paths.manifest_path(),
            paths.openclaw_config_path(),
            paths.openclaw_env_path(),
            paths.hermes_config_path(),
            paths.hermes_env_path(),
            paths.claude_config_path(),
            paths.copilot_mcp_config_path(),
            paths.copilot_settings_path(),
            paths.agy_config_path(),
            paths.codex_config_path(),
        ] {
            config_files.insert(path_key(&p));
        }

        let mut client_dirs = HashSet::new();
        for d in [
            paths.agents_dir.clone(),
            paths.openclaw_dir().to_path_buf(),
            paths.hermes_home.clone(),
            paths.copilot_dir(),
            paths.claude_dir(),
            paths.gemini_dir(),
            paths.agy_config_dir(),
            paths.agy_cli_dir(),
            paths.codex_dir(),
        ] {
            client_dirs.insert(path_key(&d));
        }

        let mut parent_dirs = vec![paths.home_dir.clone()];
        for extra_parent in [
            paths.agents_dir.parent(),
            paths.openclaw_dir().parent(),
            paths.hermes_home.parent(),
        ]
        .into_iter()
        .flatten()
        {
            if extra_parent != paths.home_dir && !parent_dirs.iter().any(|x| x == extra_parent) {
                parent_dirs.push(extra_parent.to_path_buf());
            }
        }

        Self {
            config_files,
            client_dirs,
            parent_dirs,
        }
    }

    pub fn classify(&self, path: &Path) -> Option<RelevantChange> {
        let norm = path_key(path);
        if self.config_files.contains(&norm) {
            return Some(RelevantChange::ConfigFile);
        }
        if self.client_dirs.contains(&norm) {
            return Some(RelevantChange::ClientDir);
        }
        None
    }

    /// Directories that should be actively watched whenever they exist on disk.
    pub fn candidate_watch_dirs(&self, paths: &SyncPaths) -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        for p in &self.parent_dirs {
            dirs.push(p.clone());
        }
        for d in [
            paths.agents_dir.clone(),
            paths.openclaw_dir().to_path_buf(),
            paths.hermes_home.clone(),
            paths.copilot_dir(),
            paths.gemini_dir(),
            paths.agy_config_dir(),
            paths.codex_dir(),
        ] {
            if !dirs.iter().any(|x| x == &d) {
                dirs.push(d);
            }
        }
        dirs
    }
}

/// Entrypoint for both `mcp-sync watch` and `mcp-sync-daemon`. Runs until the process
/// is asked to stop (Ctrl+C, the service manager's SIGTERM, `mcp-sync daemon stop`, or
/// logout where the OS sends a notice; see docs/architecture.md), then finishes the
/// current sync and returns.
///
/// The lock is taken before the stop listener is installed and released after it is
/// removed, so a watcher starting while another shuts down can't receive its stop.
pub fn run_daemon(paths: &SyncPaths, vault: &dyn SecretVault, debounce_ms: u64) -> Result<()> {
    let lock = DaemonLock::acquire(paths)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_handler = crate::platform::install_stop_handler(&paths.data_dir, Arc::clone(&stop))?;
    let result = run_locked(paths, vault, debounce_ms, stop, RETRY_AFTER_ERROR);
    drop(stop_handler);
    drop(lock);
    // A pending console-close handler on Windows may now let the process end.
    crate::platform::mark_stopped();
    result
}

/// The watcher with an injected stop flag and retry delay, without the OS stop
/// listener. For tests.
#[doc(hidden)]
pub fn run_daemon_with_retry(
    paths: &SyncPaths,
    vault: &dyn SecretVault,
    debounce_ms: u64,
    stop: Arc<AtomicBool>,
    retry_after: Duration,
) -> Result<()> {
    let _lock = DaemonLock::acquire(paths)?;
    run_locked(paths, vault, debounce_ms, stop, retry_after)
}

/// The watcher loop. The caller holds the [`DaemonLock`].
fn run_locked(
    paths: &SyncPaths,
    vault: &dyn SecretVault,
    debounce_ms: u64,
    stop: Arc<AtomicBool>,
    retry_after: Duration,
) -> Result<()> {
    tracing::info!(
        pid = std::process::id(),
        debounce_ms,
        "mcp-sync watcher starting"
    );

    let filter = WatchFilter::from_paths(paths);
    // notify-debouncer-full coalesces bursts of events (an editor's save is often
    // several), merges renames and drops access events; a batch arrives once changes
    // have been quiet for `debounce_ms`.
    let (tx, rx) = mpsc::channel::<DebounceEventResult>();
    let mut debouncer = new_debouncer(Duration::from_millis(debounce_ms), None, tx)
        .map_err(|e| SyncError::Watch(format!("failed to create filesystem watcher: {e}")))?;

    let mut watched_dirs: HashSet<PathBuf> = HashSet::new();
    register_existing_watches(&mut debouncer, &filter, paths, &mut watched_dirs);

    let mut tracker = WriteTracker::new();

    // Perform an initial reconciliation pass on startup. After a failed sync, retry
    // at `retry_at` even if no file changes.
    let mut retry_at = (!run_logged_sync(paths, vault, &mut tracker, retry_after, &stop))
        .then(|| Instant::now() + retry_after);

    let poll_slice = Duration::from_millis(100);
    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        let timeout = retry_at.map_or(poll_slice, |at| {
            poll_slice.min(at.saturating_duration_since(now))
        });

        let mut sync_now = false;
        match rx.recv_timeout(timeout) {
            Ok(Ok(events)) => {
                for event in &events {
                    if handle_fs_event(
                        event,
                        &filter,
                        paths,
                        &mut debouncer,
                        &mut watched_dirs,
                        &mut tracker,
                    ) {
                        sync_now = true;
                    }
                }
            }
            Ok(Err(errors)) => {
                for err in errors {
                    tracing::warn!("watcher error: {err}");
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                tracing::warn!("watcher channel disconnected; stopping");
                break;
            }
        }

        let retry_due = retry_at.is_some_and(|at| Instant::now() >= at);
        if sync_now || retry_due {
            register_existing_watches(&mut debouncer, &filter, paths, &mut watched_dirs);
            retry_at = (!run_logged_sync(paths, vault, &mut tracker, retry_after, &stop))
                .then(|| Instant::now() + retry_after);
        }
    }

    tracing::info!("mcp-sync watcher stopped");
    Ok(())
}

type Watcher = Debouncer<RecommendedWatcher, RecommendedCache>;

/// Watch every candidate folder that exists now. Client folders can appear after
/// the watcher starts (a client installed later), so this runs again after each
/// batch of events; folders that vanished are dropped so they can be re-added.
fn register_existing_watches(
    watcher: &mut Watcher,
    filter: &WatchFilter,
    paths: &SyncPaths,
    watched_dirs: &mut HashSet<PathBuf>,
) {
    // Drop directories that disappeared so they can be re-registered if recreated.
    watched_dirs.retain(|d| d.is_dir());

    for dir in filter.candidate_watch_dirs(paths) {
        if dir.is_dir() && !watched_dirs.contains(&dir) {
            match watcher.watch(&dir, RecursiveMode::NonRecursive) {
                Ok(()) => {
                    tracing::info!("watching directory: {}", dir.display());
                    watched_dirs.insert(dir);
                }
                Err(e) => {
                    tracing::warn!("failed to watch {}: {e}", dir.display());
                }
            }
        }
    }
}

fn handle_fs_event(
    event: &DebouncedEvent,
    filter: &WatchFilter,
    paths: &SyncPaths,
    watcher: &mut Watcher,
    watched_dirs: &mut HashSet<PathBuf>,
    tracker: &mut WriteTracker,
) -> bool {
    // The debouncer already drops access events.

    let mut triggered = false;
    for path in &event.paths {
        match filter.classify(path) {
            Some(RelevantChange::ClientDir) => {
                let norm = path_key(path);
                let was_watched = watched_dirs.iter().any(|d| path_key(d) == norm);
                register_existing_watches(watcher, filter, paths, watched_dirs);
                let is_watched_now = watched_dirs.iter().any(|d| path_key(d) == norm);
                if was_watched != is_watched_now || !matches!(event.kind, EventKind::Modify(_)) {
                    triggered = true;
                }
            }
            Some(RelevantChange::ConfigFile) => {
                if tracker.is_self_write(path) {
                    continue;
                }
                triggered = true;
            }
            None => {}
        }
    }
    triggered
}

/// Run one sync and log the result. Returns `false` if the sync failed.
fn run_logged_sync(
    paths: &SyncPaths,
    vault: &dyn SecretVault,
    tracker: &mut WriteTracker,
    retry_after: Duration,
    stop: &Arc<AtomicBool>,
) -> bool {
    let opts = SyncOptions {
        cancel: Some(Arc::clone(stop)),
        ..SyncOptions::default()
    };
    match reconcile(paths, vault, &opts, Some(tracker)) {
        Ok(report) => {
            log_sync_report(&report);
            true
        }
        Err(e) => {
            tracing::error!("sync failed: {e}; retrying in {}s", retry_after.as_secs());
            false
        }
    }
}

/// After a failed sync (for example the keychain was still locked at login), try again
/// this long after, even if no file changes. Unlocking a keyring doesn't touch any file
/// the watcher sees.
pub const RETRY_AFTER_ERROR: Duration = Duration::from_secs(60);

fn log_sync_report(report: &SyncReport) {
    for w in &report.warnings {
        tracing::warn!("{w}");
    }
    if report.has_conflicts() {
        for c in &report.conflicts {
            tracing::warn!("{c}");
        }
        return;
    }
    if report.has_changes() {
        let clients: Vec<&str> = report.clients_changed.iter().map(|c| c.as_str()).collect();
        let env: Vec<&str> = report.env_changed.iter().map(|c| c.as_str()).collect();
        tracing::info!(
            manifest_changed = report.manifest_changed,
            clients = %clients.join(","),
            env = %env.join(","),
            secrets_updated = report.secrets_updated.len(),
            secrets_deleted = report.secrets_deleted.len(),
            "sync complete"
        );
    }
}
