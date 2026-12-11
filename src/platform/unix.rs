//! Linux and macOS: signals for a graceful stop, and file primitives.
//!
//! systemd and launchd stop the watcher with SIGTERM; Ctrl+C in `mcp-sync watch` sends
//! SIGINT and closing its terminal SIGHUP. All three set the stop flag.

use super::Service;
use crate::error::{Result, SyncError};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

#[cfg(target_os = "linux")]
pub(super) fn system_service() -> Box<dyn Service> {
    Box::new(super::linux::SystemdUserService::from_env())
}

#[cfg(target_os = "macos")]
pub(super) fn system_service() -> Box<dyn Service> {
    Box::new(super::macos::LaunchAgentService::from_env())
}

/// Other Unix systems have no supported service manager yet.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn system_service() -> Box<dyn Service> {
    use super::{LaunchSpec, ServiceState};
    struct Unsupported;
    fn unsupported<T>() -> Result<T> {
        Err(SyncError::Daemon(
            "the background service is not supported on this OS; run `mcp-sync watch` \
             from your session startup instead"
                .into(),
        ))
    }
    impl Service for Unsupported {
        fn location(&self) -> String {
            "not supported on this OS".into()
        }
        fn install(&self, _: &LaunchSpec) -> Result<()> {
            unsupported()
        }
        fn uninstall(&self) -> Result<bool> {
            Ok(false)
        }
        fn start(&self) -> Result<()> {
            unsupported()
        }
        fn stop(&self) -> Result<()> {
            Ok(())
        }
        fn command(&self) -> Result<Option<String>> {
            Ok(None)
        }
        fn state(&self) -> Result<ServiceState> {
            Ok(ServiceState::NotInstalled)
        }
    }
    Box::new(Unsupported)
}

/// Atomically replace `to` with `from` (same filesystem).
pub(super) fn replace_file(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::rename(from, to)
}

/// Create a new file with mode `0600`, failing if it exists.
pub(super) fn create_new_owner_only(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| SyncError::io_path(path, e))
}

/// The service manager sends SIGTERM itself; nothing extra is needed.
pub(super) fn request_stop(_data_dir: &Path) -> bool {
    false
}

/// Nothing waits for the watcher to stop on Unix.
pub(super) fn mark_stopped() {}

/// Keeps the signal registrations alive; dropping it unregisters them.
pub(super) struct StopListener {
    ids: Vec<signal_hook::SigId>,
}

impl StopListener {
    pub(super) fn install(_data_dir: &Path, stop: Arc<AtomicBool>) -> Result<Self> {
        use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
        let mut ids = Vec::new();
        for sig in [SIGTERM, SIGINT, SIGHUP] {
            let id = signal_hook::flag::register(sig, Arc::clone(&stop))
                .map_err(|e| SyncError::Daemon(format!("failed to install signal handler: {e}")))?;
            ids.push(id);
        }
        Ok(Self { ids })
    }
}

impl Drop for StopListener {
    fn drop(&mut self) {
        for id in self.ids.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn sigterm_sets_the_stop_flag() {
        let stop = Arc::new(AtomicBool::new(false));
        let listener = StopListener::install(Path::new("."), Arc::clone(&stop)).unwrap();
        signal_hook::low_level::raise(signal_hook::consts::SIGTERM).unwrap();
        assert!(stop.load(Ordering::SeqCst));
        drop(listener);
    }
}
