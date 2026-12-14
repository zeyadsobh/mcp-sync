//! Logging for the watcher, built on `tracing`.
//!
//! The watcher logs to a daily rolling file in the log folder (`mcp-sync.YYYY-MM-DD.log`,
//! the newest [`MAX_LOG_FILES`] kept) and, when it has a terminal or runs under a
//! service manager, to stderr as well, so `journalctl --user -u mcp-sync` and the
//! macOS log see the same lines. The level comes from `RUST_LOG` (default `info`).

use std::path::{Path, PathBuf};
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::writer::MakeWriterExt;

/// Rolled-over log files kept, one per day.
pub const MAX_LOG_FILES: usize = 3;
const PREFIX: &str = "mcp-sync";
const SUFFIX: &str = "log";

/// The rolling file appender for `log_dir`.
pub fn file_appender(log_dir: &Path) -> std::io::Result<RollingFileAppender> {
    std::fs::create_dir_all(log_dir)?;
    RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix(PREFIX)
        .filename_suffix(SUFFIX)
        .max_log_files(MAX_LOG_FILES)
        .build(log_dir)
        .map_err(std::io::Error::other)
}

/// The newest log file (`mcp-sync.YYYY-MM-DD.log`; the dates sort as text), or where
/// today's would be if none exists yet.
pub fn current_log_file(log_dir: &Path) -> PathBuf {
    let newest = std::fs::read_dir(log_dir).ok().and_then(|entries| {
        entries
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.starts_with(&format!("{PREFIX}.")) && n.ends_with(&format!(".{SUFFIX}")))
            .max()
    });
    log_dir.join(newest.unwrap_or_else(|| format!("{PREFIX}.{SUFFIX}")))
}

/// Install the global subscriber: the rolling file, plus stderr if `stderr` is true.
/// Does nothing if one is already installed (for example in tests).
pub fn init(log_dir: &Path, stderr: bool) -> std::io::Result<()> {
    let file = file_appender(log_dir)?;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(false);
    // `try_init` only fails when a subscriber is already installed, which is fine.
    let _ = if stderr {
        builder.with_writer(file.and(std::io::stderr)).try_init()
    } else {
        builder.with_writer(file).try_init()
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_appender_writes_todays_file() {
        use std::io::Write;
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("logs");
        let mut f = file_appender(&dir).unwrap();
        writeln!(f, "hello").unwrap();
        f.flush().unwrap();
        let s = std::fs::read_to_string(current_log_file(&dir)).unwrap();
        assert!(s.contains("hello"));
    }
}
