use crate::error::{Result, SyncError};
use crate::platform::{create_new_owner_only, replace_file};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Tracks SHA-256 hashes of file bytes most recently written by `mcp-sync` for
/// watcher self-write suppression.
#[derive(Debug, Default, Clone)]
pub struct WriteTracker {
    hashes: HashMap<PathBuf, [u8; 32]>,
}

impl WriteTracker {
    pub fn new() -> Self {
        Self::default()
    }

    fn normalize_path(path: &Path) -> PathBuf {
        path_key(&fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()))
    }

    /// Record the bytes that `mcp-sync` just wrote to `path`.
    pub fn record_write(&mut self, path: &Path, bytes: &[u8]) {
        let digest = sha256_bytes(bytes);
        self.hashes.insert(Self::normalize_path(path), digest);
    }

    /// Returns `true` if `path` currently exists on disk and its SHA-256 matches
    /// the last bytes written by `mcp-sync`. If the file changed or disappeared,
    /// the stored entry is cleared and `false` is returned.
    pub fn is_self_write(&mut self, path: &Path) -> bool {
        let key = Self::normalize_path(path);
        let Some(expected) = self.hashes.get(&key).copied() else {
            return false;
        };
        match fs::read(path) {
            Ok(bytes) => {
                if sha256_bytes(&bytes) == expected {
                    true
                } else {
                    self.hashes.remove(&key);
                    false
                }
            }
            Err(_) => {
                self.hashes.remove(&key);
                false
            }
        }
    }
}

/// `path` in a form that compares equal for the same file: without the `\\?\`
/// prefix, and on Windows with backslashes and lower case.
pub(crate) fn path_key(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    let trimmed = s.strip_prefix(r"\\?\").unwrap_or(&s);
    if cfg!(windows) {
        PathBuf::from(trimmed.replace('/', "\\").to_ascii_lowercase())
    } else {
        PathBuf::from(trimmed)
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Write `bytes` to `target` atomically via a sibling temp file, unless it already
/// holds exactly those bytes.
///
/// When `owner_only_dacl` is `true` the temp file is created owner-only: with the
/// owner-only DACL on Windows, mode `0600` on Unix. It is never readable by others.
///
/// Returns `Ok(true)` if the file was written, or `Ok(false)` if the existing file
/// already had identical bytes (and no write was needed).
pub fn atomic_write_if_changed(
    target: &Path,
    bytes: &[u8],
    owner_only_dacl: bool,
    tracker: Option<&mut WriteTracker>,
) -> Result<bool> {
    if let Ok(existing) = fs::read(target)
        && existing == bytes
    {
        return Ok(false);
    }
    atomic_write(target, bytes, owner_only_dacl, tracker)?;
    Ok(true)
}

/// Unconditionally write `bytes` to `target` atomically via sibling temp file.
pub fn atomic_write(
    target: &Path,
    bytes: &[u8],
    owner_only_dacl: bool,
    tracker: Option<&mut WriteTracker>,
) -> Result<()> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| SyncError::io_path(parent, e))?;

    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp_path = parent.join(format!(".{file_name}.mcp-sync.{pid}.{seq}.tmp"));

    let write_result = (|| -> Result<()> {
        // Sensitive files are owner-only from the moment they exist (created with the
        // owner-only DACL on Windows, mode 0600 on Unix), so no other user can open
        // the temp file before it is restricted and keep that handle.
        let mut file = if owner_only_dacl {
            create_new_owner_only(&tmp_path)?
        } else {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|e| SyncError::io_path(&tmp_path, e))?
        };

        file.write_all(bytes)
            .map_err(|e| SyncError::io_path(&tmp_path, e))?;
        file.sync_all()
            .map_err(|e| SyncError::io_path(&tmp_path, e))?;
        drop(file);

        replace_file(&tmp_path, target).map_err(|e| SyncError::io_path(target, e))?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
        return write_result;
    }

    if let Some(t) = tracker {
        t.record_write(target, bytes);
    }

    Ok(())
}

/// Read a file's DACL and compare it with the owner-only DACL (Windows only).
#[cfg(windows)]
pub use crate::platform::{DaclAudit, verify_owner_only_dacl};
