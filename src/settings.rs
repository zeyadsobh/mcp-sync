//! User settings for mcp-sync itself, stored in `<data dir>/config.toml`.
//!
//! The daemon reads the same file, so a setting made with the CLI also applies to the
//! background watcher. The file is optional; a missing file means all defaults.

use crate::error::{Result, SyncError, describe_toml_error};
use crate::fs_atomic::atomic_write_if_changed;
use crate::vault::SecretStoreKind;
use std::path::Path;
use toml_edit::{DocumentMut, value};

const SECRET_STORE_KEY: &str = "secret_store";

/// Settings read from `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    /// Where secrets are kept. Defaults to the OS secret store.
    pub secret_store: SecretStoreKind,
}

impl Settings {
    /// Load settings from `path`. A missing file gives the defaults.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = match std::fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(SyncError::io_path(path, e)),
        };
        let doc: DocumentMut = raw.parse().map_err(|e| {
            SyncError::Settings(format!(
                "{}: {}",
                path.display(),
                describe_toml_error(&raw, &e)
            ))
        })?;
        let secret_store = match doc.get(SECRET_STORE_KEY) {
            None => SecretStoreKind::default(),
            Some(item) => item
                .as_str()
                .ok_or_else(|| {
                    SyncError::Settings(format!(
                        "{}: '{SECRET_STORE_KEY}' must be a string",
                        path.display()
                    ))
                })?
                .parse()
                .map_err(|e| SyncError::Settings(format!("{}: {e}", path.display())))?,
        };
        Ok(Self { secret_store })
    }

    /// Set the secret store in `path`, keeping any other content and comments.
    /// Returns `true` if the file changed.
    pub fn save_secret_store(path: &Path, kind: SecretStoreKind) -> Result<bool> {
        let raw = match std::fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(SyncError::io_path(path, e)),
        };
        // A file that doesn't parse is replaced: this command is how you fix it.
        let mut doc: DocumentMut = raw.parse().unwrap_or_default();
        doc[SECRET_STORE_KEY] = value(kind.as_str());
        atomic_write_if_changed(path, doc.to_string().as_bytes(), false, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_is_default_and_save_keeps_comments() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("config.toml");
        assert_eq!(Settings::load(&path).unwrap(), Settings::default());

        std::fs::write(&path, "# my note\n").unwrap();
        assert!(Settings::save_secret_store(&path, SecretStoreKind::File).unwrap());
        assert!(!Settings::save_secret_store(&path, SecretStoreKind::File).unwrap());
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("# my note"), "comments must survive: {raw}");
        assert_eq!(
            Settings::load(&path).unwrap().secret_store,
            SecretStoreKind::File
        );
    }

    #[test]
    fn invalid_value_is_an_error() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, "secret_store = \"plain\"\n").unwrap();
        assert!(Settings::load(&path).is_err());
    }
}
