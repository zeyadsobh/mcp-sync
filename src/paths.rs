use crate::model::ClientId;
use crate::platform;
use std::path::{Path, PathBuf};

/// Resolved filesystem paths for the canonical manifest, all 6 clients, and daemon runtime data.
#[derive(Debug, Clone)]
pub struct SyncPaths {
    pub home_dir: PathBuf,
    pub agents_dir: PathBuf,
    pub openclaw_home: PathBuf,
    pub hermes_home: PathBuf,
    pub data_dir: PathBuf,
}

impl SyncPaths {
    /// The current user's folders: the OS defaults from [`platform::default_dirs`].
    pub fn from_os() -> Self {
        let defaults = platform::default_dirs();
        Self {
            agents_dir: defaults.home.join(".agents"),
            openclaw_home: defaults.home.join(".openclaw"),
            hermes_home: defaults.hermes_home,
            data_dir: defaults.data_dir,
            home_dir: defaults.home,
        }
    }

    /// Build a fully isolated `SyncPaths` rooted inside a single directory (for tests).
    pub fn in_root(root: &Path) -> Self {
        let home_dir = root.join("home");
        let agents_dir = home_dir.join(".agents");
        let openclaw_home = home_dir.join(".openclaw");
        let hermes_home = root.join("hermes");
        let data_dir = root.join("data");
        Self {
            home_dir,
            agents_dir,
            openclaw_home,
            hermes_home,
            data_dir,
        }
    }

    pub fn manifest_path(&self) -> PathBuf {
        self.agents_dir.join("manifest.toml")
    }

    pub fn state_path(&self) -> PathBuf {
        self.agents_dir.join(".mcp-sync-state.json")
    }

    pub fn openclaw_dir(&self) -> &Path {
        &self.openclaw_home
    }

    pub fn openclaw_config_path(&self) -> PathBuf {
        self.openclaw_home.join("openclaw.json")
    }

    pub fn openclaw_env_path(&self) -> PathBuf {
        self.openclaw_home.join(".env")
    }

    pub fn hermes_dir(&self) -> &Path {
        &self.hermes_home
    }

    pub fn hermes_config_path(&self) -> PathBuf {
        self.hermes_home.join("config.yaml")
    }

    pub fn hermes_env_path(&self) -> PathBuf {
        self.hermes_home.join(".env")
    }

    /// The `.env` file of a placeholder-secret client (OpenClaw, Hermes).
    pub fn env_path(&self, client: ClientId) -> Option<PathBuf> {
        match client {
            ClientId::OpenClaw => Some(self.openclaw_env_path()),
            ClientId::Hermes => Some(self.hermes_env_path()),
            _ => None,
        }
    }

    pub fn hermes_tokens_dir(&self) -> PathBuf {
        self.hermes_home.join("mcp-tokens")
    }

    pub fn copilot_dir(&self) -> PathBuf {
        self.home_dir.join(".copilot")
    }

    pub fn copilot_mcp_config_path(&self) -> PathBuf {
        self.copilot_dir().join("mcp-config.json")
    }

    pub fn copilot_settings_path(&self) -> PathBuf {
        self.copilot_dir().join("settings.json")
    }

    pub fn claude_dir(&self) -> PathBuf {
        self.home_dir.join(".claude")
    }

    pub fn claude_config_path(&self) -> PathBuf {
        self.home_dir.join(".claude.json")
    }

    pub fn gemini_dir(&self) -> PathBuf {
        self.home_dir.join(".gemini")
    }

    pub fn agy_config_dir(&self) -> PathBuf {
        self.gemini_dir().join("config")
    }

    pub fn agy_cli_dir(&self) -> PathBuf {
        self.gemini_dir().join("antigravity-cli")
    }

    pub fn agy_config_path(&self) -> PathBuf {
        self.agy_config_dir().join("mcp_config.json")
    }

    pub fn codex_dir(&self) -> PathBuf {
        self.home_dir.join(".codex")
    }

    pub fn codex_config_path(&self) -> PathBuf {
        self.codex_dir().join("config.toml")
    }

    pub fn watch_lock_path(&self) -> PathBuf {
        self.data_dir.join("watch.lock")
    }

    /// Held for the length of every sync pass that writes, by the CLI and the daemon.
    /// It sits next to the manifest and ledger it protects.
    pub fn sync_lock_path(&self) -> PathBuf {
        self.agents_dir.join(".mcp-sync.lock")
    }

    pub fn log_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }

    /// mcp-sync's own settings (`config.toml`).
    pub fn settings_path(&self) -> PathBuf {
        self.data_dir.join("config.toml")
    }

    /// Secrets file used only when the plain-text file store is chosen.
    pub fn secrets_file_path(&self) -> PathBuf {
        self.data_dir.join("secrets.json")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads where the OS keeps the user's folders; never writes anywhere.
    #[test]
    fn os_layout_follows_the_documented_defaults() {
        let paths = SyncPaths::from_os();
        assert_eq!(paths.agents_dir, paths.home_dir.join(".agents"));
        assert_eq!(paths.openclaw_home, paths.home_dir.join(".openclaw"));
        assert!(paths.data_dir.ends_with("mcp-sync"));
        if cfg!(windows) {
            assert!(paths.hermes_home.ends_with("hermes"));
            assert_eq!(paths.hermes_home.parent(), paths.data_dir.parent());
        } else {
            assert_eq!(paths.hermes_home, paths.home_dir.join(".hermes"));
        }
        if cfg!(target_os = "macos") {
            assert!(
                paths
                    .data_dir
                    .to_string_lossy()
                    .contains("Library/Application Support")
            );
        }
    }
}
