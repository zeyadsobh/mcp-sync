//! Flags shared by `mcp-sync` and `mcp-sync-daemon`. `daemon install` passes the ones
//! that were given on to the service.

use crate::error::Result;
use crate::paths::SyncPaths;
use crate::settings::Settings;
use crate::vault::{SecretStoreKind, SecretVault, open_secret_store};
use clap::Args;

#[derive(Debug, Clone, Default, Args)]
pub struct GlobalArgs {
    /// Where to keep secrets for this run: `os` (the OS secret store) or `file`
    /// (plain text, owner-only). Overrides the `secret store` setting.
    #[arg(
        long,
        env = "MCP_SYNC_SECRET_STORE",
        global = true,
        value_name = "STORE"
    )]
    pub secret_store: Option<SecretStoreKind>,
}

impl GlobalArgs {
    /// The secret store to use: the flag or variable if given, else the saved setting.
    pub fn secret_store_kind(&self, paths: &SyncPaths) -> Result<SecretStoreKind> {
        match self.secret_store {
            Some(kind) => Ok(kind),
            None => Ok(Settings::load(&paths.settings_path())?.secret_store),
        }
    }

    /// Open the secret store chosen by [`GlobalArgs::secret_store_kind`].
    pub fn open_vault(&self, paths: &SyncPaths) -> Result<Box<dyn SecretVault>> {
        let kind = self.secret_store_kind(paths)?;
        Ok(open_secret_store(kind, &paths.secrets_file_path()))
    }
}
