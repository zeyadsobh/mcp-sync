pub mod agy;
pub mod claude;
pub mod codex;
pub mod copilot;
pub mod hermes;
pub mod openclaw;

mod json;

use crate::error::Result;
use crate::fs_atomic::{WriteTracker, atomic_write};
use crate::model::{ClientId, ClientServerEntry, ServerSpec};
use crate::paths::SyncPaths;
use crate::vault::SecretVault;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Context passed when writing a client's MCP configuration.
pub struct ClientWriteContext<'a> {
    pub paths: &'a SyncPaths,
    pub vault: &'a dyn SecretVault,
    /// Servers targeted for this client (already filtered or full manifest — adapters check
    /// `should_materialize` and record warnings for skipped servers like pure SSE on `agy`).
    pub servers: &'a BTreeMap<String, ServerSpec>,
    /// Server names that were previously managed by `mcp-sync` for this client and have now
    /// been removed from this client (used e.g. for Copilot `disabledMcpServers` cleanup).
    pub removed_servers: &'a BTreeSet<String>,
    pub dry_run: bool,
}

/// Outcome of writing a single client adapter.
#[derive(Debug, Default, Clone)]
pub struct ClientWriteOutcome {
    pub changed: bool,
    pub warnings: Vec<String>,
    pub missing_secrets: BTreeSet<String>,
}

/// Common interface implemented by all 6 MCP client adapters.
pub trait ClientAdapter: Send + Sync {
    fn id(&self) -> ClientId;

    /// Returns `true` when this client is installed/present on disk according to its
    /// missing-directory rules.
    fn is_present(&self, paths: &SyncPaths) -> bool;

    /// Read all active MCP servers currently configured in this client.
    fn read(&self, paths: &SyncPaths) -> Result<BTreeMap<String, ClientServerEntry>>;

    /// Materialize the desired servers into this client's config file(s).
    fn write(
        &self,
        ctx: &ClientWriteContext<'_>,
        tracker: Option<&mut WriteTracker>,
    ) -> Result<ClientWriteOutcome>;
}

/// Return all 6 adapters in canonical [`ClientId::ALL`] order.
pub fn all_adapters() -> Vec<Box<dyn ClientAdapter>> {
    vec![
        Box::new(openclaw::OpenClawAdapter),
        Box::new(hermes::HermesAdapter),
        Box::new(copilot::CopilotAdapter),
        Box::new(claude::ClaudeAdapter),
        Box::new(agy::AgyAdapter),
        Box::new(codex::CodexAdapter),
    ]
}

/// Write a client's rendered config if it differs from the file on disk (always skipped
/// in a dry run). Returns whether it differs.
fn write_if_changed(
    path: &Path,
    bytes: &[u8],
    owner_only: bool,
    dry_run: bool,
    tracker: Option<&mut WriteTracker>,
) -> Result<bool> {
    if std::fs::read(path).is_ok_and(|current| current == bytes) {
        return Ok(false);
    }
    if !dry_run {
        atomic_write(path, bytes, owner_only, tracker)?;
    }
    Ok(true)
}
