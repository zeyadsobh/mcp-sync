use crate::error::{Result, SyncError};
use crate::fs_atomic::{WriteTracker, atomic_write};
use crate::model::ClientId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Persisted 3-way reconciliation state ledger (`.mcp-sync-state.json`).
///
/// NEVER stores plaintext secret values — only salted SHA-256 digests and structural fingerprints.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateLedger {
    pub secret_salt: String,
    pub servers: BTreeMap<String, ServerState>,
    pub secret_digests: BTreeMap<String, String>,
    /// Which secret store each entry of `secret_digests` was taken from (see
    /// `SecretVault::store_id`). Tracked per secret, so a store switch where only some
    /// secrets could be reconciled never attributes a digest to the wrong store.
    pub vault_stores: BTreeMap<String, String>,
    /// Per placeholder client: the salted digest of each value mcp-sync wrote to its
    /// `.env`.
    pub env_digests: BTreeMap<ClientId, BTreeMap<String, String>>,
    /// Per placeholder client: the `.env` variables mcp-sync manages, so it can remove
    /// its own entries later and leave the user's alone.
    pub managed_env_vars: BTreeMap<ClientId, BTreeSet<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerState {
    pub clients: BTreeSet<ClientId>,
    pub enabled: bool,
    pub manifest_fp: String,
    pub manifest_ext_fps: BTreeMap<ClientId, String>,
    pub peer_fps: BTreeMap<ClientId, PeerServerState>,
    /// Last-synced `${VAR}` placeholder templates per secret field (`"env:<k>"` / `"header:<k>"`).
    /// Never stores plaintext values; enables lossless reverse-mapping even when a server is
    /// deleted directly from `manifest.toml`.
    pub field_templates: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerServerState {
    pub expected_present: bool,
    pub shared_fp: Option<String>,
    pub ext_fp: Option<String>,
    pub enabled: Option<bool>,
}

impl StateLedger {
    /// Create a fresh empty ledger with a cryptographically random 32-byte hex salt.
    pub fn new_random() -> Result<Self> {
        let mut salt_bytes = [0u8; 32];
        getrandom::fill(&mut salt_bytes)
            .map_err(|e| SyncError::Vault(format!("failed to generate secret_salt: {e}")))?;
        Ok(Self {
            secret_salt: hex::encode(salt_bytes),
            servers: BTreeMap::new(),
            secret_digests: BTreeMap::new(),
            vault_stores: BTreeMap::new(),
            env_digests: BTreeMap::new(),
            managed_env_vars: BTreeMap::new(),
        })
    }

    /// Compute the salted SHA-256 digest of a secret value (never storing the secret itself).
    pub fn hash_secret(&self, var: &str, value: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.secret_salt.as_bytes());
        hasher.update(b":");
        hasher.update(var.as_bytes());
        hasher.update(b":");
        hasher.update(value.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Load state ledger from disk, returning `Ok(None)` if it does not yet exist (bootstrap mode).
    pub fn load(path: &Path) -> Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(path).map_err(|e| SyncError::io_path(path, e))?;
        let parsed: Self = serde_json::from_str(&raw).map_err(|e| {
            SyncError::InvalidManifest(format!("corrupted state ledger at {}: {e}", path.display()))
        })?;
        Ok(Some(parsed))
    }

    /// Save state ledger atomically with owner-only Windows NTFS DACL.
    pub fn save(&self, path: &Path, tracker: Option<&mut WriteTracker>) -> Result<()> {
        let mut json = serde_json::to_string_pretty(self)
            .map_err(|e| SyncError::InvalidManifest(format!("state serialize failed: {e}")))?;
        json.push('\n');
        atomic_write(path, json.as_bytes(), true, tracker)
    }
}
