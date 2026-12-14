//! The sync engine.
//!
//! [`reconcile`] runs one pass: it reads a `Snapshot`, decides every secret and
//! server into a `Resolution`, then writes. The per-item logic lives in submodules:
//!
//! - `normalize`: literal secrets in client entries become `${VAR}` templates;
//! - `secret`: each secret value is reconciled across vault, `.env` files and clients;
//! - `server`: each server is reconciled across the manifest and clients;
//! - `ledger`: the next `.mcp-sync-state.json` entry is computed.

mod ledger;
mod normalize;
mod secret;
mod server;

use crate::adapters::{ClientWriteContext, all_adapters};
use crate::error::Result;
use crate::fs_atomic::WriteTracker;
use crate::manifest::{load_manifest, save_manifest};
use crate::model::{ClientId, ClientServerEntry, Manifest, PeerId, ServerSpec};
use crate::paths::SyncPaths;
use crate::secrets::{
    check_server_plaintext_guard, collect_manifest_var_refs, collect_transport_vars, read_env_file,
};
use crate::state::StateLedger;
use crate::vault::{CachingVault, DryRunVault, SecretVault};
use ledger::compute_server_state;
use normalize::Normalizer;
use secret::{
    EnvState, SecretOutcome, SecretSources, reconcile_placeholder_client_env,
    reconcile_single_secret,
};
use server::{ServerDecision, reconcile_single_server};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Options controlling a single reconciliation pass.
#[derive(Debug, Default, Clone)]
pub struct SyncOptions {
    pub dry_run: bool,
    pub prefer: Option<PeerId>,
    /// Secrets whose vault value was just set explicitly (`secret set`). After a store
    /// switch their vault value wins instead of being checked against the old copies.
    pub authoritative_vault: std::collections::BTreeSet<String>,
    /// Set when the caller already holds the [`SyncLock`] (for example `secret set`,
    /// which locks across its vault write and the sync that follows).
    pub lock_held: bool,
    /// Checked while waiting for the [`SyncLock`]; when it becomes true the wait is
    /// abandoned. The watcher passes its stop flag so `daemon stop` isn't delayed by
    /// a long-running CLI sync.
    pub cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

/// An exclusive lock on `.mcp-sync.lock` next to the manifest and state ledger.
///
/// Every sync pass that writes takes it, so the daemon and a CLI command never
/// reconcile the same manifest at the same time.
/// Without it, the daemon could read a secret just before `secret set` changes it and
/// then write the old value back to the clients and the ledger.
pub struct SyncLock {
    _file: std::fs::File,
}

impl SyncLock {
    /// Wait for the lock.
    pub fn acquire(paths: &SyncPaths) -> Result<Self> {
        Self::acquire_cancellable(paths, None)?
            .ok_or_else(|| crate::error::SyncError::Daemon("sync lock wait was cancelled".into()))
    }

    /// Wait for the lock, giving up (`Ok(None)`) once `cancel` is set.
    pub fn acquire_cancellable(
        paths: &SyncPaths,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Option<Self>> {
        let path = paths.sync_lock_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| crate::error::SyncError::io_path(dir, e))?;
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| crate::error::SyncError::io_path(&path, e))?;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Some(Self { _file: file })),
                Err(std::fs::TryLockError::WouldBlock) => {}
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(crate::error::SyncError::io_path(&path, e));
                }
            }
            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                return Ok(None);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}

/// Unresolved conflict reported without silently clobbering any peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub server: String,
    pub field: String,
    pub peers: Vec<PeerId>,
    pub detail: String,
}

impl fmt::Display for Conflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let peers: Vec<&str> = self.peers.iter().map(|p| p.as_str()).collect();
        write!(
            f,
            "conflict on server '{}' ({}) between [{}]: {}",
            self.server,
            self.field,
            peers.join(", "),
            self.detail
        )
    }
}

/// Human-readable summary of a single change performed (or pending under dry-run).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeAction {
    pub peer: PeerId,
    pub server: Option<String>,
    pub summary: String,
}

/// Complete report returned by a reconciliation pass.
#[derive(Debug, Default, Clone)]
pub struct SyncReport {
    pub dry_run: bool,
    pub is_bootstrap: bool,
    pub client_presence: BTreeMap<ClientId, bool>,
    pub actions: Vec<ChangeAction>,
    pub conflicts: Vec<Conflict>,
    pub warnings: Vec<String>,
    pub missing_secrets: BTreeSet<String>,
    pub manifest_changed: bool,
    pub clients_changed: BTreeSet<ClientId>,
    /// Placeholder clients whose `.env` file changed.
    pub env_changed: BTreeSet<ClientId>,
    pub secrets_updated: BTreeSet<String>,
    pub secrets_deleted: BTreeSet<String>,
}

impl SyncReport {
    pub fn has_conflicts(&self) -> bool {
        !self.conflicts.is_empty()
    }

    pub fn has_changes(&self) -> bool {
        self.manifest_changed
            || !self.clients_changed.is_empty()
            || !self.env_changed.is_empty()
            || !self.secrets_updated.is_empty()
            || !self.secrets_deleted.is_empty()
            || !self.actions.is_empty()
    }
}

/// Everything one pass reads before deciding anything.
struct Snapshot {
    manifest: Manifest,
    prev: StateLedger,
    is_bootstrap: bool,
    present: BTreeSet<ClientId>,
    /// Each present client's servers, as read.
    client_servers: BTreeMap<ClientId, BTreeMap<String, ClientServerEntry>>,
    /// The `.env` of each present placeholder client.
    env: BTreeMap<ClientId, BTreeMap<String, String>>,
}

/// What the secret and server steps decided; the write steps act on it.
#[derive(Default)]
struct Resolution {
    manifest: Manifest,
    conflicted_servers: BTreeSet<String>,
    conflicted_secrets: BTreeMap<String, Conflict>,
    /// The value each non-conflicted secret should have everywhere.
    resolved_secrets: BTreeMap<String, String>,
    /// Vault writes, with the placeholder client whose `.env` supplied a value the
    /// vault didn't have.
    vault_writes: BTreeMap<String, (String, Option<ClientId>)>,
    /// Servers each client must drop.
    removed_from: BTreeMap<ClientId, BTreeSet<String>>,
    /// Each placeholder client's `.env` state for the next ledger.
    env_state: BTreeMap<ClientId, EnvState>,
}

/// Run one three-way sync of servers and secrets. See docs/architecture.md for the
/// rules.
pub fn reconcile(
    paths: &SyncPaths,
    vault: &dyn SecretVault,
    opts: &SyncOptions,
    mut tracker: Option<&mut WriteTracker>,
) -> Result<SyncReport> {
    // Dry runs only read, so they don't wait for a running sync. A cancelled wait (the
    // watcher is stopping) skips the pass.
    let _lock = if opts.dry_run || opts.lock_held {
        None
    } else {
        match SyncLock::acquire_cancellable(paths, opts.cancel.as_deref())? {
            Some(lock) => Some(lock),
            None => return Ok(SyncReport::default()),
        }
    };

    // Every read in this pass goes through one cache: the OS store is an IPC round
    // trip per call, and the same secret is read for the vault check, the ledger and
    // every literal-secret client.
    let cached_vault = CachingVault::new(vault);
    let dry_vault = DryRunVault::new(&cached_vault);
    let vault: &dyn SecretVault = if opts.dry_run {
        &dry_vault
    } else {
        &cached_vault
    };

    let snap = read_snapshot(paths)?;
    let mut report = SyncReport {
        dry_run: opts.dry_run,
        is_bootstrap: snap.is_bootstrap,
        client_presence: ClientId::ALL
            .iter()
            .map(|&c| (c, snap.present.contains(&c)))
            .collect(),
        ..Default::default()
    };

    let mut res = Resolution::default();
    let normalized = normalize_clients(&snap);
    reconcile_secrets(&snap, &normalized, vault, opts, &mut res)?;
    reconcile_servers(&snap, &normalized, opts.prefer, &mut res, &mut report);
    update_vault(&snap, &normalized, vault, &res, &mut report)?;
    update_env_files(
        paths,
        &snap,
        &mut res,
        opts.dry_run,
        &mut tracker,
        &mut report,
    )?;
    save_manifest_if_changed(paths, &snap, &res, opts.dry_run, &mut tracker, &mut report)?;
    write_clients(
        paths,
        &snap,
        &res,
        vault,
        opts.dry_run,
        &mut tracker,
        &mut report,
    )?;
    for missing in &report.missing_secrets {
        report.warnings.push(format!(
            "secret '{missing}' is not set in vault; run 'mcp-sync secret set {missing}'"
        ));
    }
    save_ledger(paths, &snap, res, vault, opts.dry_run, tracker, &report)?;
    Ok(report)
}

/// Load the manifest and ledger, and read every present client and its `.env`.
fn read_snapshot(paths: &SyncPaths) -> Result<Snapshot> {
    let manifest = load_manifest(&paths.manifest_path())?;
    let prev = StateLedger::load(&paths.state_path())?;
    let is_bootstrap = prev.is_none();
    let prev = match prev {
        Some(s) => s,
        None => StateLedger::new_random()?,
    };

    let mut present = BTreeSet::new();
    let mut client_servers = BTreeMap::new();
    for adapter in all_adapters() {
        if adapter.is_present(paths) {
            present.insert(adapter.id());
            client_servers.insert(adapter.id(), adapter.read(paths)?);
        }
    }
    let mut env = BTreeMap::new();
    for cid in ClientId::placeholder_clients() {
        if present.contains(&cid)
            && let Some(path) = paths.env_path(cid)
        {
            env.insert(cid, read_env_file(&path)?);
        }
    }
    Ok(Snapshot {
        manifest,
        prev,
        is_bootstrap,
        present,
        client_servers,
        env,
    })
}

/// The client entries with literal secrets mapped back to `${VAR}` templates, and the
/// variables the manifest and placeholder clients refer to.
struct Normalized {
    client_servers: BTreeMap<ClientId, BTreeMap<String, ClientServerEntry>>,
    /// Literal values seen in literal-secret clients, per variable.
    observations: BTreeMap<String, Vec<(PeerId, String)>>,
    /// Variables minted in this pass, per server.
    minted_by_server: BTreeMap<String, BTreeSet<String>>,
    /// Variables the manifest or a placeholder client refers to.
    referenced: BTreeSet<String>,
    /// Per placeholder client: variables its `.env` may hold for mcp-sync.
    env_vars: BTreeMap<ClientId, BTreeSet<String>>,
}

fn normalize_clients(snap: &Snapshot) -> Normalized {
    let mut referenced = BTreeSet::new();
    let mut env_vars: BTreeMap<ClientId, BTreeSet<String>> = BTreeMap::new();
    for cid in ClientId::placeholder_clients() {
        let vars = env_vars.entry(cid).or_default();
        if let Some(managed) = snap.prev.managed_env_vars.get(&cid) {
            vars.extend(managed.iter().cloned());
        }
        for spec in snap.manifest.servers.values() {
            if spec.clients.contains(&cid) {
                vars.extend(collect_transport_vars(&spec.transport));
            }
        }
        for entry in snap
            .client_servers
            .get(&cid)
            .into_iter()
            .flat_map(|m| m.values())
        {
            let entry_vars = collect_transport_vars(&entry.transport);
            referenced.extend(entry_vars.iter().cloned());
            vars.extend(entry_vars);
        }
    }
    for spec in snap.manifest.servers.values() {
        referenced.extend(collect_transport_vars(&spec.transport));
    }

    let mut known = referenced.clone();
    known.extend(snap.prev.secret_digests.keys().cloned());
    let mut normalizer = Normalizer::new(known);
    let mut client_servers = BTreeMap::new();
    for (&cid, entries) in &snap.client_servers {
        if cid.uses_placeholder_secrets() {
            client_servers.insert(cid, entries.clone());
            continue;
        }
        let normalized = entries
            .iter()
            .map(|(name, entry)| {
                let transport = normalizer.transport(
                    name,
                    cid,
                    &entry.transport,
                    snap.manifest.servers.get(name).map(|s| &s.transport),
                    snap.prev.servers.get(name).map(|s| &s.field_templates),
                );
                let entry = ClientServerEntry {
                    transport,
                    enabled: entry.enabled,
                    ext: entry.ext.clone(),
                };
                (name.clone(), entry)
            })
            .collect();
        client_servers.insert(cid, normalized);
    }
    Normalized {
        client_servers,
        observations: normalizer.observations,
        minted_by_server: normalizer.minted_by_server,
        referenced,
        env_vars,
    }
}

/// Decide each secret's value across the vault, the `.env` files and the literal-secret
/// clients.
fn reconcile_secrets(
    snap: &Snapshot,
    norm: &Normalized,
    vault: &dyn SecretVault,
    opts: &SyncOptions,
    res: &mut Resolution,
) -> Result<()> {
    let mut vars = norm.referenced.clone();
    vars.extend(norm.observations.keys().cloned());
    vars.extend(snap.prev.secret_digests.keys().cloned());

    // After `secret store os|file` (or a one-run `--secret-store`), the vault is a
    // different store than the one the ledger's vault hashes describe. Its values are
    // then not trusted as "unchanged": a stale value would otherwise look like the only
    // edit and be copied to every client.
    let store = vault.store_id();

    for var in &vars {
        let base_digest = snap.prev.secret_digests.get(var);
        let vault_val = vault.get(var)?;
        // A digest without a recorded store (a hand-edited ledger) counts as a
        // different store, the safe side.
        let vault_switched = base_digest.is_some()
            && snap.prev.vault_stores.get(var) != Some(&store)
            && !opts.authoritative_vault.contains(var);

        let env = ClientId::placeholder_clients()
            .filter(|cid| norm.env_vars[cid].contains(var))
            .filter_map(|cid| {
                let value = snap.env.get(&cid)?.get(var)?;
                let base = snap
                    .prev
                    .env_digests
                    .get(&cid)
                    .and_then(|d| d.get(var))
                    .or(base_digest);
                Some((cid, base, value.clone()))
            })
            .collect();
        let sources = SecretSources {
            base_digest,
            vault_switched,
            vault: vault_val.as_deref(),
            env,
            clients: norm.observations.get(var).map_or(&[], Vec::as_slice),
        };

        match reconcile_single_secret(var, &sources, &snap.prev, snap.is_bootstrap, opts.prefer) {
            SecretOutcome::Resolved(Some(val)) => {
                if vault_val.as_deref() != Some(val.as_str()) {
                    let seeded_from = if vault_val.is_none() {
                        sources
                            .env
                            .iter()
                            .find(|(_, _, ev)| ev == &val)
                            .map(|(cid, _, _)| *cid)
                    } else {
                        None
                    };
                    res.vault_writes
                        .insert(var.clone(), (val.clone(), seeded_from));
                }
                res.resolved_secrets.insert(var.clone(), val);
            }
            SecretOutcome::Resolved(None) => {}
            SecretOutcome::Conflict { peers, detail } => {
                let conflict = Conflict {
                    server: String::new(),
                    field: format!("secret:{var}"),
                    peers,
                    detail,
                };
                res.conflicted_secrets.insert(var.clone(), conflict);
            }
        }
    }
    Ok(())
}

/// Decide each server across the manifest and the clients. A server that uses a
/// conflicted secret is a conflict too.
fn reconcile_servers(
    snap: &Snapshot,
    norm: &Normalized,
    prefer: Option<PeerId>,
    res: &mut Resolution,
    report: &mut SyncReport,
) {
    let mut names: BTreeSet<&String> = snap.manifest.servers.keys().collect();
    names.extend(snap.prev.servers.keys());
    names.extend(norm.client_servers.values().flat_map(|m| m.keys()));

    for name in names {
        let manifest_spec = snap.manifest.servers.get(name);
        let mut vars = BTreeSet::new();
        if let Some(ms) = manifest_spec {
            vars.extend(collect_transport_vars(&ms.transport));
        }
        for entry in norm.client_servers.values().filter_map(|m| m.get(name)) {
            vars.extend(collect_transport_vars(&entry.transport));
        }
        let secret_conflicts: Vec<Conflict> = vars
            .iter()
            .filter_map(|v| res.conflicted_secrets.get(v))
            .map(|c| Conflict {
                server: name.clone(),
                ..c.clone()
            })
            .collect();
        if !secret_conflicts.is_empty() {
            report.conflicts.extend(secret_conflicts);
            keep_conflicted(name, manifest_spec, res);
            continue;
        }

        let decision = reconcile_single_server(
            name,
            manifest_spec,
            snap.prev.servers.get(name),
            &snap.present,
            &norm.client_servers,
            snap.is_bootstrap,
            prefer,
        );
        // Clients the server was on before this pass.
        let old_clients = snap
            .prev
            .servers
            .get(name)
            .map(|s| &s.clients)
            .or(manifest_spec.map(|s| &s.clients));
        match decision {
            ServerDecision::Keep(spec, actions) => {
                for &cid in old_clients.into_iter().flatten() {
                    if !spec.clients.contains(&cid) {
                        res.removed_from
                            .entry(cid)
                            .or_default()
                            .insert(name.clone());
                    }
                }
                report.actions.extend(actions);
                res.manifest.servers.insert(name.clone(), spec);
            }
            ServerDecision::Delete(actions) => {
                for &cid in old_clients.into_iter().flatten() {
                    res.removed_from
                        .entry(cid)
                        .or_default()
                        .insert(name.clone());
                }
                report.actions.extend(actions);
            }
            ServerDecision::Conflict(conflict) => {
                report.conflicts.push(conflict);
                keep_conflicted(name, manifest_spec, res);
            }
        }
    }
}

/// A conflicted server keeps its manifest entry unchanged.
fn keep_conflicted(name: &str, manifest_spec: Option<&ServerSpec>, res: &mut Resolution) {
    res.conflicted_servers.insert(name.to_string());
    if let Some(ms) = manifest_spec {
        res.manifest.servers.insert(name.to_string(), ms.clone());
    }
}

/// Write the decided secret values to the vault, and delete the secrets mcp-sync
/// tracked that no remaining server uses.
fn update_vault(
    snap: &Snapshot,
    norm: &Normalized,
    vault: &dyn SecretVault,
    res: &Resolution,
    report: &mut SyncReport,
) -> Result<()> {
    let referenced: BTreeSet<String> = collect_manifest_var_refs(&res.manifest.servers)
        .into_keys()
        .collect();
    // Variables minted only for a conflicted server that isn't in the manifest are
    // not stored: nothing would use them.
    let minted_for_unadopted: BTreeSet<&String> = res
        .conflicted_servers
        .iter()
        .filter(|s| !res.manifest.servers.contains_key(*s))
        .filter_map(|s| norm.minted_by_server.get(s))
        .flatten()
        .filter(|v| !referenced.contains(*v))
        .collect();

    for (var, (val, seeded_from)) in &res.vault_writes {
        if res.conflicted_secrets.contains_key(var)
            || minted_for_unadopted.contains(var)
            || !referenced.contains(var)
        {
            continue;
        }
        vault.set(var, val)?;
        report.secrets_updated.insert(var.clone());
        let summary = match seeded_from {
            Some(cid) => format!("seed vault secret '{var}' from {cid} .env"),
            None => format!("update vault secret '{var}'"),
        };
        report.actions.push(ChangeAction {
            peer: PeerId::Manifest,
            server: None,
            summary,
        });
    }

    for var in snap.prev.secret_digests.keys() {
        if referenced.contains(var) || res.conflicted_secrets.contains_key(var) {
            continue;
        }
        if vault.delete(var)? {
            report.secrets_deleted.insert(var.clone());
            report.actions.push(ChangeAction {
                peer: PeerId::Manifest,
                server: None,
                summary: format!("delete orphaned vault secret '{var}'"),
            });
        }
    }
    Ok(())
}

/// Update the `.env` of every present placeholder client, and record each one's state
/// for the next ledger.
fn update_env_files(
    paths: &SyncPaths,
    snap: &Snapshot,
    res: &mut Resolution,
    dry_run: bool,
    tracker: &mut Option<&mut WriteTracker>,
    report: &mut SyncReport,
) -> Result<()> {
    let mut next = BTreeMap::new();
    for cid in ClientId::placeholder_clients() {
        let Some(env_path) = paths.env_path(cid) else {
            continue;
        };
        let outcome = reconcile_placeholder_client_env(
            cid,
            &env_path,
            snap,
            res,
            dry_run,
            tracker.as_deref_mut(),
        )?;
        if let Some((set, removed)) = outcome.counts {
            report.env_changed.insert(cid);
            report.actions.push(ChangeAction {
                peer: PeerId::from(cid),
                server: None,
                summary: format!("update {cid} .env ({set} set, {removed} removed)"),
            });
        }
        next.insert(cid, outcome.state);
    }
    res.env_state = next;
    Ok(())
}

fn save_manifest_if_changed(
    paths: &SyncPaths,
    snap: &Snapshot,
    res: &Resolution,
    dry_run: bool,
    tracker: &mut Option<&mut WriteTracker>,
    report: &mut SyncReport,
) -> Result<()> {
    let path = paths.manifest_path();
    let needs_save =
        res.manifest != snap.manifest || (!path.exists() && !res.manifest.servers.is_empty());
    if !needs_save {
        return Ok(());
    }
    if dry_run {
        // save_manifest refuses plaintext secrets; a dry run must fail the same way.
        for (name, spec) in &res.manifest.servers {
            check_server_plaintext_guard("manifest.toml", name, &spec.transport)?;
        }
        report.manifest_changed = true;
    } else {
        report.manifest_changed = save_manifest(&path, &res.manifest, tracker.as_deref_mut())?;
    }
    Ok(())
}

/// Write every present client. A conflicted server keeps each client's own entry.
fn write_clients(
    paths: &SyncPaths,
    snap: &Snapshot,
    res: &Resolution,
    vault: &dyn SecretVault,
    dry_run: bool,
    tracker: &mut Option<&mut WriteTracker>,
    report: &mut SyncReport,
) -> Result<()> {
    let clean: BTreeMap<String, ServerSpec> = res
        .manifest
        .servers
        .iter()
        .filter(|(name, _)| !res.conflicted_servers.contains(*name))
        .map(|(n, s)| (n.clone(), s.clone()))
        .collect();
    let no_removals = BTreeSet::new();

    for adapter in all_adapters() {
        let cid = adapter.id();
        if !snap.present.contains(&cid) {
            continue;
        }
        let mut servers = clean.clone();
        for name in &res.conflicted_servers {
            if let Some(entry) = snap.client_servers.get(&cid).and_then(|m| m.get(name)) {
                servers.insert(name.clone(), ServerSpec::from_client_entry(cid, entry));
            }
        }
        let ctx = ClientWriteContext {
            paths,
            vault,
            servers: &servers,
            removed_servers: res.removed_from.get(&cid).unwrap_or(&no_removals),
            dry_run,
        };
        let outcome = adapter.write(&ctx, tracker.as_deref_mut())?;
        if outcome.changed {
            report.clients_changed.insert(cid);
            report.actions.push(ChangeAction {
                peer: PeerId::from(cid),
                server: None,
                summary: format!("write {cid} config"),
            });
        }
        report.warnings.extend(outcome.warnings);
        report.missing_secrets.extend(outcome.missing_secrets);
    }
    Ok(())
}

/// Build the next ledger and save it if anything changed (never in a dry run).
fn save_ledger(
    paths: &SyncPaths,
    snap: &Snapshot,
    res: Resolution,
    vault: &dyn SecretVault,
    dry_run: bool,
    tracker: Option<&mut WriteTracker>,
    report: &SyncReport,
) -> Result<()> {
    let prev = &snap.prev;
    let mut next = StateLedger {
        secret_salt: prev.secret_salt.clone(),
        servers: BTreeMap::new(),
        secret_digests: BTreeMap::new(),
        vault_stores: BTreeMap::new(),
        env_digests: BTreeMap::new(),
        managed_env_vars: BTreeMap::new(),
    };
    for (cid, state) in res.env_state {
        if !state.digests.is_empty() {
            next.env_digests.insert(cid, state.digests);
        }
        if !state.managed.is_empty() {
            next.managed_env_vars.insert(cid, state.managed);
        }
    }

    // A conflicted server keeps its previous state, whether or not it is still in the
    // manifest.
    for name in &res.conflicted_servers {
        if let Some(prev_srv) = prev.servers.get(name) {
            next.servers.insert(name.clone(), prev_srv.clone());
        }
    }
    for (name, spec) in &res.manifest.servers {
        if !res.conflicted_servers.contains(name) {
            let prev_peers = prev.servers.get(name).map(|s| &s.peer_fps);
            let state = compute_server_state(spec, &snap.present, prev_peers);
            next.servers.insert(name.clone(), state);
        }
    }

    // Salted digests only, each with the store it came from. A conflicted secret keeps
    // its old digest and store, so a stale value in a new store is never accepted by a
    // later plain sync.
    let store = vault.store_id();
    for var in collect_manifest_var_refs(&res.manifest.servers).keys() {
        if res.conflicted_secrets.contains_key(var) {
            if let Some(old) = prev.secret_digests.get(var) {
                next.secret_digests.insert(var.clone(), old.clone());
                if let Some(old_store) = prev.vault_stores.get(var) {
                    next.vault_stores.insert(var.clone(), old_store.clone());
                }
            }
        } else if let Some(val) = vault.get(var)? {
            next.secret_digests
                .insert(var.clone(), next.hash_secret(var, &val));
            next.vault_stores.insert(var.clone(), store.clone());
        }
    }

    let ledger_changed = next.secret_digests != prev.secret_digests
        || next.vault_stores != prev.vault_stores
        || next.env_digests != prev.env_digests
        || next.managed_env_vars != prev.managed_env_vars;
    let path = paths.state_path();
    let files_changed = report.manifest_changed
        || !report.clients_changed.is_empty()
        || !report.env_changed.is_empty()
        || !report.secrets_updated.is_empty()
        || !report.secrets_deleted.is_empty();
    if !dry_run && (snap.is_bootstrap || files_changed || ledger_changed || !path.exists()) {
        next.save(&path, tracker)?;
    }
    Ok(())
}
