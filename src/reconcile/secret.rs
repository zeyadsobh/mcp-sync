//! Three-way reconciliation of secret values across the vault, the OpenClaw and
//! Hermes `.env` files, and literal-secret clients.

use super::{Resolution, Snapshot};
use crate::error::Result;
use crate::fs_atomic::WriteTracker;
use crate::model::{ClientId, PeerId};
use crate::secrets::{collect_transport_vars, update_env_file};
use crate::state::StateLedger;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub(super) enum SecretOutcome {
    Resolved(Option<String>),
    Conflict { peers: Vec<PeerId>, detail: String },
}

/// Every copy of one secret.
pub(super) struct SecretSources<'a> {
    /// The vault value's salted digest at the last sync.
    pub base_digest: Option<&'a String>,
    /// The vault is a different store than the one `base_digest` came from.
    pub vault_switched: bool,
    pub vault: Option<&'a str>,
    /// Placeholder clients' `.env` values, with each file's own digest at the last sync.
    pub env: Vec<(ClientId, Option<&'a String>, String)>,
    /// Values seen in literal-secret clients.
    pub clients: &'a [(PeerId, String)],
}

pub(super) fn reconcile_single_secret(
    var: &str,
    sources: &SecretSources<'_>,
    state: &StateLedger,
    is_bootstrap: bool,
    prefer: Option<PeerId>,
) -> SecretOutcome {
    let base_digest = sources.base_digest;
    let vault_switched = sources.vault_switched;
    let vault_val = sources.vault;
    let env_sources = sources.env.as_slice();
    let client_obs = sources.clients;

    let mut all_sources: Vec<(PeerId, String)> = Vec::new();
    if let Some(v) = vault_val {
        all_sources.push((PeerId::Manifest, v.to_string()));
    }
    for (cid, _, val) in env_sources {
        all_sources.push((PeerId::from(*cid), val.clone()));
    }
    for (p, v) in client_obs {
        all_sources.push((*p, v.clone()));
    }

    if all_sources.is_empty() {
        return SecretOutcome::Resolved(None);
    }

    let Some(base) = base_digest else {
        // First time tracking this variable.
        let distinct: BTreeSet<&str> = all_sources.iter().map(|(_, v)| v.as_str()).collect();
        if distinct.len() == 1 {
            return SecretOutcome::Resolved(Some(all_sources[0].1.clone()));
        }
        // `--prefer <peer>` overrides initial disagreement.
        if let Some(pref) = prefer
            && let Some((_, val)) = all_sources.iter().find(|(p, _)| *p == pref)
        {
            return SecretOutcome::Resolved(Some(val.clone()));
        }
        if is_bootstrap {
            if let Some(v) = vault_val {
                return SecretOutcome::Resolved(Some(v.to_string()));
            }
            let distinct_env: BTreeSet<&str> =
                env_sources.iter().map(|(_, _, v)| v.as_str()).collect();
            if distinct_env.len() == 1 {
                return SecretOutcome::Resolved(Some(env_sources[0].2.clone()));
            }
        }
        let peers: Vec<PeerId> = all_sources.iter().map(|(p, _)| *p).collect();
        return SecretOutcome::Conflict {
            peers,
            detail: format!("secret '{var}' has different initial values across peers"),
        };
    };

    // Normal 3-way reconciliation against each peer's baseline salted digest.
    let mut changed: Vec<(PeerId, String)> = Vec::new();
    if let Some(v) = vault_val
        && &state.hash_secret(var, v) != base
    {
        changed.push((PeerId::Manifest, v.to_string()));
    }
    // A newly selected store has no baseline of its own. If its value disagrees with
    // the copies that still match the baseline, make that a conflict rather than let
    // either side win silently.
    if vault_switched
        && let Some(v) = vault_val
        && &state.hash_secret(var, v) != base
    {
        let others_unchanged = env_sources
            .iter()
            .all(|(_, eb, ev)| &state.hash_secret(var, ev) == eb.unwrap_or(base))
            && client_obs
                .iter()
                .all(|(_, cv)| &state.hash_secret(var, cv) == base);
        // Also a conflict when nothing else holds the secret (for example the only
        // client is a placeholder one whose `.env` is gone): the digest still says the
        // new store's value is not the one last synced.
        if others_unchanged {
            // `--prefer <peer>` takes that peer's value into the new store.
            if let Some(pref) = prefer
                && let Some((_, val)) = all_sources.iter().find(|(p, _)| *p == pref)
            {
                return SecretOutcome::Resolved(Some(val.clone()));
            }
            let mut peers = vec![PeerId::Manifest];
            peers.extend(env_sources.iter().map(|(c, _, _)| PeerId::from(*c)));
            peers.extend(client_obs.iter().map(|(p, _)| *p));
            peers.dedup();
            return SecretOutcome::Conflict {
                peers,
                detail: format!(
                    "secret '{var}' in the newly selected secret store differs from the other copies; \
                     run `mcp-sync secret set {var}` or sync with --prefer <peer>"
                ),
            };
        }
    }
    for (cid, env_base_opt, val) in env_sources {
        let peer_base = env_base_opt.unwrap_or(base);
        if &state.hash_secret(var, val) != peer_base {
            changed.push((PeerId::from(*cid), val.clone()));
        }
    }
    for (peer, val) in client_obs {
        if &state.hash_secret(var, val) != base {
            changed.push((*peer, val.clone()));
        }
    }

    if changed.is_empty() {
        // No peer changed since its last synced snapshot; return current canonical value.
        let keep = vault_val
            .map(ToString::to_string)
            .or_else(|| {
                env_sources
                    .iter()
                    .find(|(_, _, v)| &state.hash_secret(var, v) == base)
                    .map(|(_, _, v)| v.clone())
            })
            .or_else(|| env_sources.first().map(|(_, _, v)| v.clone()))
            .or_else(|| client_obs.first().map(|(_, v)| v.clone()));
        return SecretOutcome::Resolved(keep);
    }

    let distinct_changed: BTreeSet<&str> = changed.iter().map(|(_, v)| v.as_str()).collect();
    if distinct_changed.len() == 1 {
        return SecretOutcome::Resolved(Some(changed[0].1.clone()));
    }

    // Multiple peers changed the same secret to DIFFERENT values.
    if let Some(pref) = prefer
        && let Some((_, val)) = all_sources.iter().find(|(p, _)| *p == pref)
    {
        return SecretOutcome::Resolved(Some(val.clone()));
    }

    let peers: Vec<PeerId> = changed.iter().map(|(p, _)| *p).collect();
    SecretOutcome::Conflict {
        peers,
        detail: format!(
            "secret '{var}' was modified to different values in multiple peers (use --prefer <peer> to resolve)"
        ),
    }
}

/// A placeholder client's `.env` state for the next ledger.
#[derive(Debug, Default)]
pub(super) struct EnvState {
    /// Variables mcp-sync manages in the file.
    pub managed: BTreeSet<String>,
    /// Salted digest of each managed value as written.
    pub digests: BTreeMap<String, String>,
}

pub(super) struct EnvOutcome {
    /// `(set, removed)` if the file changed (or would, in a dry run).
    pub counts: Option<(usize, usize)>,
    pub state: EnvState,
}

/// Bring `client`'s `.env` in line with the resolved secrets: set the variables its
/// servers use, and remove the ones mcp-sync added that nothing uses any more. Values
/// of conflicted secrets and servers are left alone. An absent client's file is never
/// touched; its ledger state is carried over.
pub(super) fn reconcile_placeholder_client_env(
    client: ClientId,
    env_path: &Path,
    snap: &Snapshot,
    res: &Resolution,
    dry_run: bool,
    tracker: Option<&mut WriteTracker>,
) -> Result<EnvOutcome> {
    let no_env = BTreeMap::new();
    let current_env = snap.env.get(&client).unwrap_or(&no_env);
    let no_vars = BTreeSet::new();
    let prev_managed = snap.prev.managed_env_vars.get(&client).unwrap_or(&no_vars);
    let no_digests = BTreeMap::new();
    let prev_env_digests = snap.prev.env_digests.get(&client).unwrap_or(&no_digests);
    let conflicted_server_names = &res.conflicted_servers;
    let conflicted_secrets = &res.conflicted_secrets;
    let resolved_secrets = &res.resolved_secrets;

    let mut needed_vars: BTreeSet<String> = BTreeSet::new();
    for (srv_name, spec) in &res.manifest.servers {
        if conflicted_server_names.contains(srv_name) {
            continue;
        }
        if spec.clients.contains(&client) {
            needed_vars.extend(collect_transport_vars(&spec.transport));
        }
    }

    // Keep any var referenced by a conflicted server for `client` so we never strip its `.env` key.
    let mut conflicted_client_vars: BTreeSet<String> = BTreeSet::new();
    for srv_name in conflicted_server_names {
        if let Some(spec) = res.manifest.servers.get(srv_name)
            && spec.clients.contains(&client)
        {
            conflicted_client_vars.extend(collect_transport_vars(&spec.transport));
        }
        if let Some(entry) = snap
            .client_servers
            .get(&client)
            .and_then(|m| m.get(srv_name))
        {
            conflicted_client_vars.extend(collect_transport_vars(&entry.transport));
        }
    }

    if !snap.present.contains(&client) {
        let digests = prev_env_digests
            .iter()
            .filter(|(var, _)| {
                needed_vars.contains(*var)
                    || conflicted_client_vars.contains(*var)
                    || prev_managed.contains(*var)
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let state = EnvState {
            managed: prev_managed.clone(),
            digests,
        };
        return Ok(EnvOutcome {
            counts: None,
            state,
        });
    }

    let mut next_managed = prev_managed.clone();
    let mut env_updates = BTreeMap::new();
    let mut env_removals = BTreeSet::new();

    for var in &needed_vars {
        if conflicted_secrets.contains_key(var) {
            continue;
        }
        if let Some(val) = resolved_secrets.get(var) {
            if current_env.get(var) != Some(val) {
                env_updates.insert(var.clone(), val.clone());
            }
            next_managed.insert(var.clone());
        }
    }

    for managed in prev_managed {
        if !needed_vars.contains(managed)
            && !conflicted_client_vars.contains(managed)
            && !conflicted_secrets.contains_key(managed)
        {
            if current_env.contains_key(managed) {
                env_removals.insert(managed.clone());
            }
            next_managed.remove(managed);
        }
    }

    let mut change_counts = None;
    if !env_updates.is_empty() || !env_removals.is_empty() {
        let changed = if dry_run {
            true
        } else {
            update_env_file(env_path, &env_updates, &env_removals, tracker)?
        };
        if changed {
            change_counts = Some((env_updates.len(), env_removals.len()));
        }
    }

    let mut next_env_digests = BTreeMap::new();
    for var in &needed_vars {
        if conflicted_secrets.contains_key(var) {
            if let Some(old) = prev_env_digests.get(var) {
                next_env_digests.insert(var.clone(), old.clone());
            }
            continue;
        }
        if let Some(val) = resolved_secrets.get(var) {
            next_env_digests.insert(var.clone(), snap.prev.hash_secret(var, val));
        }
    }
    for var in &conflicted_client_vars {
        if !next_env_digests.contains_key(var)
            && let Some(old) = prev_env_digests.get(var)
        {
            next_env_digests.insert(var.clone(), old.clone());
        }
    }

    Ok(EnvOutcome {
        counts: change_counts,
        state: EnvState {
            managed: next_managed,
            digests: next_env_digests,
        },
    })
}
