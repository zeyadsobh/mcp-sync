//! Three-way reconciliation of a single server across the manifest and every
//! present client.

use super::{ChangeAction, Conflict};
use crate::model::{
    ClientId, ClientServerEntry, PeerId, ServerSpec, Transport, client_projected_shared_fp, ext_fp,
    manifest_shared_fp, transports_compatible_between_clients, transports_compatible_for_client,
};
use crate::state::ServerState;
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet};

pub(super) enum ServerDecision {
    Keep(ServerSpec, Vec<ChangeAction>),
    Delete(Vec<ChangeAction>),
    Conflict(Conflict),
}

pub(super) fn reconcile_single_server(
    name: &str,
    manifest_spec: Option<&ServerSpec>,
    base_state: Option<&ServerState>,
    present_clients: &BTreeSet<ClientId>,
    client_servers: &BTreeMap<ClientId, BTreeMap<String, ClientServerEntry>>,
    is_bootstrap: bool,
    prefer: Option<PeerId>,
) -> ServerDecision {
    let client_entries: BTreeMap<ClientId, &ClientServerEntry> = present_clients
        .iter()
        .filter_map(|&cid| Some((cid, client_servers.get(&cid)?.get(name)?)))
        .collect();

    // First run: the manifest wins for the servers it has.
    if is_bootstrap {
        return match manifest_spec {
            Some(ms) => ServerDecision::Keep(ms.clone(), Vec::new()),
            None => adopt_new_server_from_clients(name, &client_entries, prefer),
        };
    }

    // New since the last sync.
    let Some(base) = base_state else {
        return match (manifest_spec, client_entries.is_empty()) {
            (Some(ms), true) => ServerDecision::Keep(
                ms.clone(),
                vec![action(
                    PeerId::Manifest,
                    name,
                    format!("materialize new manifest server '{name}'"),
                )],
            ),
            (None, false) => adopt_new_server_from_clients(name, &client_entries, prefer),
            (Some(ms), false) => {
                merge_manifest_with_added_clients(name, ms, &client_entries, prefer)
            }
            (None, true) => ServerDecision::Delete(Vec::new()),
        };
    };

    let Some(ms) = manifest_spec else {
        return deleted_from_manifest(name, base, &client_entries, prefer);
    };

    let tracked = Tracked {
        name,
        ms,
        base,
        entries: &client_entries,
        prefer,
        changes: PeerChanges::classify(base, present_clients, &client_entries),
        manifest_shared_changed: manifest_shared_fp(&ms.transport) != base.manifest_fp,
        manifest_enabled_changed: ms.enabled != base.enabled,
    };
    tracked.merge().unwrap_or_else(ServerDecision::Conflict)
}

fn action(peer: PeerId, server: &str, summary: String) -> ChangeAction {
    ChangeAction {
        peer,
        server: Some(server.to_string()),
        summary,
    }
}

fn conflict(server: &str, field: &str, peers: Vec<PeerId>, detail: String) -> Conflict {
    Conflict {
        server: server.to_string(),
        field: field.to_string(),
        peers,
        detail,
    }
}

/// Whether a client's entry differs from what the ledger says it was given.
fn client_edited(base: &ServerState, cid: ClientId, entry: &ClientServerEntry) -> bool {
    let Some(bp) = base.peer_fps.get(&cid) else {
        return true;
    };
    if !bp.expected_present {
        return true;
    }
    let s_fp = client_projected_shared_fp(&entry.transport, cid);
    let e_fp = ext_fp(&entry.ext, cid);
    bp.shared_fp.as_deref() != Some(s_fp.as_str())
        || bp.ext_fp.as_deref() != Some(e_fp.as_str())
        || (bp.enabled.is_some() && entry.enabled != bp.enabled)
}

/// A tracked server deleted from the manifest: deleted everywhere, unless a client
/// edited it meanwhile, which is a conflict.
fn deleted_from_manifest(
    name: &str,
    base: &ServerState,
    client_entries: &BTreeMap<ClientId, &ClientServerEntry>,
    prefer: Option<PeerId>,
) -> ServerDecision {
    let editing: Vec<ClientId> = client_entries
        .iter()
        .filter(|(cid, entry)| client_edited(base, **cid, entry))
        .map(|(cid, _)| *cid)
        .collect();

    if editing.is_empty() {
        return ServerDecision::Delete(vec![action(
            PeerId::Manifest,
            name,
            format!("delete server '{name}' removed from manifest.toml"),
        )]);
    }
    if prefer == Some(PeerId::Manifest) {
        return ServerDecision::Delete(vec![action(
            PeerId::Manifest,
            name,
            format!("delete server '{name}' (--prefer manifest over client edits)"),
        )]);
    }
    if let Some(pref) = prefer
        && let Some(pref_cid) = pref.as_client()
        && let Some(entry) = client_entries.get(&pref_cid)
    {
        return ServerDecision::Keep(
            ServerSpec::from_client_entry(pref_cid, entry),
            vec![action(
                pref,
                name,
                format!("keep server '{name}' from {pref_cid} (--prefer {pref_cid})"),
            )],
        );
    }

    let mut peers = vec![PeerId::Manifest];
    peers.extend(editing.into_iter().map(PeerId::from));
    ServerDecision::Conflict(conflict(
        name,
        "delete/edit",
        peers,
        "server was deleted in manifest.toml while concurrently edited in client(s) (use --prefer <peer>)"
            .into(),
    ))
}

/// How each present client's entry moved since the last sync.
#[derive(Default)]
struct PeerChanges {
    deleted: Vec<ClientId>,
    added: Vec<ClientId>,
    shared: Vec<ClientId>,
    ext: Vec<ClientId>,
    enabled: Vec<ClientId>,
}

impl PeerChanges {
    fn classify(
        base: &ServerState,
        present_clients: &BTreeSet<ClientId>,
        entries: &BTreeMap<ClientId, &ClientServerEntry>,
    ) -> Self {
        let mut changes = Self::default();
        for &cid in present_clients {
            match (base.peer_fps.get(&cid), entries.get(&cid)) {
                // Expected there and gone: removed in the client.
                (Some(bp), None) if bp.expected_present => changes.deleted.push(cid),
                (Some(bp), Some(entry)) if bp.expected_present => {
                    let s_fp = client_projected_shared_fp(&entry.transport, cid);
                    if bp.shared_fp.as_deref() != Some(s_fp.as_str()) {
                        changes.shared.push(cid);
                    }
                    let e_fp = ext_fp(&entry.ext, cid);
                    if bp.ext_fp.as_deref() != Some(e_fp.as_str()) {
                        changes.ext.push(cid);
                    }
                    if bp.enabled.is_some() && entry.enabled != bp.enabled {
                        changes.enabled.push(cid);
                    }
                }
                // Not expected there (not on its list, or disabled where the client has
                // no disable flag) but there now, or in a newly installed client:
                // added in the client.
                (Some(_), Some(_)) | (None, Some(_)) => changes.added.push(cid),
                // Expected absent and absent, or newly installed without it: nothing.
                _ => {}
            }
        }
        changes
    }
}

/// A server in the manifest that the ledger already tracks: merge every peer's change.
struct Tracked<'a> {
    name: &'a str,
    ms: &'a ServerSpec,
    base: &'a ServerState,
    entries: &'a BTreeMap<ClientId, &'a ClientServerEntry>,
    prefer: Option<PeerId>,
    changes: PeerChanges,
    manifest_shared_changed: bool,
    manifest_enabled_changed: bool,
}

impl Tracked<'_> {
    fn merge(&self) -> Result<ServerDecision, Conflict> {
        let mut actions = Vec::new();
        let (clients, divergent) = self.merge_clients(&mut actions)?;
        if clients.is_empty() {
            let name = self.name;
            actions.push(action(
                PeerId::Manifest,
                name,
                format!("delete server '{name}' because clients became empty"),
            ));
            return Ok(ServerDecision::Delete(actions));
        }
        let transport = self.merge_transport(&clients, &divergent, &mut actions)?;
        let enabled = self.merge_enabled(&clients, &mut actions)?;
        let ext = self.merge_ext(&clients, &mut actions)?;

        if self.ms.clients != self.base.clients && actions.is_empty() {
            let name = self.name;
            actions.push(action(
                PeerId::Manifest,
                name,
                format!("sync manifest client membership change for '{name}'"),
            ));
        }
        Ok(ServerDecision::Keep(
            ServerSpec {
                clients,
                enabled,
                transport,
                ext,
            },
            actions,
        ))
    }

    fn manifest_ext_changed(&self, cid: ClientId) -> bool {
        let cur = self
            .ms
            .ext
            .get(&cid)
            .filter(|m| !m.is_empty())
            .map(|m| ext_fp(m, cid));
        cur.as_deref() != self.base.manifest_ext_fps.get(&cid).map(String::as_str)
    }

    /// The server's client list after removals and additions in clients. Also returns
    /// the added clients whose entry differs from the manifest's.
    fn merge_clients(
        &self,
        actions: &mut Vec<ChangeAction>,
    ) -> Result<(BTreeSet<ClientId>, Vec<ClientId>), Conflict> {
        let (name, ms, prefer) = (self.name, self.ms, self.prefer);
        let mut clients = ms.clients.clone();

        for &cid in &self.changes.deleted {
            let manifest_touched = self.manifest_shared_changed
                || self.manifest_enabled_changed
                || self.manifest_ext_changed(cid);
            if manifest_touched && ms.clients.contains(&cid) {
                match prefer {
                    // Keep `cid` and push the manifest's edit.
                    Some(PeerId::Manifest) => {}
                    Some(p) if p == PeerId::from(cid) => {
                        clients.remove(&cid);
                        actions.push(action(
                            p,
                            name,
                            format!("remove '{cid}' from server '{name}' clients (--prefer {cid})"),
                        ));
                    }
                    _ => {
                        return Err(conflict(
                            name,
                            "delete/edit",
                            vec![PeerId::Manifest, PeerId::from(cid)],
                            format!(
                                "server was removed from {cid} while concurrently edited in manifest.toml (use --prefer <peer>)"
                            ),
                        ));
                    }
                }
            } else if clients.remove(&cid) {
                actions.push(action(
                    PeerId::from(cid),
                    name,
                    format!("remove '{cid}' from server '{name}' clients"),
                ));
            }
        }

        let mut divergent = Vec::new();
        for &cid in &self.changes.added {
            // The manifest removed `cid` in the same pass: a membership conflict.
            if self.base.clients.contains(&cid) && !ms.clients.contains(&cid) {
                match prefer {
                    Some(PeerId::Manifest) => {}
                    Some(p) if p == PeerId::from(cid) => {
                        clients.insert(cid);
                    }
                    _ => {
                        return Err(conflict(
                            name,
                            "clients",
                            vec![PeerId::Manifest, PeerId::from(cid)],
                            format!(
                                "manifest.toml removed '{cid}' while {cid} added server '{name}' (use --prefer <peer>)"
                            ),
                        ));
                    }
                }
                continue;
            }
            if clients.insert(cid) {
                actions.push(action(
                    PeerId::from(cid),
                    name,
                    format!("add '{cid}' to server '{name}' clients"),
                ));
            }
            if !transports_compatible_for_client(&ms.transport, &self.entries[&cid].transport, cid)
            {
                divergent.push(cid);
            }
        }
        Ok((clients, divergent))
    }

    /// The shared transport fields. Each peer that changed them (and each added client
    /// whose entry differs, against the manifest) proposes a value; they must agree.
    fn merge_transport(
        &self,
        clients: &BTreeSet<ClientId>,
        divergent: &[ClientId],
        actions: &mut Vec<ChangeAction>,
    ) -> Result<Transport, Conflict> {
        let (name, ms, prefer) = (self.name, self.ms, self.prefer);
        let from_client = |cid: ClientId| {
            ms.transport
                .merge_from_client(&self.entries[&cid].transport, cid)
        };

        let mut changers: Vec<(PeerId, Transport)> = Vec::new();
        if self.manifest_shared_changed {
            changers.push((PeerId::Manifest, ms.transport.clone()));
        }
        for &cid in self.changes.shared.iter().filter(|c| clients.contains(c)) {
            changers.push((PeerId::from(cid), from_client(cid)));
        }
        for &cid in divergent.iter().filter(|c| clients.contains(c)) {
            // The existing manifest entry is a party too.
            if !self.manifest_shared_changed {
                changers.push((PeerId::Manifest, ms.transport.clone()));
            }
            changers.push((PeerId::from(cid), from_client(cid)));
        }

        let peers = || changers.iter().map(|(p, _)| *p).collect::<Vec<_>>();
        match changers.as_slice() {
            [] => Ok(ms.transport.clone()),
            [(peer, tr)] => {
                if *peer != PeerId::Manifest {
                    actions.push(action(
                        *peer,
                        name,
                        format!("propagate shared field edit on '{name}' from {peer}"),
                    ));
                }
                Ok(tr.clone())
            }
            [(_, first), rest @ ..] => {
                let first_fp = manifest_shared_fp(first);
                if rest
                    .iter()
                    .all(|(_, tr)| manifest_shared_fp(tr) == first_fp)
                {
                    return Ok(first.clone());
                }
                let Some(pref) = prefer else {
                    return Err(conflict(
                        name,
                        "shared",
                        peers(),
                        "simultaneous conflicting shared field edits (use --prefer <peer> to resolve)"
                            .into(),
                    ));
                };
                if let Some((_, tr)) = changers.iter().find(|(p, _)| *p == pref) {
                    actions.push(action(
                        pref,
                        name,
                        format!("resolve shared field conflict on '{name}' with --prefer {pref}"),
                    ));
                    return Ok(tr.clone());
                }
                if pref == PeerId::Manifest {
                    return Ok(ms.transport.clone());
                }
                match pref.as_client().filter(|c| self.entries.contains_key(c)) {
                    Some(cid) => Ok(from_client(cid)),
                    None => Err(conflict(
                        name,
                        "shared",
                        peers(),
                        format!(
                            "--prefer {pref} cannot resolve conflict because {pref} does not have server '{name}'"
                        ),
                    )),
                }
            }
        }
    }

    /// The enabled flag. An added client that brings a disabled server back enabled
    /// counts as an edit against the manifest.
    fn merge_enabled(
        &self,
        clients: &BTreeSet<ClientId>,
        actions: &mut Vec<ChangeAction>,
    ) -> Result<bool, Conflict> {
        let (name, ms) = (self.name, self.ms);
        let mut changers: Vec<(PeerId, bool)> = Vec::new();
        if self.manifest_enabled_changed {
            changers.push((PeerId::Manifest, ms.enabled));
        }
        for &cid in self.changes.enabled.iter().filter(|c| clients.contains(c)) {
            if let Some(en) = self.entries[&cid].enabled {
                changers.push((PeerId::from(cid), en));
            }
        }
        for &cid in self.changes.added.iter().filter(|c| clients.contains(c)) {
            let en = self.entries[&cid].enabled.unwrap_or(true);
            if !ms.enabled && en {
                if !self.manifest_enabled_changed {
                    changers.push((PeerId::Manifest, ms.enabled));
                }
                changers.push((PeerId::from(cid), en));
            }
        }

        let Some(&(peer, first)) = changers.first() else {
            return Ok(ms.enabled);
        };
        if changers.iter().all(|(_, en)| *en == first) {
            if peer != PeerId::Manifest {
                actions.push(action(
                    peer,
                    name,
                    format!("set enabled={first} on '{name}' from {peer}"),
                ));
            }
            return Ok(first);
        }
        if let Some(pref) = self.prefer
            && let Some((_, en)) = changers.iter().find(|(p, _)| *p == pref)
        {
            return Ok(*en);
        }
        Err(conflict(
            name,
            "enabled",
            changers.iter().map(|(p, _)| *p).collect(),
            "simultaneous conflicting enabled state edits (use --prefer <peer>)".into(),
        ))
    }

    /// Each client's `ext` block. A client edit wins unless the manifest also changed
    /// that block differently.
    fn merge_ext(
        &self,
        clients: &BTreeSet<ClientId>,
        actions: &mut Vec<ChangeAction>,
    ) -> Result<BTreeMap<ClientId, BTreeMap<String, JsonValue>>, Conflict> {
        let (name, ms, prefer) = (self.name, self.ms, self.prefer);
        let mut ext = ms.ext.clone();
        let mut take = |cid: ClientId, entry: &ClientServerEntry| {
            if entry.ext.is_empty() {
                ext.remove(&cid);
            } else {
                ext.insert(cid, entry.ext.clone());
            }
        };

        for &cid in clients {
            let Some(entry) = self.entries.get(&cid) else {
                continue;
            };
            let m_changed = self.manifest_ext_changed(cid);
            let c_changed = self.changes.ext.contains(&cid);
            let c_added = self.changes.added.contains(&cid);

            let detail = if c_changed && !m_changed {
                take(cid, entry);
                actions.push(action(
                    PeerId::from(cid),
                    name,
                    format!("update ext.{cid} for '{name}' from {cid}"),
                ));
                continue;
            } else if c_changed {
                if ext_fp(&ms.ext_for(cid), cid) == ext_fp(&entry.ext, cid) {
                    continue;
                }
                format!("simultaneous conflicting ext.{cid} edits (use --prefer <peer>)")
            } else if c_added && !entry.ext.is_empty() {
                let manifest_ext = ms.ext_for(cid);
                if manifest_ext.is_empty() {
                    take(cid, entry);
                    continue;
                }
                if ext_fp(&manifest_ext, cid) == ext_fp(&entry.ext, cid) {
                    continue;
                }
                format!("divergent ext.{cid} on added client {cid} (use --prefer <peer>)")
            } else {
                continue;
            };

            match prefer {
                Some(PeerId::Manifest) => {}
                Some(p) if p == PeerId::from(cid) => take(cid, entry),
                _ => {
                    return Err(conflict(
                        name,
                        &format!("ext.{cid}"),
                        vec![PeerId::Manifest, PeerId::from(cid)],
                        detail,
                    ));
                }
            }
        }
        Ok(ext)
    }
}

/// A server that only clients have: adopt it into the manifest if their entries agree.
fn adopt_new_server_from_clients(
    name: &str,
    client_entries: &BTreeMap<ClientId, &ClientServerEntry>,
    prefer: Option<PeerId>,
) -> ServerDecision {
    let entries: Vec<(ClientId, &ClientServerEntry)> =
        client_entries.iter().map(|(&c, &e)| (c, e)).collect();
    let Some(&(first_client, first_entry)) = entries.first() else {
        return ServerDecision::Delete(Vec::new());
    };

    let compatible = entries.iter().enumerate().all(|(i, (ca, ea))| {
        entries[i + 1..].iter().all(|(cb, eb)| {
            transports_compatible_between_clients(&ea.transport, *ca, &eb.transport, *cb)
                && !matches!((ea.enabled, eb.enabled), (Some(a), Some(b)) if a != b)
        })
    });
    let (transport, enabled) = if compatible {
        // The richest entry: one whose client also stores auth and the remote transport.
        let richest = entries
            .iter()
            .max_by_key(|(c, _)| (c.stores_auth(), c.stores_remote_transport()))
            .map_or(first_entry, |(_, e)| *e);
        let enabled = entries.iter().find_map(|(_, e)| e.enabled).unwrap_or(true);
        (richest.transport.clone(), enabled)
    } else if let Some(entry) = prefer
        .and_then(PeerId::as_client)
        .and_then(|c| client_entries.get(&c))
    {
        (entry.transport.clone(), entry.enabled.unwrap_or(true))
    } else {
        return ServerDecision::Conflict(conflict(
            name,
            "shared",
            entries.iter().map(|(c, _)| PeerId::from(*c)).collect(),
            "new server added in multiple clients with divergent configs (use --prefer <peer>)"
                .into(),
        ));
    };

    let clients: BTreeSet<ClientId> = client_entries.keys().copied().collect();
    let ext = entries
        .iter()
        .filter(|(_, e)| !e.ext.is_empty())
        .map(|(c, e)| (*c, e.ext.clone()))
        .collect();
    let names: Vec<&str> = clients.iter().map(|c| c.as_str()).collect();
    let summary = format!(
        "adopt new server '{name}' from [{}] into manifest.toml",
        names.join(", ")
    );
    ServerDecision::Keep(
        ServerSpec {
            clients,
            enabled,
            transport,
            ext,
        },
        vec![action(PeerId::from(first_client), name, summary)],
    )
}

/// A server new to both the manifest and some clients since the last sync.
fn merge_manifest_with_added_clients(
    name: &str,
    ms: &ServerSpec,
    client_entries: &BTreeMap<ClientId, &ClientServerEntry>,
    prefer: Option<PeerId>,
) -> ServerDecision {
    let mut spec = ms.clone();
    let mut divergent: Vec<ClientId> = Vec::new();
    for (&cid, &entry) in client_entries {
        spec.clients.insert(cid);
        if !transports_compatible_for_client(&ms.transport, &entry.transport, cid) {
            divergent.push(cid);
        } else if !entry.ext.is_empty() && !spec.ext.contains_key(&cid) {
            spec.ext.insert(cid, entry.ext.clone());
        }
    }

    if divergent.is_empty() {
        let summary = format!("merge matching server '{name}' across manifest and client(s)");
        return ServerDecision::Keep(spec, vec![action(PeerId::Manifest, name, summary)]);
    }
    if prefer == Some(PeerId::Manifest) {
        let summary = format!("resolve divergent new server '{name}' with --prefer manifest");
        return ServerDecision::Keep(spec, vec![action(PeerId::Manifest, name, summary)]);
    }
    if let Some(pref) = prefer
        && let Some(pref_cid) = pref.as_client()
        && let Some(entry) = client_entries.get(&pref_cid)
    {
        if !entry.ext.is_empty() {
            spec.ext.insert(pref_cid, entry.ext.clone());
        }
        spec.enabled = entry.enabled.unwrap_or(ms.enabled);
        spec.transport = ms.transport.merge_from_client(&entry.transport, pref_cid);
        let summary = format!("resolve divergent new server '{name}' with --prefer {pref_cid}");
        return ServerDecision::Keep(spec, vec![action(pref, name, summary)]);
    }

    let mut peers = vec![PeerId::Manifest];
    peers.extend(divergent.into_iter().map(PeerId::from));
    ServerDecision::Conflict(conflict(
        name,
        "shared",
        peers,
        "server exists in manifest.toml and client(s) with divergent transport fields (use --prefer <peer>)"
            .into(),
    ))
}
