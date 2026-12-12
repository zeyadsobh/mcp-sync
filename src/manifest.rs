use crate::error::{Result, SyncError, describe_toml_error};
use crate::fs_atomic::{WriteTracker, atomic_write_if_changed};
use crate::model::{ClientId, Manifest, RemoteTransport, ServerSpec, Transport};
use crate::secrets::check_server_plaintext_guard;
use crate::toml_util::{
    json_to_toml_item, render, set_optional_str, set_string_array, set_string_table,
    sync_named_tables, toml_item_to_json,
};
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::str::FromStr;
use toml_edit::{Array, DocumentMut, Item, Table, value};

/// Load and strictly validate `manifest.toml`.
///
/// Returns an empty [`Manifest`] if `path` does not exist yet.
/// Refuses invalid schemas or unredacted plaintext secrets.
pub fn load_manifest(path: &Path) -> Result<Manifest> {
    if !path.exists() {
        return Ok(Manifest::default());
    }
    let raw = fs::read_to_string(path).map_err(|e| SyncError::io_path(path, e))?;
    parse_manifest_str(&raw)
}

pub fn parse_manifest_str(raw: &str) -> Result<Manifest> {
    let doc: DocumentMut = raw.parse().map_err(|e| {
        SyncError::InvalidManifest(format!(
            "invalid TOML syntax: {}",
            describe_toml_error(raw, &e)
        ))
    })?;

    let mut manifest = Manifest::default();
    let Some(servers_item) = doc.get("servers") else {
        return Ok(manifest);
    };
    let Some(servers_tbl) = servers_item.as_table() else {
        return Err(SyncError::InvalidManifest(
            "top-level 'servers' must be a TOML table".into(),
        ));
    };

    for (name, item) in servers_tbl.iter() {
        let Some(tbl) = item.as_table() else {
            return Err(SyncError::InvalidManifest(format!(
                "[servers.{name}] must be a TOML table"
            )));
        };
        let spec = parse_server_table(name, tbl)?;
        check_server_plaintext_guard("manifest.toml", name, &spec.transport)?;
        manifest.servers.insert(name.to_string(), spec);
    }

    Ok(manifest)
}

fn parse_server_table(name: &str, tbl: &Table) -> Result<ServerSpec> {
    // `clients` is strictly REQUIRED on every server.
    let clients_item = tbl.get("clients").ok_or_else(|| {
        SyncError::InvalidManifest(format!(
            "[servers.{name}] is missing required field 'clients'"
        ))
    })?;
    let clients_arr = clients_item.as_array().ok_or_else(|| {
        SyncError::InvalidManifest(format!(
            "[servers.{name}].clients must be an array of client IDs"
        ))
    })?;

    let mut clients = BTreeSet::new();
    for entry in clients_arr.iter() {
        let Some(s) = entry.as_str() else {
            return Err(SyncError::InvalidManifest(format!(
                "[servers.{name}].clients entries must be strings"
            )));
        };
        let cid = ClientId::from_str(s)
            .map_err(|e| SyncError::InvalidManifest(format!("[servers.{name}].clients: {e}")))?;
        clients.insert(cid);
    }

    let enabled = match tbl.get("enabled") {
        None => true,
        Some(item) => item.as_bool().ok_or_else(|| {
            SyncError::InvalidManifest(format!("[servers.{name}].enabled must be a boolean"))
        })?,
    };

    let has_command = tbl.contains_key("command");
    let has_url = tbl.contains_key("url");
    if has_command && has_url {
        return Err(SyncError::InvalidManifest(format!(
            "[servers.{name}] cannot specify both 'command' and 'url'"
        )));
    }
    if !has_command && !has_url {
        return Err(SyncError::InvalidManifest(format!(
            "[servers.{name}] must specify either 'command' (stdio) or 'url' (remote)"
        )));
    }

    let transport = if has_command {
        let command = tbl
            .get("command")
            .and_then(Item::as_str)
            .ok_or_else(|| {
                SyncError::InvalidManifest(format!("[servers.{name}].command must be a string"))
            })?
            .to_string();
        if command.trim().is_empty() {
            return Err(SyncError::InvalidManifest(format!(
                "[servers.{name}].command cannot be empty"
            )));
        }

        let args = match tbl.get("args") {
            None => Vec::new(),
            Some(item) => {
                let arr = item.as_array().ok_or_else(|| {
                    SyncError::InvalidManifest(format!(
                        "[servers.{name}].args must be an array of strings"
                    ))
                })?;
                let mut out = Vec::with_capacity(arr.len());
                for a in arr.iter() {
                    let s = a.as_str().ok_or_else(|| {
                        SyncError::InvalidManifest(format!(
                            "[servers.{name}].args elements must be strings"
                        ))
                    })?;
                    out.push(s.to_string());
                }
                out
            }
        };

        let cwd = match tbl.get("cwd") {
            None => None,
            Some(item) => Some(
                item.as_str()
                    .ok_or_else(|| {
                        SyncError::InvalidManifest(format!("[servers.{name}].cwd must be a string"))
                    })?
                    .to_string(),
            ),
        };

        let env = parse_string_map(tbl.get("env"), name, "env")?;

        Transport::Stdio {
            command,
            args,
            cwd,
            env,
        }
    } else {
        let url = tbl
            .get("url")
            .and_then(Item::as_str)
            .ok_or_else(|| {
                SyncError::InvalidManifest(format!("[servers.{name}].url must be a string"))
            })?
            .to_string();
        if url.trim().is_empty() {
            return Err(SyncError::InvalidManifest(format!(
                "[servers.{name}].url cannot be empty"
            )));
        }

        let remote_transport = match tbl.get("transport") {
            None => None,
            Some(item) => {
                let s = item.as_str().ok_or_else(|| {
                    SyncError::InvalidManifest(format!(
                        "[servers.{name}].transport must be a string"
                    ))
                })?;
                Some(RemoteTransport::from_str(s).map_err(|e| {
                    SyncError::InvalidManifest(format!("[servers.{name}].transport: {e}"))
                })?)
            }
        };

        let auth = match tbl.get("auth") {
            None => None,
            Some(item) => Some(
                item.as_str()
                    .ok_or_else(|| {
                        SyncError::InvalidManifest(format!(
                            "[servers.{name}].auth must be a string"
                        ))
                    })?
                    .to_string(),
            ),
        };

        let headers = parse_string_map(tbl.get("headers"), name, "headers")?;

        Transport::Remote {
            url,
            transport: remote_transport,
            auth,
            headers,
        }
    };

    let mut ext: BTreeMap<ClientId, BTreeMap<String, JsonValue>> = BTreeMap::new();
    if let Some(ext_item) = tbl.get("ext") {
        let ext_tbl = ext_item.as_table_like().ok_or_else(|| {
            SyncError::InvalidManifest(format!("[servers.{name}.ext] must be a TOML table"))
        })?;
        for (client_key, client_ext_item) in ext_tbl.iter() {
            let cid = ClientId::from_str(client_key).map_err(|e| {
                SyncError::InvalidManifest(format!("[servers.{name}.ext.{client_key}]: {e}"))
            })?;
            let client_ext_tbl = client_ext_item.as_table_like().ok_or_else(|| {
                SyncError::InvalidManifest(format!(
                    "[servers.{name}.ext.{client_key}] must be a TOML table"
                ))
            })?;
            let mut map = BTreeMap::new();
            for (ek, ev) in client_ext_tbl.iter() {
                map.insert(ek.to_string(), toml_item_to_json(ev));
            }
            if !map.is_empty() {
                ext.insert(cid, map);
            }
        }
    }

    Ok(ServerSpec {
        clients,
        enabled,
        transport,
        ext,
    })
}

fn parse_string_map(
    item: Option<&Item>,
    server: &str,
    field: &str,
) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    let Some(item) = item else {
        return Ok(map);
    };
    let tbl = item.as_table_like().ok_or_else(|| {
        SyncError::InvalidManifest(format!("[servers.{server}.{field}] must be a TOML table"))
    })?;
    for (k, v) in tbl.iter() {
        let s = v.as_str().ok_or_else(|| {
            SyncError::InvalidManifest(format!("[servers.{server}.{field}.{k}] must be a string"))
        })?;
        map.insert(k.to_string(), s.to_string());
    }
    Ok(map)
}

/// Save `manifest` to `path` using comment-preserving `toml_edit` and atomic writes (UTF-8 LF).
/// Runs the hard plaintext guard on every server before writing.
pub fn save_manifest(
    path: &Path,
    manifest: &Manifest,
    tracker: Option<&mut WriteTracker>,
) -> Result<bool> {
    for (name, spec) in &manifest.servers {
        check_server_plaintext_guard("manifest.toml", name, &spec.transport)?;
    }

    let existing_raw = if path.exists() {
        fs::read_to_string(path).map_err(|e| SyncError::io_path(path, e))?
    } else {
        String::new()
    };

    let mut doc: DocumentMut = if existing_raw.trim().is_empty() {
        DocumentMut::new()
    } else {
        existing_raw.parse().map_err(|e| {
            SyncError::InvalidManifest(format!(
                "invalid TOML syntax: {}",
                describe_toml_error(&existing_raw, &e)
            ))
        })?
    };

    sync_named_tables(
        &mut doc,
        "servers",
        &manifest.servers,
        |name, tbl| parse_server_table(name, tbl).ok(),
        apply_server_spec_to_table,
    );
    let rendered = render(&doc);

    atomic_write_if_changed(path, rendered.as_bytes(), false, tracker)
}

fn apply_server_spec_to_table(tbl: &mut Table, spec: &ServerSpec) {
    // Clients array in canonical ClientId order.
    let clients: Array = spec.clients.iter().map(|c| c.as_str()).collect();
    tbl.insert("clients", value(clients));

    if spec.enabled {
        // Keep `enabled = true` only if the user already wrote it explicitly.
        if tbl.contains_key("enabled") {
            tbl.insert("enabled", value(true));
        }
    } else {
        tbl.insert("enabled", value(false));
    }

    match &spec.transport {
        Transport::Stdio {
            command,
            args,
            cwd,
            env,
        } => {
            // Remove any remote-only keys if server switched transport.
            tbl.remove("url");
            tbl.remove("transport");
            tbl.remove("auth");
            tbl.remove("headers");

            tbl.insert("command", value(command.as_str()));
            set_string_array(tbl, "args", args);
            set_optional_str(tbl, "cwd", cwd.as_deref());
            set_string_table(tbl, "env", env);
        }
        Transport::Remote {
            url,
            transport,
            auth,
            headers,
        } => {
            // Remove any stdio-only keys if server switched transport.
            tbl.remove("command");
            tbl.remove("args");
            tbl.remove("cwd");
            tbl.remove("env");

            tbl.insert("url", value(url.as_str()));
            set_optional_str(tbl, "transport", transport.map(RemoteTransport::as_str));
            set_optional_str(tbl, "auth", auth.as_deref());
            set_string_table(tbl, "headers", headers);
        }
    }

    // Update `[servers.<name>.ext.<client>]` subtables.
    let non_empty_ext: BTreeMap<ClientId, &BTreeMap<String, JsonValue>> = spec
        .ext
        .iter()
        .filter(|(_, m)| !m.is_empty())
        .map(|(k, v)| (*k, v))
        .collect();

    if non_empty_ext.is_empty() {
        tbl.remove("ext");
    } else {
        if !tbl.contains_key("ext") {
            let mut ext_tbl = Table::new();
            ext_tbl.set_implicit(true);
            tbl.insert("ext", Item::Table(ext_tbl));
        }
        if let Some(ext_tbl) = tbl.get_mut("ext").and_then(Item::as_table_mut) {
            ext_tbl.set_implicit(true);
            ext_tbl.retain(|k, _| {
                ClientId::from_str(k).is_ok_and(|cid| non_empty_ext.contains_key(&cid))
            });
            for (cid, map) in non_empty_ext {
                let mut sub = Table::new();
                for (k, v) in map {
                    if let Some(item) = json_to_toml_item(v) {
                        sub.insert(k, item);
                    }
                }
                ext_tbl.insert(cid.as_str(), Item::Table(sub));
            }
        }
    }
}
