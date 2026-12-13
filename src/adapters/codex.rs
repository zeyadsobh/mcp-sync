use super::{ClientAdapter, ClientWriteContext, ClientWriteOutcome, write_if_changed};
use crate::error::{Result, SyncError, describe_toml_error};
use crate::fs_atomic::WriteTracker;
use crate::model::{ClientId, ClientServerEntry, Transport};
use crate::paths::SyncPaths;
use crate::secrets::resolve_transport_secrets;
use crate::toml_util::{
    json_to_toml_item, render, set_optional_str, set_string_array, set_string_table,
    sync_named_tables, toml_item_to_json,
};
use serde_json::Value as JsonValue;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use toml_edit::{DocumentMut, Item, Table, value};

pub struct CodexAdapter;

/// Keys mcp-sync manages in `[mcp_servers.<name>]`; any other key is `ext.codex`.
const SHARED_KEYS: &[&str] = &[
    "command",
    "args",
    "cwd",
    "env",
    "url",
    "http_headers",
    "enabled",
];

impl ClientAdapter for CodexAdapter {
    fn id(&self) -> ClientId {
        ClientId::Codex
    }

    fn is_present(&self, paths: &SyncPaths) -> bool {
        paths.codex_dir().is_dir()
    }

    fn read(&self, paths: &SyncPaths) -> Result<BTreeMap<String, ClientServerEntry>> {
        let cfg_path = paths.codex_config_path();
        if !cfg_path.exists() {
            return Ok(BTreeMap::new());
        }
        let raw = fs::read_to_string(&cfg_path).map_err(|e| SyncError::io_path(&cfg_path, e))?;
        if raw.trim().is_empty() {
            return Ok(BTreeMap::new());
        }
        let doc: DocumentMut = raw.parse().map_err(|e| {
            SyncError::client_config(
                ClientId::Codex,
                &cfg_path,
                format!("invalid TOML: {}", describe_toml_error(&raw, &e)),
            )
        })?;

        let Some(servers_tbl) = doc.get("mcp_servers").and_then(Item::as_table) else {
            return Ok(BTreeMap::new());
        };

        let mut out = BTreeMap::new();
        for (name, item) in servers_tbl.iter() {
            let Some(tbl) = item.as_table() else {
                return Err(SyncError::client_config(
                    ClientId::Codex,
                    &cfg_path,
                    format!("[mcp_servers.{name}] must be a TOML table"),
                ));
            };
            let entry = parse_codex_table(name, tbl, &cfg_path)?;
            out.insert(name.to_string(), entry);
        }
        Ok(out)
    }

    fn write(
        &self,
        ctx: &ClientWriteContext<'_>,
        tracker: Option<&mut WriteTracker>,
    ) -> Result<ClientWriteOutcome> {
        let mut outcome = ClientWriteOutcome::default();
        let cfg_path = ctx.paths.codex_config_path();

        let existing_raw = if cfg_path.exists() {
            fs::read_to_string(&cfg_path).map_err(|e| SyncError::io_path(&cfg_path, e))?
        } else {
            String::new()
        };

        let mut doc: DocumentMut = if existing_raw.trim().is_empty() {
            DocumentMut::new()
        } else {
            existing_raw.parse().map_err(|e| {
                SyncError::client_config(
                    ClientId::Codex,
                    &cfg_path,
                    format!("invalid TOML: {}", describe_toml_error(&existing_raw, &e)),
                )
            })?
        };

        let mut desired: BTreeMap<String, ClientServerEntry> = BTreeMap::new();
        for (name, spec) in ctx.servers {
            if !ClientId::Codex.should_materialize(spec) {
                continue;
            }
            let resolved = resolve_transport_secrets(
                &spec.transport,
                ctx.vault,
                &mut outcome.missing_secrets,
            )?;
            desired.insert(
                name.clone(),
                ClientServerEntry {
                    transport: resolved,
                    enabled: Some(spec.enabled),
                    ext: spec.ext_for(ClientId::Codex),
                },
            );
        }

        if !cfg_path.exists() && desired.is_empty() {
            return Ok(outcome);
        }

        sync_named_tables(
            &mut doc,
            "mcp_servers",
            &desired,
            |name, tbl| parse_codex_table(name, tbl, &cfg_path).ok(),
            apply_codex_entry,
        );
        let rendered = render(&doc);

        outcome.changed =
            write_if_changed(&cfg_path, rendered.as_bytes(), true, ctx.dry_run, tracker)?;

        Ok(outcome)
    }
}

fn parse_codex_table(name: &str, tbl: &Table, path: &Path) -> Result<ClientServerEntry> {
    let enabled = tbl.get("enabled").and_then(Item::as_bool).unwrap_or(true);

    let has_command = tbl.contains_key("command");
    let has_url = tbl.contains_key("url");

    let transport = if has_command && !has_url {
        let command = tbl
            .get("command")
            .and_then(Item::as_str)
            .ok_or_else(|| {
                SyncError::client_config(
                    ClientId::Codex,
                    path,
                    format!("[mcp_servers.{name}].command must be a string"),
                )
            })?
            .to_string();

        let args = match tbl.get("args") {
            None => Vec::new(),
            Some(item) => {
                let arr = item.as_array().ok_or_else(|| {
                    SyncError::client_config(
                        ClientId::Codex,
                        path,
                        format!("[mcp_servers.{name}].args must be an array"),
                    )
                })?;
                let mut out = Vec::with_capacity(arr.len());
                for elem in arr.iter() {
                    let s = elem.as_str().ok_or_else(|| {
                        SyncError::client_config(
                            ClientId::Codex,
                            path,
                            format!("[mcp_servers.{name}].args elements must be strings"),
                        )
                    })?;
                    out.push(s.to_string());
                }
                out
            }
        };

        let cwd = tbl
            .get("cwd")
            .and_then(Item::as_str)
            .map(ToString::to_string);
        let env = parse_codex_string_map(tbl.get("env"), name, "env", path)?;

        Transport::Stdio {
            command,
            args,
            cwd,
            env,
        }
    } else if has_url && !has_command {
        let url = tbl
            .get("url")
            .and_then(Item::as_str)
            .ok_or_else(|| {
                SyncError::client_config(
                    ClientId::Codex,
                    path,
                    format!("[mcp_servers.{name}].url must be a string"),
                )
            })?
            .to_string();
        let headers = parse_codex_string_map(tbl.get("http_headers"), name, "http_headers", path)?;
        Transport::Remote {
            url,
            transport: None,
            auth: None,
            headers,
        }
    } else {
        return Err(SyncError::client_config(
            ClientId::Codex,
            path,
            format!("[mcp_servers.{name}] must specify either 'command' or 'url'"),
        ));
    };

    let mut ext: BTreeMap<String, JsonValue> = BTreeMap::new();
    for (k, v) in tbl.iter() {
        if !SHARED_KEYS.contains(&k) {
            ext.insert(k.to_string(), toml_item_to_json(v));
        }
    }

    Ok(ClientServerEntry {
        transport,
        enabled: Some(enabled),
        ext,
    })
}

fn parse_codex_string_map(
    item: Option<&Item>,
    server: &str,
    field: &str,
    path: &Path,
) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let Some(item) = item else {
        return Ok(out);
    };
    let tbl = item.as_table_like().ok_or_else(|| {
        SyncError::client_config(
            ClientId::Codex,
            path,
            format!("[mcp_servers.{server}.{field}] must be a table"),
        )
    })?;
    for (k, v) in tbl.iter() {
        let s = v.as_str().ok_or_else(|| {
            SyncError::client_config(
                ClientId::Codex,
                path,
                format!("[mcp_servers.{server}.{field}.{k}] must be a string"),
            )
        })?;
        out.insert(k.to_string(), s.to_string());
    }
    Ok(out)
}

fn apply_codex_entry(tbl: &mut Table, entry: &ClientServerEntry) {
    match &entry.transport {
        Transport::Stdio {
            command,
            args,
            cwd,
            env,
        } => {
            tbl.remove("url");
            tbl.remove("http_headers");

            tbl.insert("command", value(command.as_str()));
            set_string_array(tbl, "args", args);
            set_optional_str(tbl, "cwd", cwd.as_deref());
            set_string_table(tbl, "env", env);
        }
        Transport::Remote { url, headers, .. } => {
            tbl.remove("command");
            tbl.remove("args");
            tbl.remove("cwd");
            tbl.remove("env");

            tbl.insert("url", value(url.as_str()));
            set_string_table(tbl, "http_headers", headers);
        }
    }

    tbl.insert("enabled", value(entry.enabled.unwrap_or(true)));

    tbl.retain(|k, _| SHARED_KEYS.contains(&k) || entry.ext.contains_key(k));
    for (k, v) in &entry.ext {
        if let Some(item) = json_to_toml_item(v) {
            tbl.insert(k, item);
        }
    }
}
