use super::json::{self, JsonObject, Location};
use super::{ClientAdapter, ClientWriteContext, ClientWriteOutcome, write_if_changed};
use crate::error::Result;
use crate::fs_atomic::WriteTracker;
use crate::model::{ClientId, ClientServerEntry, RemoteTransport, Transport};
use crate::paths::SyncPaths;
use crate::secrets::resolve_transport_secrets;
use serde_json::{Value as JsonValue, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub struct CopilotAdapter;

const SHARED_KEYS: &[&str] = &["type", "command", "args", "cwd", "env", "url", "headers"];

/// `disabledMcpServers` in `settings.json`.
const DISABLED_KEY: &str = "disabledMcpServers";

fn read_disabled_servers(settings_path: &Path) -> Result<BTreeSet<String>> {
    let root = json::read_root(ClientId::Copilot, settings_path)?;
    Ok(root
        .get(DISABLED_KEY)
        .and_then(JsonValue::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect())
}

/// Remove `names` from `disabledMcpServers`, keeping everything else in
/// `settings.json`. Returns whether the file changed.
fn clean_disabled_servers(
    settings_path: &Path,
    names: &BTreeSet<String>,
    dry_run: bool,
    tracker: Option<&mut WriteTracker>,
) -> Result<bool> {
    if names.is_empty() {
        return Ok(false);
    }
    let mut root = json::read_root(ClientId::Copilot, settings_path)?;
    let Some(list) = root.get_mut(DISABLED_KEY).and_then(JsonValue::as_array_mut) else {
        return Ok(false);
    };
    let before = list.len();
    list.retain(|v| v.as_str().is_none_or(|s| !names.contains(s)));
    if list.len() == before {
        return Ok(false);
    }
    let rendered = json::render(ClientId::Copilot, settings_path, &root)?;
    write_if_changed(settings_path, rendered.as_bytes(), false, dry_run, tracker)
}

impl ClientAdapter for CopilotAdapter {
    fn id(&self) -> ClientId {
        ClientId::Copilot
    }

    fn is_present(&self, paths: &SyncPaths) -> bool {
        paths.copilot_dir().is_dir()
    }

    fn read(&self, paths: &SyncPaths) -> Result<BTreeMap<String, ClientServerEntry>> {
        let cfg_path = paths.copilot_mcp_config_path();
        let root = json::read_root(ClientId::Copilot, &cfg_path)?;
        let Some(servers) = root.get("mcpServers").and_then(JsonValue::as_object) else {
            return Ok(BTreeMap::new());
        };
        // A server in `disabledMcpServers` counts as removed from Copilot.
        let disabled = read_disabled_servers(&paths.copilot_settings_path())?;

        let mut out = BTreeMap::new();
        for (name, item) in servers {
            if disabled.contains(name) {
                continue;
            }
            let loc = Location {
                client: ClientId::Copilot,
                path: &cfg_path,
                at: format!("mcpServers.{name}"),
            };
            let obj = item
                .as_object()
                .ok_or_else(|| loc.error(" must be a JSON object"))?;
            let mut ext = json::ext(obj, SHARED_KEYS);
            // `"tools": ["*"]` is Copilot's default; keeping it out of `ext` avoids
            // a phantom edit.
            if ext.get("tools") == Some(&json!(["*"])) {
                ext.remove("tools");
            }
            out.insert(
                name.clone(),
                ClientServerEntry {
                    transport: loc.typed(obj, &["local", "stdio"])?,
                    enabled: None,
                    ext,
                },
            );
        }
        Ok(out)
    }

    fn write(
        &self,
        ctx: &ClientWriteContext<'_>,
        mut tracker: Option<&mut WriteTracker>,
    ) -> Result<ClientWriteOutcome> {
        let mut outcome = ClientWriteOutcome::default();
        let cfg_path = ctx.paths.copilot_mcp_config_path();
        let root = json::read_root(ClientId::Copilot, &cfg_path)?;

        let mut servers = JsonObject::new();
        for (name, spec) in ctx.servers {
            if !ClientId::Copilot.should_materialize(spec) {
                continue;
            }
            let resolved = resolve_transport_secrets(
                &spec.transport,
                ctx.vault,
                &mut outcome.missing_secrets,
            )?;
            let entry = build_entry(&resolved, &spec.ext_for(ClientId::Copilot));
            servers.insert(name.clone(), JsonValue::Object(entry));
        }

        // Servers removed from Copilot or written to it again must not stay in
        // `disabledMcpServers`.
        let mut to_clean = ctx.removed_servers.clone();
        to_clean.extend(servers.keys().cloned());

        outcome.changed = json::write_servers(
            ClientId::Copilot,
            &cfg_path,
            root,
            "mcpServers",
            servers,
            ctx.dry_run,
            tracker.as_deref_mut(),
        )?;
        outcome.changed |= clean_disabled_servers(
            &ctx.paths.copilot_settings_path(),
            &to_clean,
            ctx.dry_run,
            tracker,
        )?;
        Ok(outcome)
    }
}

fn build_entry(transport: &Transport, ext: &BTreeMap<String, JsonValue>) -> JsonObject {
    let mut obj = JsonObject::new();
    match transport {
        Transport::Stdio {
            command,
            args,
            cwd,
            env,
        } => {
            obj.insert("type".into(), "local".into());
            json::insert_stdio(&mut obj, command, args, cwd.as_deref(), env, false);
        }
        Transport::Remote {
            url,
            transport,
            headers,
            ..
        } => {
            let t = transport.unwrap_or(RemoteTransport::Http).as_str();
            obj.insert("type".into(), t.into());
            obj.insert("url".into(), url.as_str().into());
            json::insert_string_map(&mut obj, "headers", headers);
        }
    }
    let tools = ext.get("tools").cloned().unwrap_or_else(|| json!(["*"]));
    obj.insert("tools".into(), tools);
    for (k, v) in ext {
        if k != "tools" {
            obj.insert(k.clone(), v.clone());
        }
    }
    obj
}
