use super::json::{self, JsonObject, Location};
use super::{ClientAdapter, ClientWriteContext, ClientWriteOutcome};
use crate::error::Result;
use crate::fs_atomic::WriteTracker;
use crate::model::{ClientId, ClientServerEntry, Transport};
use crate::paths::SyncPaths;
use crate::secrets::resolve_transport_secrets;
use serde_json::Value as JsonValue;
use std::collections::BTreeMap;

pub struct AgyAdapter;

const SHARED_KEYS: &[&str] = &[
    "command", "args", "cwd", "env", "url", "headers", "disabled",
];

impl ClientAdapter for AgyAdapter {
    fn id(&self) -> ClientId {
        ClientId::Agy
    }

    fn is_present(&self, paths: &SyncPaths) -> bool {
        paths.agy_config_dir().is_dir() || paths.agy_cli_dir().is_dir()
    }

    /// A blank `mcp_config.json` reads as `{"mcpServers": {}}`.
    fn read(&self, paths: &SyncPaths) -> Result<BTreeMap<String, ClientServerEntry>> {
        let cfg_path = paths.agy_config_path();
        let root = json::read_root(ClientId::Agy, &cfg_path)?;
        let Some(servers) = root.get("mcpServers").and_then(JsonValue::as_object) else {
            return Ok(BTreeMap::new());
        };
        let mut out = BTreeMap::new();
        for (name, item) in servers {
            let loc = Location {
                client: ClientId::Agy,
                path: &cfg_path,
                at: format!("mcpServers.{name}"),
            };
            let obj = item
                .as_object()
                .ok_or_else(|| loc.error(" must be a JSON object"))?;
            let disabled = obj
                .get("disabled")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            out.insert(
                name.clone(),
                ClientServerEntry {
                    transport: loc.untyped(obj)?,
                    enabled: Some(!disabled),
                    ext: json::ext(obj, SHARED_KEYS),
                },
            );
        }
        Ok(out)
    }

    fn write(
        &self,
        ctx: &ClientWriteContext<'_>,
        tracker: Option<&mut WriteTracker>,
    ) -> Result<ClientWriteOutcome> {
        let mut outcome = ClientWriteOutcome::default();
        let cfg_path = ctx.paths.agy_config_path();
        let root = json::read_root(ClientId::Agy, &cfg_path)?;

        let mut servers = JsonObject::new();
        for (name, spec) in ctx.servers {
            if !spec.clients.contains(&ClientId::Agy) {
                continue;
            }
            if spec.transport.is_sse() {
                outcome.warnings.push(format!(
                    "agy: skipping server '{name}' because pure SSE transport is not supported by agy"
                ));
                continue;
            }
            let resolved = resolve_transport_secrets(
                &spec.transport,
                ctx.vault,
                &mut outcome.missing_secrets,
            )?;
            let entry = build_entry(&resolved, spec.enabled, &spec.ext_for(ClientId::Agy));
            servers.insert(name.clone(), JsonValue::Object(entry));
        }

        outcome.changed = json::write_servers(
            ClientId::Agy,
            &cfg_path,
            root,
            "mcpServers",
            servers,
            ctx.dry_run,
            tracker,
        )?;
        Ok(outcome)
    }
}

fn build_entry(
    transport: &Transport,
    enabled: bool,
    ext: &BTreeMap<String, JsonValue>,
) -> JsonObject {
    let mut obj = JsonObject::new();
    match transport {
        Transport::Stdio {
            command,
            args,
            cwd,
            env,
        } => json::insert_stdio(&mut obj, command, args, cwd.as_deref(), env, false),
        Transport::Remote { url, headers, .. } => {
            obj.insert("url".into(), url.as_str().into());
            json::insert_string_map(&mut obj, "headers", headers);
        }
    }
    obj.insert("disabled".into(), JsonValue::Bool(!enabled));
    obj.extend(ext.iter().map(|(k, v)| (k.clone(), v.clone())));
    obj
}
