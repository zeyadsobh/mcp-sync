use super::json::{self, JsonObject, Location};
use super::{ClientAdapter, ClientWriteContext, ClientWriteOutcome};
use crate::error::Result;
use crate::fs_atomic::WriteTracker;
use crate::model::{ClientId, ClientServerEntry, RemoteTransport, Transport};
use crate::paths::SyncPaths;
use crate::secrets::resolve_transport_secrets;
use serde_json::Value as JsonValue;
use std::collections::BTreeMap;

pub struct ClaudeAdapter;

const SHARED_KEYS: &[&str] = &["type", "command", "args", "cwd", "env", "url", "headers"];

impl ClientAdapter for ClaudeAdapter {
    fn id(&self) -> ClientId {
        ClientId::Claude
    }

    fn is_present(&self, paths: &SyncPaths) -> bool {
        paths.claude_dir().is_dir() || paths.claude_config_path().is_file()
    }

    fn read(&self, paths: &SyncPaths) -> Result<BTreeMap<String, ClientServerEntry>> {
        let cfg_path = paths.claude_config_path();
        let root = json::read_root(ClientId::Claude, &cfg_path)?;
        let Some(servers) = root.get("mcpServers").and_then(JsonValue::as_object) else {
            return Ok(BTreeMap::new());
        };
        let mut out = BTreeMap::new();
        for (name, item) in servers {
            let loc = Location {
                client: ClientId::Claude,
                path: &cfg_path,
                at: format!("mcpServers.{name}"),
            };
            let obj = item
                .as_object()
                .ok_or_else(|| loc.error(" must be a JSON object"))?;
            out.insert(
                name.clone(),
                ClientServerEntry {
                    transport: loc.typed(obj, &["stdio"])?,
                    enabled: None,
                    ext: json::ext(obj, SHARED_KEYS),
                },
            );
        }
        Ok(out)
    }

    /// Only the top-level `mcpServers` key of `~/.claude.json` is changed.
    fn write(
        &self,
        ctx: &ClientWriteContext<'_>,
        tracker: Option<&mut WriteTracker>,
    ) -> Result<ClientWriteOutcome> {
        let mut outcome = ClientWriteOutcome::default();
        let cfg_path = ctx.paths.claude_config_path();
        let root = json::read_root(ClientId::Claude, &cfg_path)?;

        let mut servers = JsonObject::new();
        for (name, spec) in ctx.servers {
            if !ClientId::Claude.should_materialize(spec) {
                continue;
            }
            let resolved = resolve_transport_secrets(
                &spec.transport,
                ctx.vault,
                &mut outcome.missing_secrets,
            )?;
            let entry = build_entry(&resolved, &spec.ext_for(ClientId::Claude));
            servers.insert(name.clone(), JsonValue::Object(entry));
        }

        outcome.changed = json::write_servers(
            ClientId::Claude,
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

fn build_entry(transport: &Transport, ext: &BTreeMap<String, JsonValue>) -> JsonObject {
    let mut obj = JsonObject::new();
    match transport {
        Transport::Stdio {
            command,
            args,
            cwd,
            env,
        } => {
            obj.insert("type".into(), "stdio".into());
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
    obj.extend(ext.iter().map(|(k, v)| (k.clone(), v.clone())));
    obj
}
