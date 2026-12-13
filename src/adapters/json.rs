//! Reading and writing the JSON config files of Copilot, Claude, Antigravity and
//! OpenClaw: loading the root object, parsing and building the common server fields,
//! and writing the server table back.

use super::write_if_changed;
use crate::error::{Result, SyncError};
use crate::fs_atomic::WriteTracker;
use crate::model::{ClientId, RemoteTransport, Transport};
use serde_json::{Map as JsonMap, Value as JsonValue};
use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr;

pub(super) type JsonObject = JsonMap<String, JsonValue>;

/// The root object of a strict-JSON config file. A missing or blank file is an
/// empty object.
pub(super) fn read_root(client: ClientId, path: &Path) -> Result<JsonObject> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(JsonObject::new()),
        Err(e) => return Err(SyncError::io_path(path, e)),
    };
    if raw.trim().is_empty() {
        return Ok(JsonObject::new());
    }
    match serde_json::from_str(&raw) {
        Ok(JsonValue::Object(root)) => Ok(root),
        Ok(_) => Err(SyncError::client_config(
            client,
            path,
            "root JSON value must be an object",
        )),
        Err(e) => Err(SyncError::client_config(
            client,
            path,
            format!("invalid JSON: {e}"),
        )),
    }
}

/// Set `root[key]` to `servers` and write the file (owner-only, since it holds
/// literal secrets), unless it already holds exactly these servers. A file that
/// doesn't exist is only created when there are servers to put in it. Returns whether
/// the file changed (or would, in a dry run).
pub(super) fn write_servers(
    client: ClientId,
    path: &Path,
    mut root: JsonObject,
    key: &str,
    servers: JsonObject,
    dry_run: bool,
    tracker: Option<&mut WriteTracker>,
) -> Result<bool> {
    let exists = path.exists();
    if !exists && servers.is_empty() {
        return Ok(false);
    }
    // Compare entries, not bytes, so a file whose servers already match keeps the
    // user's formatting.
    let current = root.get(key).and_then(JsonValue::as_object);
    if exists && current.map_or(servers.is_empty(), |c| *c == servers) {
        return Ok(false);
    }
    root.insert(key.into(), JsonValue::Object(servers));
    let rendered = render(client, path, &root)?;
    write_if_changed(path, rendered.as_bytes(), true, dry_run, tracker)
}

/// Pretty-printed JSON with a final newline.
pub(super) fn render(client: ClientId, path: &Path, root: &JsonObject) -> Result<String> {
    let mut rendered = serde_json::to_string_pretty(root)
        .map_err(|e| SyncError::client_config(client, path, format!("failed to serialize: {e}")))?;
    rendered.push('\n');
    Ok(rendered)
}

/// Where a server entry is, for error messages: `mcpServers.<name>` or
/// `mcp.servers.<name>`.
pub(super) struct Location<'a> {
    pub client: ClientId,
    pub path: &'a Path,
    pub at: String,
}

impl Location<'_> {
    pub fn error(&self, detail: impl std::fmt::Display) -> SyncError {
        SyncError::client_config(self.client, self.path, format!("{}{detail}", self.at))
    }

    /// `obj[key]` as a string, or an error if it is missing or not a string.
    pub fn required_str(&self, obj: &JsonObject, key: &str) -> Result<String> {
        obj.get(key)
            .and_then(JsonValue::as_str)
            .map(str::to_string)
            .ok_or_else(|| self.error(format!(".{key} must be a string")))
    }

    /// `obj[key]` as a list of strings. Missing or `null` is an empty list.
    pub fn string_list(&self, obj: &JsonObject, key: &str) -> Result<Vec<String>> {
        match obj.get(key) {
            None | Some(JsonValue::Null) => Ok(Vec::new()),
            Some(JsonValue::Array(items)) => items
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| self.error(format!(".{key} elements must be strings")))
                })
                .collect(),
            Some(_) => Err(self.error(format!(".{key} must be an array"))),
        }
    }

    /// `obj[key]` as a string-to-string map. Missing or `null` is an empty map.
    pub fn string_map(&self, obj: &JsonObject, key: &str) -> Result<BTreeMap<String, String>> {
        match obj.get(key) {
            None | Some(JsonValue::Null) => Ok(BTreeMap::new()),
            Some(JsonValue::Object(map)) => map
                .iter()
                .map(|(k, v)| {
                    v.as_str()
                        .map(|s| (k.clone(), s.to_string()))
                        .ok_or_else(|| self.error(format!(".{key}.{k} must be a string")))
                })
                .collect(),
            Some(_) => Err(self.error(format!(".{key} must be an object"))),
        }
    }

    /// A stdio server: `command`, `args`, `cwd` and `env`.
    pub fn stdio(&self, obj: &JsonObject) -> Result<Transport> {
        Ok(Transport::Stdio {
            command: self.required_str(obj, "command")?,
            args: self.string_list(obj, "args")?,
            cwd: obj
                .get("cwd")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
            env: self.string_map(obj, "env")?,
        })
    }

    /// A remote server: `url` and `headers`.
    pub fn remote(
        &self,
        obj: &JsonObject,
        transport: Option<RemoteTransport>,
    ) -> Result<Transport> {
        Ok(Transport::Remote {
            url: self.required_str(obj, "url")?,
            transport,
            auth: None,
            headers: self.string_map(obj, "headers")?,
        })
    }

    /// A server whose `type` says what it is (Copilot, Claude): `http` or `sse` is
    /// remote, any of `stdio_types` is stdio. Without a `type` it is remote if it has
    /// a `url` and no `command`.
    pub fn typed(&self, obj: &JsonObject, stdio_types: &[&str]) -> Result<Transport> {
        match obj.get("type").and_then(JsonValue::as_str) {
            Some(t @ ("http" | "sse")) => {
                let rt = RemoteTransport::from_str(t).map_err(|e| self.error(format!(": {e}")))?;
                self.remote(obj, Some(rt))
            }
            Some(t) if stdio_types.contains(&t) => self.stdio(obj),
            Some(other) => Err(self.error(format!(" has unsupported type '{other}'"))),
            None if obj.contains_key("url") && !obj.contains_key("command") => {
                self.remote(obj, Some(RemoteTransport::Http))
            }
            None => self.stdio(obj),
        }
    }

    /// A server that has either a `command` or a `url` and no `type` (Antigravity).
    pub fn untyped(&self, obj: &JsonObject) -> Result<Transport> {
        match (obj.contains_key("command"), obj.contains_key("url")) {
            (true, false) => self.stdio(obj),
            (false, true) => self.remote(obj, None),
            _ => Err(self.error(" must specify either 'command' or 'url'")),
        }
    }
}

/// Every key of `obj` that isn't in `shared`: the client's `ext` block.
pub(super) fn ext(obj: &JsonObject, shared: &[&str]) -> BTreeMap<String, JsonValue> {
    obj.iter()
        .filter(|(k, _)| !shared.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Add `command`, `args`, `cwd` and `env` to `obj`. `args` is written even when empty
/// unless `skip_empty_args`.
pub(super) fn insert_stdio(
    obj: &mut JsonObject,
    command: &str,
    args: &[String],
    cwd: Option<&str>,
    env: &BTreeMap<String, String>,
    skip_empty_args: bool,
) {
    obj.insert("command".into(), command.into());
    if !(skip_empty_args && args.is_empty()) {
        obj.insert("args".into(), args.into());
    }
    if let Some(c) = cwd {
        obj.insert("cwd".into(), c.into());
    }
    insert_string_map(obj, "env", env);
}

/// Add `obj[key]` as an object of strings, unless `map` is empty.
pub(super) fn insert_string_map(obj: &mut JsonObject, key: &str, map: &BTreeMap<String, String>) {
    if !map.is_empty() {
        let m: JsonObject = map
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().into()))
            .collect();
        obj.insert(key.into(), JsonValue::Object(m));
    }
}
