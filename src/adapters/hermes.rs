#![forbid(unsafe_code)]

use super::{ClientAdapter, ClientWriteContext, ClientWriteOutcome, write_if_changed};
use crate::error::{Result, SyncError};
use crate::fs_atomic::WriteTracker;
use crate::model::{ClientId, ClientServerEntry, RemoteTransport, ServerSpec, Transport};
use crate::paths::SyncPaths;
use crate::secrets::check_server_plaintext_guard;
use serde_json::Value as JsonValue;
use serde_yaml_ng::{Mapping as YamlMapping, Value as YamlValue};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::str::FromStr;

pub struct HermesAdapter;

/// Matches Hermes's `HermesTokenStorage._safe_filename(name)`:
/// replace non-`[\w-]` (alphanumeric / `_` / `-`) with `_`, strip leading/trailing `_`,
/// truncate to 128 characters, fallback `"default"`.
pub fn safe_token_filename(name: &str) -> String {
    let replaced: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let stripped = replaced.trim_matches('_');
    let truncated: String = stripped.chars().take(128).collect();
    if truncated.is_empty() {
        "default".to_string()
    } else {
        truncated
    }
}

/// Remove all OAuth token files in `$HERMES_HOME/mcp-tokens/` matching `<safe_name>.*`.
pub fn cleanup_oauth_tokens(paths: &SyncPaths, server_name: &str, dry_run: bool) -> Result<usize> {
    let tokens_dir = paths.hermes_tokens_dir();
    if !tokens_dir.is_dir() {
        return Ok(0);
    }
    let prefix = format!("{}.", safe_token_filename(server_name));
    let mut removed = 0usize;
    for entry in fs::read_dir(&tokens_dir).map_err(|e| SyncError::io_path(&tokens_dir, e))? {
        let entry = entry.map_err(|e| SyncError::io_path(&tokens_dir, e))?;
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();
        if name_str.starts_with(&prefix) {
            let p = entry.path();
            if p.is_file() {
                if !dry_run {
                    fs::remove_file(&p).map_err(|e| SyncError::io_path(&p, e))?;
                }
                removed += 1;
            }
        }
    }
    Ok(removed)
}

/// Byte range `[start, end)` of the top-level `mcp_servers:` YAML block in `content`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YamlBlockSpan {
    pub start: usize,
    pub end: usize,
}

/// Locate the exact byte range of the top-level `mcp_servers:` block in a YAML document.
///
/// Trailing blank lines and column-0 comments belonging to the following top-level key
/// are NOT included in the returned span so surrounding sections remain byte-for-byte identical.
pub fn find_mcp_servers_block(content: &str) -> Option<YamlBlockSpan> {
    let mut offset = 0usize;
    let mut lines: Vec<(usize, usize, &str)> = Vec::new();
    for part in content.split_inclusive('\n') {
        let end = offset + part.len();
        lines.push((offset, end, part));
        offset = end;
    }
    if offset < content.len() {
        lines.push((offset, content.len(), &content[offset..]));
    }

    let mut header_idx = None;
    for (idx, (_, _, raw_line)) in lines.iter().enumerate() {
        if is_top_level_mcp_servers_header(raw_line) {
            header_idx = Some(idx);
            break;
        }
    }
    let idx = header_idx?;
    let start = lines[idx].0;
    let mut last_block_end = lines[idx].1;

    for (_, end, raw_line) in lines.iter().skip(idx + 1) {
        let stripped = raw_line.trim_end_matches(&['\r', '\n'][..]);
        if stripped.trim().is_empty() {
            // Blank line: might be inside block or separator before next top-level key.
            continue;
        }
        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            // Indented line belongs to the `mcp_servers:` block.
            last_block_end = *end;
            continue;
        }
        if stripped.starts_with('#') {
            // Column-0 comment: might be between servers or header for next section.
            // Only absorbed if a later indented line follows (which advances last_block_end).
            continue;
        }
        // Any other non-indented line is the next top-level key or document marker.
        break;
    }

    Some(YamlBlockSpan {
        start,
        end: last_block_end,
    })
}

fn is_top_level_mcp_servers_header(raw_line: &str) -> bool {
    if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
        return false;
    }
    let line = raw_line.trim_end_matches(&['\r', '\n'][..]);
    let rest = if let Some(r) = line.strip_prefix("mcp_servers") {
        r
    } else if let Some(r) = line.strip_prefix("\"mcp_servers\"") {
        r
    } else if let Some(r) = line.strip_prefix("'mcp_servers'") {
        r
    } else {
        return false;
    };
    let rest = rest.trim_start_matches(&[' ', '\t'][..]);
    rest.starts_with(':')
}

/// Surgically replace (or append) ONLY the top-level `mcp_servers:` block inside `original`,
/// leaving every other byte of `original` completely untouched.
pub fn splice_mcp_servers_yaml(original: &str, rendered_block: &str) -> String {
    let eol = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let normalized_block = if eol == "\r\n" {
        rendered_block.replace("\r\n", "\n").replace('\n', "\r\n")
    } else {
        rendered_block.replace("\r\n", "\n")
    };

    if let Some(span) = find_mcp_servers_block(original) {
        let mut out = String::with_capacity(original.len() + normalized_block.len());
        out.push_str(&original[..span.start]);
        let had_trailing_eol = original[span.start..span.end].ends_with('\n');
        if had_trailing_eol || span.end < original.len() {
            out.push_str(&normalized_block);
            if !normalized_block.ends_with('\n') {
                out.push_str(eol);
            }
        } else {
            // Original block was at EOF without trailing newline; preserve clean trailing LF.
            out.push_str(&normalized_block);
        }
        out.push_str(&original[span.end..]);
        out
    } else if original.is_empty() {
        normalized_block
    } else {
        let mut out = String::with_capacity(original.len() + normalized_block.len() + 4);
        out.push_str(original);
        if !original.ends_with('\n') {
            out.push_str(eol);
        }
        out.push_str(&normalized_block);
        out
    }
}

/// Render the top-level `mcp_servers:` YAML block deterministically.
pub fn render_mcp_servers_block(servers: &BTreeMap<String, &ServerSpec>) -> Result<String> {
    if servers.is_empty() {
        return Ok("mcp_servers: {}\n".to_string());
    }

    let mut servers_map = YamlMapping::new();
    for (name, spec) in servers {
        check_server_plaintext_guard("hermes config.yaml", name, &spec.transport)?;
        let mut entry = YamlMapping::new();

        match &spec.transport {
            Transport::Stdio {
                command,
                args,
                cwd,
                env,
            } => {
                entry.insert(
                    YamlValue::String("command".into()),
                    YamlValue::String(command.clone()),
                );
                if !args.is_empty() {
                    let yaml_args: Vec<YamlValue> =
                        args.iter().map(|a| YamlValue::String(a.clone())).collect();
                    entry.insert(
                        YamlValue::String("args".into()),
                        YamlValue::Sequence(yaml_args),
                    );
                }
                if let Some(c) = cwd {
                    entry.insert(
                        YamlValue::String("cwd".into()),
                        YamlValue::String(c.clone()),
                    );
                }
                if !env.is_empty() {
                    let mut env_map = YamlMapping::new();
                    for (k, v) in env {
                        env_map.insert(YamlValue::String(k.clone()), YamlValue::String(v.clone()));
                    }
                    entry.insert(YamlValue::String("env".into()), YamlValue::Mapping(env_map));
                }
            }
            Transport::Remote {
                url,
                transport,
                auth,
                headers,
            } => {
                entry.insert(
                    YamlValue::String("url".into()),
                    YamlValue::String(url.clone()),
                );
                if let Some(RemoteTransport::Sse) = transport {
                    entry.insert(
                        YamlValue::String("transport".into()),
                        YamlValue::String("sse".into()),
                    );
                }
                if let Some(a) = auth {
                    entry.insert(
                        YamlValue::String("auth".into()),
                        YamlValue::String(a.clone()),
                    );
                }
                if !headers.is_empty() {
                    let mut h_map = YamlMapping::new();
                    for (k, v) in headers {
                        h_map.insert(YamlValue::String(k.clone()), YamlValue::String(v.clone()));
                    }
                    entry.insert(
                        YamlValue::String("headers".into()),
                        YamlValue::Mapping(h_map),
                    );
                }
            }
        }

        if !spec.enabled {
            entry.insert(YamlValue::String("enabled".into()), YamlValue::Bool(false));
        }

        if let Some(ext) = spec.ext.get(&ClientId::Hermes) {
            for (k, v) in ext {
                let value = serde_yaml_ng::to_value(v).map_err(|e| {
                    SyncError::InvalidManifest(format!("ext.hermes.{k} on '{name}': {e}"))
                })?;
                entry.insert(YamlValue::String(k.clone()), value);
            }
        }

        servers_map.insert(YamlValue::String(name.clone()), YamlValue::Mapping(entry));
    }

    let mut root = YamlMapping::new();
    root.insert(
        YamlValue::String("mcp_servers".into()),
        YamlValue::Mapping(servers_map),
    );

    let mut rendered = serde_yaml_ng::to_string(&YamlValue::Mapping(root)).map_err(|e| {
        SyncError::InvalidManifest(format!("failed to serialize Hermes YAML block: {e}"))
    })?;
    rendered = rendered.replace("\r\n", "\n");
    if let Some(stripped) = rendered.strip_prefix("---\n") {
        rendered = stripped.to_string();
    }
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    Ok(rendered)
}

fn parse_hermes_servers_from_yaml(
    content: &str,
    path: &Path,
) -> Result<BTreeMap<String, ClientServerEntry>> {
    let Some(span) = find_mcp_servers_block(content) else {
        return Ok(BTreeMap::new());
    };
    let slice = &content[span.start..span.end];
    let parsed: YamlValue = serde_yaml_ng::from_str(slice).map_err(|e| {
        SyncError::client_config(
            ClientId::Hermes,
            path,
            format!("failed to parse mcp_servers YAML block: {e}"),
        )
    })?;

    let Some(root_map) = parsed.as_mapping() else {
        return Ok(BTreeMap::new());
    };
    let Some(servers_val) = root_map.get(YamlValue::String("mcp_servers".into())) else {
        return Ok(BTreeMap::new());
    };
    if servers_val.is_null() {
        return Ok(BTreeMap::new());
    }
    let Some(servers_map) = servers_val.as_mapping() else {
        return Err(SyncError::client_config(
            ClientId::Hermes,
            path,
            "'mcp_servers' must be a YAML mapping",
        ));
    };

    let mut out = BTreeMap::new();
    for (k_val, v_val) in servers_map {
        let Some(name) = k_val.as_str() else {
            continue;
        };
        let Some(map) = v_val.as_mapping() else {
            return Err(SyncError::client_config(
                ClientId::Hermes,
                path,
                format!("mcp_servers.{name} must be a YAML mapping"),
            ));
        };
        let entry = parse_single_hermes_server(name, map, path)?;
        check_server_plaintext_guard("hermes config.yaml", name, &entry.transport)?;
        out.insert(name.to_string(), entry);
    }

    Ok(out)
}

fn parse_single_hermes_server(
    name: &str,
    map: &YamlMapping,
    path: &Path,
) -> Result<ClientServerEntry> {
    let get_str = |key: &str| -> Option<String> {
        map.get(YamlValue::String(key.into()))
            .and_then(YamlValue::as_str)
            .map(ToString::to_string)
    };

    let command = get_str("command");
    let url = get_str("url");

    let enabled = map
        .get(YamlValue::String("enabled".into()))
        .and_then(YamlValue::as_bool)
        .unwrap_or(true);

    let transport = match (command, url) {
        (Some(cmd), None) => {
            let args = match map.get(YamlValue::String("args".into())) {
                None | Some(YamlValue::Null) => Vec::new(),
                Some(YamlValue::Sequence(seq)) => {
                    let mut out = Vec::with_capacity(seq.len());
                    for item in seq {
                        out.push(yaml_scalar_to_string(item).ok_or_else(|| {
                            SyncError::client_config(
                                ClientId::Hermes,
                                path,
                                format!("mcp_servers.{name}.args contains non-scalar"),
                            )
                        })?);
                    }
                    out
                }
                _ => {
                    return Err(SyncError::client_config(
                        ClientId::Hermes,
                        path,
                        format!("mcp_servers.{name}.args must be a sequence"),
                    ));
                }
            };
            let cwd = get_str("cwd");
            let env =
                parse_yaml_string_map(map.get(YamlValue::String("env".into())), name, "env", path)?;
            Transport::Stdio {
                command: cmd,
                args,
                cwd,
                env,
            }
        }
        (None, Some(u)) => {
            let remote_transport = match get_str("transport") {
                None => None,
                Some(t) => Some(RemoteTransport::from_str(&t).map_err(|e| {
                    SyncError::client_config(
                        ClientId::Hermes,
                        path,
                        format!("mcp_servers.{name}.transport: {e}"),
                    )
                })?),
            };
            let auth = get_str("auth");
            let headers = parse_yaml_string_map(
                map.get(YamlValue::String("headers".into())),
                name,
                "headers",
                path,
            )?;
            Transport::Remote {
                url: u,
                transport: remote_transport,
                auth,
                headers,
            }
        }
        (Some(_), Some(_)) => {
            return Err(SyncError::client_config(
                ClientId::Hermes,
                path,
                format!("mcp_servers.{name} cannot specify both 'command' and 'url'"),
            ));
        }
        (None, None) => {
            return Err(SyncError::client_config(
                ClientId::Hermes,
                path,
                format!("mcp_servers.{name} must specify either 'command' or 'url'"),
            ));
        }
    };

    const SHARED_KEYS: &[&str] = &[
        "command",
        "args",
        "cwd",
        "env",
        "url",
        "transport",
        "auth",
        "headers",
        "enabled",
    ];

    let mut ext = BTreeMap::new();
    for (k, v) in map {
        let Some(ks) = k.as_str() else {
            continue;
        };
        if SHARED_KEYS.contains(&ks) {
            continue;
        }
        ext.insert(ks.to_string(), yaml_to_json(v));
    }

    Ok(ClientServerEntry {
        transport,
        enabled: Some(enabled),
        ext,
    })
}

fn parse_yaml_string_map(
    val: Option<&YamlValue>,
    server: &str,
    field: &str,
    path: &Path,
) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let Some(val) = val else {
        return Ok(out);
    };
    if val.is_null() {
        return Ok(out);
    }
    let Some(m) = val.as_mapping() else {
        return Err(SyncError::client_config(
            ClientId::Hermes,
            path,
            format!("mcp_servers.{server}.{field} must be a mapping"),
        ));
    };
    for (k, v) in m {
        let Some(ks) = k.as_str() else {
            continue;
        };
        let vs = yaml_scalar_to_string(v).ok_or_else(|| {
            SyncError::client_config(
                ClientId::Hermes,
                path,
                format!("mcp_servers.{server}.{field}.{ks} must be a string scalar"),
            )
        })?;
        out.insert(ks.to_string(), vs);
    }
    Ok(out)
}

fn yaml_scalar_to_string(v: &YamlValue) -> Option<String> {
    match v {
        YamlValue::String(s) => Some(s.clone()),
        YamlValue::Bool(b) => Some(b.to_string()),
        YamlValue::Number(n) => Some(n.to_string()),
        YamlValue::Null => Some(String::new()),
        _ => None,
    }
}

fn yaml_to_json(v: &YamlValue) -> JsonValue {
    match v {
        YamlValue::Null => JsonValue::Null,
        YamlValue::Bool(b) => JsonValue::Bool(*b),
        YamlValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                JsonValue::Number(i.into())
            } else if let Some(u) = n.as_u64() {
                JsonValue::Number(u.into())
            } else if let Some(f) = n.as_f64() {
                serde_json::Number::from_f64(f)
                    .map(JsonValue::Number)
                    .unwrap_or(JsonValue::Null)
            } else {
                JsonValue::Null
            }
        }
        YamlValue::String(s) => JsonValue::String(s.clone()),
        YamlValue::Sequence(seq) => JsonValue::Array(seq.iter().map(yaml_to_json).collect()),
        YamlValue::Mapping(m) => {
            let mut obj = serde_json::Map::new();
            for (k, val) in m {
                if let Some(ks) = k.as_str() {
                    obj.insert(ks.to_string(), yaml_to_json(val));
                }
            }
            JsonValue::Object(obj)
        }
        YamlValue::Tagged(t) => yaml_to_json(&t.value),
    }
}

impl ClientAdapter for HermesAdapter {
    fn id(&self) -> ClientId {
        ClientId::Hermes
    }

    fn is_present(&self, paths: &SyncPaths) -> bool {
        paths.hermes_home.is_dir()
    }

    fn read(&self, paths: &SyncPaths) -> Result<BTreeMap<String, ClientServerEntry>> {
        let cfg = paths.hermes_config_path();
        if !cfg.exists() {
            return Ok(BTreeMap::new());
        }
        let content = fs::read_to_string(&cfg).map_err(|e| SyncError::io_path(&cfg, e))?;
        parse_hermes_servers_from_yaml(&content, &cfg)
    }

    fn write(
        &self,
        ctx: &ClientWriteContext<'_>,
        tracker: Option<&mut WriteTracker>,
    ) -> Result<ClientWriteOutcome> {
        let mut outcome = ClientWriteOutcome::default();
        let cfg_path = ctx.paths.hermes_config_path();

        let target_servers: BTreeMap<String, &ServerSpec> = ctx
            .servers
            .iter()
            .filter(|(_, spec)| ClientId::Hermes.should_materialize(spec))
            .map(|(k, v)| (k.clone(), v))
            .collect();

        // Check plaintext guard even on dry-run.
        let rendered_block = render_mcp_servers_block(&target_servers)?;

        let existing_content = if cfg_path.exists() {
            fs::read_to_string(&cfg_path).map_err(|e| SyncError::io_path(&cfg_path, e))?
        } else {
            String::new()
        };

        // Check whether the semantic mcp_servers entries already match to avoid rewriting
        // user YAML formatting when nothing actually changed.
        let existing_entries = parse_hermes_servers_from_yaml(&existing_content, &cfg_path)?;
        let desired_entries = parse_hermes_servers_from_yaml(&rendered_block, &cfg_path)?;

        if existing_entries != desired_entries || (!cfg_path.exists() && !target_servers.is_empty())
        {
            let spliced = splice_mcp_servers_yaml(&existing_content, &rendered_block);
            outcome.changed =
                write_if_changed(&cfg_path, spliced.as_bytes(), false, ctx.dry_run, tracker)?;
        }

        // Clean OAuth tokens ONLY for servers removed from Hermes (never on updates or disables).
        for removed in ctx.removed_servers {
            let count = cleanup_oauth_tokens(ctx.paths, removed, ctx.dry_run)?;
            if count > 0 {
                outcome.changed = true;
            }
        }

        Ok(outcome)
    }
}
