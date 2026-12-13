#![forbid(unsafe_code)]

use super::json::{self, JsonObject, Location};
use super::{ClientAdapter, ClientWriteContext, ClientWriteOutcome, write_if_changed};
use crate::error::{Result, SyncError};
use crate::fs_atomic::WriteTracker;
use crate::model::{ClientId, ClientServerEntry, RemoteTransport, Transport};
use crate::paths::SyncPaths;
use crate::secrets::check_server_plaintext_guard;
use serde_json::Value as JsonValue;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub struct OpenClawAdapter;

const SHARED_KEYS: &[&str] = &[
    "enabled",
    "command",
    "args",
    "cwd",
    "env",
    "url",
    "transport",
    "auth",
    "headers",
];

impl ClientAdapter for OpenClawAdapter {
    fn id(&self) -> ClientId {
        ClientId::OpenClaw
    }

    fn is_present(&self, paths: &SyncPaths) -> bool {
        paths.openclaw_dir().is_dir()
    }

    fn read(&self, paths: &SyncPaths) -> Result<BTreeMap<String, ClientServerEntry>> {
        let cfg_path = paths.openclaw_config_path();
        let root = read_root(&cfg_path)?;
        let Some(servers) = current_servers(&root, &cfg_path)? else {
            return Ok(BTreeMap::new());
        };
        let mut out = BTreeMap::new();
        for (name, item) in servers {
            let Some(obj) = item.as_object() else {
                return Err(SyncError::client_config(
                    ClientId::OpenClaw,
                    &cfg_path,
                    format!("mcp.servers.{name} must be a JSON object"),
                ));
            };
            let entry = parse_openclaw_entry(name, obj, &cfg_path)?;
            check_server_plaintext_guard("openclaw.json", name, &entry.transport)?;
            out.insert(name.clone(), entry);
        }
        Ok(out)
    }

    /// Only `mcp.servers` is changed. Key order elsewhere is kept, and `servers` (then
    /// `mcp`) is removed when it becomes empty.
    fn write(
        &self,
        ctx: &ClientWriteContext<'_>,
        tracker: Option<&mut WriteTracker>,
    ) -> Result<ClientWriteOutcome> {
        let mut outcome = ClientWriteOutcome::default();
        let cfg_path = ctx.paths.openclaw_config_path();

        let mut servers = JsonObject::new();
        for (name, spec) in ctx.servers {
            if !ClientId::OpenClaw.should_materialize(spec) {
                continue;
            }
            check_server_plaintext_guard("openclaw.json", name, &spec.transport)?;
            let ext = spec.ext_for(ClientId::OpenClaw);
            let entry = build_openclaw_entry(name, &spec.transport, spec.enabled, &ext, &cfg_path)?;
            servers.insert(name.clone(), JsonValue::Object(entry));
        }

        let mut root = read_root(&cfg_path)?;
        let current = current_servers(&root, &cfg_path)?;
        let unchanged = if servers.is_empty() {
            !matches!(root.get("mcp"), Some(JsonValue::Object(mcp)) if mcp.contains_key("servers"))
        } else {
            current == Some(&servers)
        };
        if unchanged {
            return Ok(outcome);
        }

        if servers.is_empty() {
            if let Some(JsonValue::Object(mcp)) = root.get_mut("mcp") {
                mcp.remove("servers");
                if mcp.is_empty() {
                    root.remove("mcp");
                }
            }
        } else {
            match root.get_mut("mcp") {
                Some(JsonValue::Object(mcp)) => {
                    mcp.insert("servers".into(), JsonValue::Object(servers));
                }
                _ => {
                    let mcp =
                        JsonObject::from_iter([("servers".into(), JsonValue::Object(servers))]);
                    root.insert("mcp".into(), JsonValue::Object(mcp));
                }
            }
        }

        let rendered = json::render(ClientId::OpenClaw, &cfg_path, &root)?;
        outcome.changed =
            write_if_changed(&cfg_path, rendered.as_bytes(), true, ctx.dry_run, tracker)?;
        Ok(outcome)
    }
}

/// The root object of `openclaw.json`. A missing or blank file is an empty object.
fn read_root(path: &Path) -> Result<JsonObject> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(JsonObject::new()),
        Err(e) => return Err(SyncError::io_path(path, e)),
    };
    if raw.trim_start_matches('\u{FEFF}').trim().is_empty() {
        return Ok(JsonObject::new());
    }
    match parse_openclaw_json5(&raw, path)? {
        JsonValue::Object(root) => Ok(root),
        _ => Err(SyncError::client_config(
            ClientId::OpenClaw,
            path,
            "root JSON value must be an object",
        )),
    }
}

/// `mcp.servers`, if present. A `null` `mcp` or `servers` counts as absent; any other
/// non-object is an error.
fn current_servers<'a>(root: &'a JsonObject, path: &Path) -> Result<Option<&'a JsonObject>> {
    let invalid = |what: &str| {
        SyncError::client_config(
            ClientId::OpenClaw,
            path,
            format!("'{what}' must be a JSON object"),
        )
    };
    let mcp = match root.get("mcp") {
        None | Some(JsonValue::Null) => return Ok(None),
        Some(JsonValue::Object(m)) => m,
        Some(_) => return Err(invalid("mcp")),
    };
    match mcp.get("servers") {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Object(s)) => Ok(Some(s)),
        Some(_) => Err(invalid("mcp.servers")),
    }
}

fn parse_openclaw_entry(name: &str, obj: &JsonObject, path: &Path) -> Result<ClientServerEntry> {
    if obj.contains_key("disabled") {
        return Err(SyncError::client_config(
            ClientId::OpenClaw,
            path,
            format!(
                "mcp.servers.{name} uses unsupported key 'disabled'; use 'enabled' boolean instead"
            ),
        ));
    }
    if obj.contains_key("workingDirectory") {
        return Err(SyncError::client_config(
            ClientId::OpenClaw,
            path,
            format!(
                "mcp.servers.{name} uses unsupported key 'workingDirectory'; use 'cwd' instead"
            ),
        ));
    }

    let enabled = match obj.get("enabled") {
        None | Some(JsonValue::Null) => true,
        Some(JsonValue::Bool(b)) => *b,
        Some(_) => {
            return Err(SyncError::client_config(
                ClientId::OpenClaw,
                path,
                format!("mcp.servers.{name}.enabled must be a boolean"),
            ));
        }
    };

    let has_command = obj.get("command").is_some_and(|v| !v.is_null());
    let has_url = obj.get("url").is_some_and(|v| !v.is_null());

    if has_command && has_url {
        return Err(SyncError::client_config(
            ClientId::OpenClaw,
            path,
            format!("mcp.servers.{name} cannot specify both 'command' and 'url'"),
        ));
    }
    if !has_command && !has_url {
        return Err(SyncError::client_config(
            ClientId::OpenClaw,
            path,
            format!("mcp.servers.{name} must specify either 'command' or 'url'"),
        ));
    }

    let transport = if has_command {
        let command = obj
            .get("command")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                SyncError::client_config(
                    ClientId::OpenClaw,
                    path,
                    format!("mcp.servers.{name}.command must be a string"),
                )
            })?
            .to_string();
        if command.trim().is_empty() {
            return Err(SyncError::client_config(
                ClientId::OpenClaw,
                path,
                format!("mcp.servers.{name}.command cannot be empty"),
            ));
        }

        match obj.get("transport") {
            None | Some(JsonValue::Null) => {}
            Some(JsonValue::String(s)) if s == "stdio" => {}
            Some(other) => {
                return Err(SyncError::client_config(
                    ClientId::OpenClaw,
                    path,
                    format!(
                        "mcp.servers.{name}.transport on a stdio server must be 'stdio', got {}",
                        json_kind(other)
                    ),
                ));
            }
        }

        let args = Location {
            client: ClientId::OpenClaw,
            path,
            at: format!("mcp.servers.{name}"),
        }
        .string_list(obj, "args")?;
        let cwd = match obj.get("cwd") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(SyncError::client_config(
                    ClientId::OpenClaw,
                    path,
                    format!("mcp.servers.{name}.cwd must be a string"),
                ));
            }
        };
        let env = parse_openclaw_sensitive_map(obj.get("env"), name, "env", path)?;

        Transport::Stdio {
            command,
            args,
            cwd,
            env,
        }
    } else {
        let url = obj
            .get("url")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                SyncError::client_config(
                    ClientId::OpenClaw,
                    path,
                    format!("mcp.servers.{name}.url must be a string"),
                )
            })?
            .to_string();
        if url.trim().is_empty() {
            return Err(SyncError::client_config(
                ClientId::OpenClaw,
                path,
                format!("mcp.servers.{name}.url cannot be empty"),
            ));
        }

        // OpenClaw runtime defaults omitted `transport` on `url` entries to `"sse"`,
        // and OpenClaw's Zod schema rejects `"transport": "http"`.
        let remote_transport = match obj.get("transport") {
            None | Some(JsonValue::Null) => Some(RemoteTransport::Sse),
            Some(JsonValue::String(s)) => match s.as_str() {
                "streamable-http" => Some(RemoteTransport::Http),
                "sse" => Some(RemoteTransport::Sse),
                other => {
                    return Err(SyncError::client_config(
                        ClientId::OpenClaw,
                        path,
                        format!(
                            "mcp.servers.{name}.transport '{other}' is unsupported in OpenClaw (expected 'streamable-http' or 'sse')"
                        ),
                    ));
                }
            },
            Some(_) => {
                return Err(SyncError::client_config(
                    ClientId::OpenClaw,
                    path,
                    format!("mcp.servers.{name}.transport must be a string"),
                ));
            }
        };

        let auth = match obj.get("auth") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(SyncError::client_config(
                    ClientId::OpenClaw,
                    path,
                    format!("mcp.servers.{name}.auth must be a string"),
                ));
            }
        };

        let headers = parse_openclaw_sensitive_map(obj.get("headers"), name, "headers", path)?;

        Transport::Remote {
            url,
            transport: remote_transport,
            auth,
            headers,
        }
    };

    Ok(ClientServerEntry {
        transport,
        enabled: Some(enabled),
        ext: json::ext(obj, SHARED_KEYS),
    })
}

fn build_openclaw_entry(
    name: &str,
    transport: &Transport,
    enabled: bool,
    ext: &BTreeMap<String, JsonValue>,
    path: &Path,
) -> Result<JsonObject> {
    if ext.contains_key("disabled") {
        return Err(SyncError::client_config(
            ClientId::OpenClaw,
            path,
            format!("ext.openclaw on server '{name}' cannot contain 'disabled'"),
        ));
    }
    if ext.contains_key("workingDirectory") {
        return Err(SyncError::client_config(
            ClientId::OpenClaw,
            path,
            format!("ext.openclaw on server '{name}' cannot contain 'workingDirectory'"),
        ));
    }

    let mut obj = JsonObject::new();
    if !enabled {
        obj.insert("enabled".into(), JsonValue::Bool(false));
    }

    match transport {
        Transport::Stdio {
            command,
            args,
            cwd,
            env,
        } => json::insert_stdio(&mut obj, command, args, cwd.as_deref(), env, true),
        Transport::Remote {
            url,
            transport,
            auth,
            headers,
        } => {
            obj.insert("url".into(), JsonValue::String(url.clone()));
            let wire_transport = match transport.unwrap_or(RemoteTransport::Http) {
                RemoteTransport::Http => "streamable-http",
                RemoteTransport::Sse => "sse",
            };
            obj.insert("transport".into(), JsonValue::String(wire_transport.into()));
            if let Some(a) = auth {
                obj.insert("auth".into(), JsonValue::String(a.clone()));
            }
            json::insert_string_map(&mut obj, "headers", headers);
        }
    }
    obj.extend(
        ext.iter()
            .filter(|(k, _)| !SHARED_KEYS.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone())),
    );

    Ok(obj)
}

fn parse_openclaw_sensitive_map(
    val: Option<&JsonValue>,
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
    let obj = val.as_object().ok_or_else(|| {
        SyncError::client_config(
            ClientId::OpenClaw,
            path,
            format!("mcp.servers.{server}.{field} must be an object"),
        )
    })?;
    for (k, v) in obj {
        let scalar = match v {
            JsonValue::String(s) => s.clone(),
            JsonValue::Number(n) => n.to_string(),
            JsonValue::Bool(b) => b.to_string(),
            _ => {
                return Err(SyncError::client_config(
                    ClientId::OpenClaw,
                    path,
                    format!(
                        "mcp.servers.{server}.{field}.{k} must be a string, number, or boolean"
                    ),
                ));
            }
        };
        out.insert(k.clone(), scalar);
    }
    Ok(out)
}

/// A value's JSON type, for error messages that must not echo the value itself.
fn json_kind(v: &JsonValue) -> &'static str {
    match v {
        JsonValue::Null => "null",
        JsonValue::Bool(_) => "a boolean",
        JsonValue::Number(_) => "a number",
        JsonValue::String(_) => "a different string",
        JsonValue::Array(_) => "an array",
        JsonValue::Object(_) => "an object",
    }
}

/// Parse an OpenClaw config file. OpenClaw accepts JSON5 (comments, trailing commas,
/// unquoted keys, single-quoted strings, hex and signed numbers). Object key order is
/// preserved because `serde_json` is built with `preserve_order`.
pub fn parse_openclaw_json5(raw: &str, path: &Path) -> Result<JsonValue> {
    let invalid = |detail: String| SyncError::client_config(ClientId::OpenClaw, path, detail);
    let stripped = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    if let Ok(val) = serde_json::from_str::<JsonValue>(stripped) {
        return Ok(val);
    }
    // The `json5` crate recurses once per nesting level and overflows the stack on
    // deeply nested input (around 256 levels on a 1 MiB Windows main thread in a debug
    // build), so reject anything deeper than a real config could be first.
    if max_nesting_depth(stripped) > MAX_JSON5_DEPTH {
        return Err(invalid(format!(
            "invalid JSON/JSON5: nested deeper than {MAX_JSON5_DEPTH} levels"
        )));
    }
    json5::from_str::<FiniteJson>(stripped)
        .map(|v| v.0)
        .map_err(|e| invalid(format!("invalid JSON/JSON5: {e}")))
}

/// A `serde_json::Value` built from JSON5 that rejects `Infinity`, `NaN` and numbers
/// that overflow `f64`. `serde_json::Value` would silently turn those into `null`, and
/// the next write would then replace an unrelated setting with `null`.
struct FiniteJson(JsonValue);

impl<'de> serde::Deserialize<'de> for FiniteJson {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        d.deserialize_any(FiniteJsonVisitor).map(FiniteJson)
    }
}

struct FiniteJsonVisitor;

impl<'de> serde::de::Visitor<'de> for FiniteJsonVisitor {
    type Value = JsonValue;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a JSON5 value")
    }
    fn visit_bool<E>(self, v: bool) -> std::result::Result<JsonValue, E> {
        Ok(JsonValue::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> std::result::Result<JsonValue, E> {
        Ok(JsonValue::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> std::result::Result<JsonValue, E> {
        Ok(JsonValue::from(v))
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<JsonValue, E> {
        serde_json::Number::from_f64(v)
            .map(JsonValue::Number)
            .ok_or_else(|| E::custom("Infinity, NaN and out-of-range numbers are not supported"))
    }
    fn visit_str<E>(self, v: &str) -> std::result::Result<JsonValue, E> {
        Ok(JsonValue::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> std::result::Result<JsonValue, E> {
        Ok(JsonValue::String(v))
    }
    fn visit_unit<E>(self) -> std::result::Result<JsonValue, E> {
        Ok(JsonValue::Null)
    }
    fn visit_none<E>(self) -> std::result::Result<JsonValue, E> {
        Ok(JsonValue::Null)
    }
    fn visit_some<D: serde::Deserializer<'de>>(
        self,
        d: D,
    ) -> std::result::Result<JsonValue, D::Error> {
        d.deserialize_any(self)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<JsonValue, A::Error> {
        let mut out = Vec::new();
        while let Some(FiniteJson(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(JsonValue::Array(out))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<JsonValue, A::Error> {
        let mut out = serde_json::Map::new();
        while let Some((k, FiniteJson(v))) = map.next_entry::<String, FiniteJson>()? {
            out.insert(k, v);
        }
        Ok(JsonValue::Object(out))
    }
}

const MAX_JSON5_DEPTH: usize = 64;

/// Structural bracket nesting depth. Brackets inside strings (`"..."` or `'...'`, with
/// backslash escapes) and comments (`// ...` and `/* ... */`) are skipped, so text can
/// neither hide real nesting nor make a shallow file look deep.
fn max_nesting_depth(input: &str) -> usize {
    let bytes = input.as_bytes();
    let mut depth = 0usize;
    let mut max = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'{' | b'[' => {
                depth += 1;
                max = max.max(depth);
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            quote @ (b'"' | b'\'') => {
                i += 1;
                while i < bytes.len() && bytes[i] != quote {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                // JSON5 line comments end at LF, CR, U+2028 or U+2029.
                while i < bytes.len()
                    && !matches!(bytes[i], b'\n' | b'\r')
                    && !bytes[i..].starts_with("\u{2028}".as_bytes())
                    && !bytes[i..].starts_with("\u{2029}".as_bytes())
                {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    max
}

#[cfg(test)]
mod tests {
    #[test]
    fn json5_non_finite_numbers_are_rejected() {
        let p = Path::new("C:/Users/example/.openclaw/openclaw.json");
        for raw in [
            "{gateway: {timeout: Infinity}}",
            "{gateway: {timeout: -Infinity}}",
            "{gateway: {timeout: NaN}}",
            "{gateway: {timeout: 1e999}}",
        ] {
            let err = parse_openclaw_json5(raw, p).unwrap_err().to_string();
            assert!(err.contains("not supported"), "{raw}: {err}");
        }
    }

    #[test]
    fn json5_finite_numbers_and_siblings_survive() {
        let p = Path::new("C:/Users/example/.openclaw/openclaw.json");
        let v = parse_openclaw_json5(
            "{gateway: {timeout: 1.5e3, port: 0x1F, neg: -2,}, mcp: {servers: {}}}",
            p,
        )
        .unwrap();
        assert_eq!(v["gateway"]["timeout"], serde_json::json!(1500.0));
        assert_eq!(v["gateway"]["port"], serde_json::json!(31));
        assert_eq!(v["gateway"]["neg"], serde_json::json!(-2));
        let keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["gateway", "mcp"]);
    }

    use super::*;
    use std::path::PathBuf;

    #[test]
    fn json5_numbers_strings_bom_and_invalid_inputs() {
        let dummy = PathBuf::from("openclaw.json");
        let raw = "\u{FEFF}{\n\
            // comment\n\
            $hex: 0x10,\n\
            _negHex: -0x20,\n\
            leadDot: .5,\n\
            trailDot: 5.,\n\
            plusInt: +42,\n\
            singleStr: 'hello \"world\" \\'ok\\' \\\ncontinued',\n\
            unicodePair: \"\\uD83D\\uDE80\",\n\
        }";
        let val = parse_openclaw_json5(raw, &dummy).unwrap();
        assert_eq!(val["$hex"], 16);
        assert_eq!(val["_negHex"], -32);
        assert_eq!(val["leadDot"], 0.5);
        assert_eq!(val["trailDot"], 5.0);
        assert_eq!(val["plusInt"], 42);
        assert_eq!(val["singleStr"], "hello \"world\" 'ok' continued");
        assert_eq!(val["unicodePair"], "🚀");

        // Invalid JSON5 forms must fail cleanly without panicking.
        for bad in [
            "{ /* unterminated }",
            "{ a: 01 }",
            "[1,,2]",
            "{ a: 1 } trailing",
            "{ 'unterminated: 1 }",
        ] {
            assert!(
                parse_openclaw_json5(bad, &dummy).is_err(),
                "expected error for invalid JSON5: {bad}"
            );
        }
    }

    #[test]
    fn json5_keeps_key_order_and_rejects_deep_nesting_without_overflowing() {
        let dummy = PathBuf::from("openclaw.json");
        let val =
            parse_openclaw_json5("{ zeta: 1, alpha: 2, /* c */ mid: [1, 2,], }", &dummy).unwrap();
        let keys: Vec<&String> = val.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["zeta", "alpha", "mid"]);

        let ok_depth = format!(
            "{}1{}",
            "[".repeat(MAX_JSON5_DEPTH),
            "]".repeat(MAX_JSON5_DEPTH)
        );
        assert!(parse_openclaw_json5(&format!("{ok_depth} // c"), &dummy).is_ok());

        let deep = format!("{}1", "{a:[".repeat(100_000));
        let err = parse_openclaw_json5(&deep, &dummy).unwrap_err();
        assert!(err.to_string().contains("nested deeper"), "{err}");
    }

    #[test]
    fn depth_scan_ignores_brackets_in_strings_and_comments() {
        let dummy = PathBuf::from("openclaw.json");

        // Closing brackets inside strings must not cancel real nesting: structural depth
        // is 300 here, which must be rejected instead of reaching the json5 parser.
        let hidden = format!(
            "{}0{} // json5 only",
            "[\"]\",".repeat(300),
            "]".repeat(300)
        );
        assert_eq!(max_nesting_depth(&hidden), 300);
        let err = parse_openclaw_json5(&hidden, &dummy).unwrap_err();
        assert!(err.to_string().contains("nested deeper"), "{err}");

        // Opening brackets in text must not make a shallow file look deep.
        let text = "[".repeat(200);
        let shallow =
            format!("{{ a: '{text}', b: \"{text}\", /* {text} */ c: 1, // {text}\n d: 'it\\'s' }}");
        assert_eq!(max_nesting_depth(&shallow), 1);
        let val = parse_openclaw_json5(&shallow, &dummy).unwrap();
        assert_eq!(val["c"], 1);
        assert_eq!(val["d"], "it's");
    }

    /// A `//` comment ends at any JSON5 line terminator. If the scanner only knew LF,
    /// deep nesting after a CR-, U+2028- or U+2029-terminated comment would be hidden.
    #[test]
    fn depth_scan_ends_line_comments_at_every_line_terminator() {
        let dummy = PathBuf::from("openclaw.json");
        for term in ["\n", "\r", "\u{2028}", "\u{2029}"] {
            let deep = format!("// c{term}{}0{}", "[".repeat(300), "]".repeat(300));
            assert_eq!(max_nesting_depth(&deep), 300, "terminator {term:?}");
            let err = parse_openclaw_json5(&deep, &dummy).unwrap_err();
            assert!(err.to_string().contains("nested deeper"), "{err}");
        }
    }
}
