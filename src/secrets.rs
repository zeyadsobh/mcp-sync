use crate::error::{Result, SyncError};
use crate::fs_atomic::{WriteTracker, atomic_write_if_changed};
use crate::model::{ServerSpec, Transport};
use crate::vault::SecretVault;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::fs;
use std::ops::Range;
use std::path::Path;

/// Field category for secret classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FieldKind {
    Env,
    Header,
}

/// Validate a secret variable name against `^[A-Z_][A-Z0-9_]*$`.
pub fn validate_var_name(name: &str) -> Result<()> {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(SyncError::InvalidSecretName(name.to_string()));
    };
    if !(first.is_ascii_uppercase() || first == '_') {
        return Err(SyncError::InvalidSecretName(name.to_string()));
    }
    if !chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') {
        return Err(SyncError::InvalidSecretName(name.to_string()));
    }
    Ok(())
}

/// Every valid `${VAR}` placeholder in `input`, in order: its byte range and the name.
fn placeholders(input: &str) -> impl Iterator<Item = (Range<usize>, &str)> {
    let mut pos = 0;
    std::iter::from_fn(move || {
        while let Some(rel) = input[pos..].find("${") {
            let start = pos + rel;
            if let Some(len) = input[start + 2..].find('}') {
                let name = &input[start + 2..start + 2 + len];
                if validate_var_name(name).is_ok() {
                    pos = start + 3 + len;
                    return Some((start..pos, name));
                }
            }
            pos = start + 1;
        }
        None
    })
}

/// `input` with each placeholder replaced by `with(name, placeholder_text)`.
fn replace_placeholders<E>(
    input: &str,
    mut with: impl FnMut(&str, &str) -> std::result::Result<String, E>,
) -> std::result::Result<String, E> {
    let mut out = String::with_capacity(input.len());
    let mut last = 0;
    for (range, name) in placeholders(input) {
        out.push_str(&input[last..range.start]);
        out.push_str(&with(name, &input[range.clone()])?);
        last = range.end;
    }
    out.push_str(&input[last..]);
    Ok(out)
}

/// Extract all `${VAR}` placeholder variable names appearing in `input`, preserving order.
pub fn extract_placeholders(input: &str) -> Vec<String> {
    placeholders(input)
        .map(|(_, name)| name.to_string())
        .collect()
}

/// If `template` contains exactly one `${VAR}` placeholder, return `(prefix, var_name, suffix)`.
pub fn split_single_placeholder(template: &str) -> Option<(&str, &str, &str)> {
    let mut found = placeholders(template);
    let (range, name) = found.next()?;
    if found.next().is_some() {
        return None;
    }
    Some((&template[..range.start], name, &template[range.end..]))
}

/// `input` without its placeholders, to inspect the literal text for secret shapes.
fn strip_placeholders(input: &str) -> String {
    let Ok(stripped) = replace_placeholders::<Infallible>(input, |_, _| Ok(String::new()));
    stripped
}

/// Check if an HTTP header name is an authentication / credential-carrying header.
pub fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "x-api-key"
            | "api-key"
            | "apikey"
            | "x-auth-token"
            | "x-access-token"
            | "x-secret"
            | "x-secret-key"
            | "x-token"
            | "cookie"
            | "set-cookie"
    ) || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("credential")
        || lower.contains("api-key")
        || lower.contains("api_key")
        || lower.contains("auth")
}

/// Check if an environment variable name is secret-named.
///
/// Non-secret configuration keys like `CALDAV_BASE_URL`, `CALENDAR_TIMEZONE`,
/// `CALENDAR_SESSION_DIR`, `CALENDAR_DEFAULT_NAME`, `CALENDAR_LOCATION_HINT`, and
/// `AZURE_TENANT_ID` return `false`.
pub fn is_sensitive_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    const SUBSTRINGS: &[&str] = &[
        "PASSWORD",
        "PASSWD",
        "SECRET",
        "TOKEN",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "CREDENTIAL",
        "ACCESS_KEY",
        "AUTH_KEY",
        "SIGNING_KEY",
        "ENCRYPTION_KEY",
        "SESSION_KEY",
        "BEARER",
        "COOKIE",
    ];
    if SUBSTRINGS.iter().any(|pat| upper.contains(pat)) {
        return true;
    }
    upper == "PAT" || upper.ends_with("_PAT")
}

/// Check whether a raw literal string looks like a known credential value shape.
pub fn looks_like_secret_value(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }

    // Known token prefixes anywhere in the literal portion.
    const KNOWN_PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "AIza",
        "AKIA",
    ];
    for prefix in KNOWN_PREFIXES {
        if trimmed.contains(prefix) {
            return true;
        }
    }

    // `sk-...` style API keys (OpenAI / Anthropic / Stripe).
    if let Some(idx) = trimmed.find("sk-") {
        let after = &trimmed[idx + 3..];
        let token_len = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .count();
        if token_len >= 4 {
            return true;
        }
    }

    // PEM private key blocks.
    if trimmed.contains("-----BEGIN ") && trimmed.contains("PRIVATE KEY-----") {
        return true;
    }

    // `Bearer <literal>` or `Basic <literal>` where payload is non-empty and not a placeholder.
    if let Some((_, payload)) = split_auth_scheme(trimmed) {
        let p = payload.trim();
        if !p.is_empty() && extract_placeholders(p).is_empty() {
            return true;
        }
    }

    // Embedded credentials in URL (`scheme://user:pass@host`) where password is not a placeholder.
    if let Some(scheme_idx) = trimmed.find("://") {
        let rest = &trimmed[scheme_idx + 3..];
        let authority = rest.split('/').next().unwrap_or("");
        if let Some(at_idx) = authority.rfind('@') {
            let userinfo = &authority[..at_idx];
            if let Some(colon_idx) = userinfo.find(':') {
                let pass = &userinfo[colon_idx + 1..];
                if !pass.is_empty() && extract_placeholders(pass).is_empty() {
                    return true;
                }
            }
        }
    }

    false
}

/// Split an authorization-scheme-prefixed value like `"Bearer abc123"` into `("Bearer ", "abc123")`.
pub fn split_auth_scheme(value: &str) -> Option<(&str, &str)> {
    const SCHEMES: &[&str] = &["bearer", "basic", "token", "apikey"];
    let bytes = value.as_bytes();
    let ws_pos = bytes.iter().position(|b| b.is_ascii_whitespace())?;
    let scheme = &value[..ws_pos];
    if !SCHEMES.iter().any(|s| scheme.eq_ignore_ascii_case(s)) {
        return None;
    }
    let payload_start = bytes[ws_pos..]
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|rel| ws_pos + rel)?;
    let prefix = &value[..payload_start];
    let payload = &value[payload_start..];
    if payload.is_empty() {
        return None;
    }
    Some((prefix, payload))
}

/// Returns `true` if a `(kind, key, value)` field contains an unredacted plaintext secret.
pub fn is_unredacted_secret(kind: FieldKind, key: &str, value: &str) -> bool {
    if value.trim().is_empty() {
        return false;
    }

    let placeholders = extract_placeholders(value);
    let literal_remainder = strip_placeholders(value);

    // Even when placeholders exist, check if the remaining literal text contains a raw secret shape.
    if looks_like_secret_value(&literal_remainder) {
        return true;
    }

    // If the value already has a placeholder covering the secret part (e.g. "${VAR}" or "Bearer ${VAR}"),
    // and no literal secret shape remains, it is properly redacted.
    if !placeholders.is_empty() {
        return false;
    }

    // No placeholders present: check key name and value shape.
    let key_is_sensitive = match kind {
        FieldKind::Env => is_sensitive_env_name(key),
        FieldKind::Header => is_sensitive_header_name(key),
    };

    key_is_sensitive || looks_like_secret_value(value)
}

/// Hard plaintext guard for `manifest.toml`, OpenClaw `openclaw.json`, and Hermes `config.yaml`.
/// Refuses any server containing unredacted secrets in `env` or `headers`.
pub fn check_server_plaintext_guard(
    location: &str,
    server_name: &str,
    transport: &Transport,
) -> Result<()> {
    match transport {
        Transport::Stdio { env, .. } => {
            for (k, v) in env {
                if is_unredacted_secret(FieldKind::Env, k, v) {
                    return Err(SyncError::PlaintextSecret {
                        location: location.to_string(),
                        detail: format!(
                            "server '{server_name}' env key '{k}' contains an unredacted secret; use a ${{VAR}} placeholder instead"
                        ),
                    });
                }
            }
        }
        Transport::Remote { headers, url, .. } => {
            if looks_like_secret_value(url) && extract_placeholders(url).is_empty() {
                return Err(SyncError::PlaintextSecret {
                    location: location.to_string(),
                    detail: format!(
                        "server '{server_name}' url contains an unredacted credential; use a ${{VAR}} placeholder instead"
                    ),
                });
            }
            for (k, v) in headers {
                if is_unredacted_secret(FieldKind::Header, k, v) {
                    return Err(SyncError::PlaintextSecret {
                        location: location.to_string(),
                        detail: format!(
                            "server '{server_name}' header '{k}' contains an unredacted secret; use a ${{VAR}} placeholder instead"
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Mint a deterministic, valid environment variable name `MCP_<UPPER_SERVER>_<UPPER_KEY>`,
/// appending `_2`, `_3`, ... if already claimed in `existing_vars`.
pub fn mint_var_name(server: &str, key: &str, existing_vars: &BTreeSet<String>) -> String {
    let norm = |s: &str| -> String {
        let mut out = String::new();
        let mut prev_us = false;
        for ch in s.chars() {
            if ch.is_ascii_alphanumeric() {
                out.push(ch.to_ascii_uppercase());
                prev_us = false;
            } else if !prev_us && !out.is_empty() {
                out.push('_');
                prev_us = true;
            }
        }
        out.trim_end_matches('_').to_string()
    };

    let s = norm(server);
    let k = norm(key);
    let base = match (s.is_empty(), k.is_empty()) {
        (false, false) => format!("MCP_{s}_{k}"),
        (false, true) => format!("MCP_{s}_SECRET"),
        (true, false) => format!("MCP_{k}"),
        (true, true) => "MCP_SECRET".to_string(),
    };

    if !existing_vars.contains(&base) {
        return base;
    }
    for n in 2.. {
        let candidate = format!("{base}_{n}");
        if !existing_vars.contains(&candidate) {
            return candidate;
        }
    }
    unreachable!()
}

/// Collect all `${VAR}` names referenced by a single `Transport`.
pub fn collect_transport_vars(transport: &Transport) -> BTreeSet<String> {
    let mut vars = BTreeSet::new();
    match transport {
        Transport::Stdio { env, .. } => {
            for v in env.values() {
                vars.extend(extract_placeholders(v));
            }
        }
        Transport::Remote { url, headers, .. } => {
            vars.extend(extract_placeholders(url));
            for v in headers.values() {
                vars.extend(extract_placeholders(v));
            }
        }
    }
    vars
}

/// Collect a map `VAR -> sorted list of referencing server names` across all servers.
pub fn collect_manifest_var_refs(
    servers: &BTreeMap<String, ServerSpec>,
) -> BTreeMap<String, Vec<String>> {
    let mut refs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, spec) in servers {
        for var in collect_transport_vars(&spec.transport) {
            refs.entry(var).or_default().push(name.clone());
        }
    }
    refs
}

/// Resolve all `${VAR}` placeholders in `input` using `vault`.
/// Missing variables are left verbatim as `${VAR}` and recorded in `missing`.
pub fn resolve_placeholders(
    input: &str,
    vault: &dyn SecretVault,
    missing: &mut BTreeSet<String>,
) -> Result<String> {
    replace_placeholders(input, |name, text| {
        Ok(vault.get(name)?.unwrap_or_else(|| {
            missing.insert(name.to_string());
            text.to_string()
        }))
    })
}

/// Resolve all `${VAR}` placeholders across a `Transport` for materialization into a literal-secret client.
pub fn resolve_transport_secrets(
    transport: &Transport,
    vault: &dyn SecretVault,
    missing: &mut BTreeSet<String>,
) -> Result<Transport> {
    match transport {
        Transport::Stdio {
            command,
            args,
            cwd,
            env,
        } => {
            let mut resolved_env = BTreeMap::new();
            for (k, v) in env {
                resolved_env.insert(k.clone(), resolve_placeholders(v, vault, missing)?);
            }
            Ok(Transport::Stdio {
                command: command.clone(),
                args: args.clone(),
                cwd: cwd.clone(),
                env: resolved_env,
            })
        }
        Transport::Remote {
            url,
            transport,
            auth,
            headers,
        } => {
            let resolved_url = resolve_placeholders(url, vault, missing)?;
            let mut resolved_headers = BTreeMap::new();
            for (k, v) in headers {
                resolved_headers.insert(k.clone(), resolve_placeholders(v, vault, missing)?);
            }
            Ok(Transport::Remote {
                url: resolved_url,
                transport: *transport,
                auth: auth.clone(),
                headers: resolved_headers,
            })
        }
    }
}

/// Parse a `.env` file (OpenClaw or Hermes) into a `BTreeMap<KEY, VALUE>`, handling `export `, quotes, and comments.
pub fn read_env_file(path: &Path) -> Result<BTreeMap<String, String>> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let content = fs::read_to_string(path).map_err(|e| SyncError::io_path(path, e))?;
    Ok(parse_env_str(&content))
}

pub fn parse_env_str(content: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw_line in content.lines() {
        if let Some((k, v)) = parse_env_line(raw_line) {
            map.insert(k, v);
        }
    }
    map
}

fn parse_env_line(raw_line: &str) -> Option<(String, String)> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let without_export = trimmed
        .strip_prefix("export ")
        .map(str::trim_start)
        .unwrap_or(trimmed);
    let eq = without_export.find('=')?;
    let key = without_export[..eq].trim();
    if key.is_empty() || validate_var_name(key).is_err() {
        return None;
    }
    let raw_val = without_export[eq + 1..].trim();
    let val = unquote_env_value(raw_val);
    Some((key.to_string(), val))
}

fn unquote_env_value(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let inner = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        out
    } else if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        raw[1..raw.len() - 1].to_string()
    } else {
        raw.to_string()
    }
}

fn format_env_value(val: &str) -> String {
    let needs_quotes = val.is_empty()
        || val.chars().any(|c| {
            c.is_whitespace() || matches!(c, '#' | '"' | '\'' | '\\' | '$' | '`' | '\n' | '\r')
        });
    if !needs_quotes {
        return val.to_string();
    }
    let mut escaped = String::with_capacity(val.len() + 2);
    escaped.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            other => escaped.push(other),
        }
    }
    escaped.push('"');
    escaped
}

/// Surgically update a `.env` file (OpenClaw or Hermes): set keys in `updates`, remove keys in `removals`,
/// preserving all unrelated variables, comments, and blank lines byte-for-byte.
/// Written atomically with an owner-only Windows NTFS DACL.
pub fn update_env_file(
    path: &Path,
    updates: &BTreeMap<String, String>,
    removals: &BTreeSet<String>,
    tracker: Option<&mut WriteTracker>,
) -> Result<bool> {
    if updates.is_empty() && removals.is_empty() {
        return Ok(false);
    }

    let existing = if path.exists() {
        fs::read_to_string(path).map_err(|e| SyncError::io_path(path, e))?
    } else {
        if updates.is_empty() {
            return Ok(false);
        }
        String::new()
    };

    let line_ending = if existing.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };

    let mut out_lines: Vec<String> = Vec::new();
    let mut handled: BTreeSet<String> = BTreeSet::new();

    for line in existing.split('\n') {
        let clean = line.strip_suffix('\r').unwrap_or(line);
        if let Some((key, _)) = parse_env_line(clean) {
            if removals.contains(&key) && !updates.contains_key(&key) {
                continue;
            }
            if let Some(new_val) = updates.get(&key) {
                if handled.insert(key.clone()) {
                    out_lines.push(format!("{key}={}", format_env_value(new_val)));
                }
                continue;
            }
        }
        out_lines.push(clean.to_string());
    }

    // Pop the single trailing empty element produced by splitting a trailing-newline string.
    if existing.ends_with('\n') && out_lines.last().is_some_and(|l| l.is_empty()) {
        out_lines.pop();
    }

    for (key, val) in updates {
        if !handled.contains(key) {
            out_lines.push(format!("{key}={}", format_env_value(val)));
        }
    }

    let mut rendered = out_lines.join(line_ending);
    if !rendered.is_empty() {
        rendered.push_str(line_ending);
    }

    atomic_write_if_changed(path, rendered.as_bytes(), true, tracker)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_secret_env_keys_pass_through() {
        let plain = [
            ("CALDAV_BASE_URL", "https://caldav.example.com"),
            ("CALENDAR_TIMEZONE", "Etc/UTC"),
            ("CALENDAR_SESSION_DIR", "C:/Users/example/.calendar-mcp"),
            ("CALENDAR_DEFAULT_NAME", "Personal"),
            ("CALENDAR_LOCATION_HINT", "London"),
            ("AZURE_TENANT_ID", "11111111-2222-3333-4444-555555555555"),
        ];
        for (k, v) in plain {
            assert!(
                !is_unredacted_secret(FieldKind::Env, k, v),
                "expected {k} to be plain non-secret"
            );
        }
    }

    #[test]
    fn secret_keys_headers_and_shapes_detected() {
        assert!(is_unredacted_secret(
            FieldKind::Env,
            "CALENDAR_APP_PASSWORD",
            "abcd-efgh"
        ));
        assert!(is_unredacted_secret(
            FieldKind::Env,
            "GITHUB_TOKEN",
            "ghp_1234567890"
        ));
        assert!(is_unredacted_secret(
            FieldKind::Env,
            "PLAIN_NAME",
            "sk-proj-secret1234"
        ));
        assert!(is_unredacted_secret(
            FieldKind::Header,
            "Authorization",
            "Bearer literal_token"
        ));
        assert!(is_unredacted_secret(
            FieldKind::Header,
            "X-API-Key",
            "my-key"
        ));

        // Properly redacted placeholders pass.
        assert!(!is_unredacted_secret(
            FieldKind::Env,
            "CALENDAR_APP_PASSWORD",
            "${CALENDAR_APP_PASSWORD}"
        ));
        assert!(!is_unredacted_secret(
            FieldKind::Header,
            "Authorization",
            "Bearer ${GITHUB_TOKEN}"
        ));
        assert!(!is_unredacted_secret(
            FieldKind::Header,
            "X-API-Key",
            "${MY_API_KEY}"
        ));
    }

    #[test]
    fn placeholder_scanner_edge_cases() {
        let input = "a ${} ${lower} $${A} ${B_1}${unclosed";
        assert_eq!(extract_placeholders(input), ["A", "B_1"]);
        assert_eq!(strip_placeholders(input), "a ${} ${lower} $ ${unclosed");
        assert_eq!(
            split_single_placeholder("Bearer ${TOK} x"),
            Some(("Bearer ", "TOK", " x"))
        );
        assert_eq!(split_single_placeholder("${A}${B}"), None);
        assert_eq!(split_single_placeholder("plain"), None);
    }

    #[test]
    fn mint_var_name_sanitizes_and_dedupes() {
        let mut existing = BTreeSet::new();
        let a = mint_var_name("github-mcp", "Authorization", &existing);
        assert_eq!(a, "MCP_GITHUB_MCP_AUTHORIZATION");
        existing.insert(a);
        let b = mint_var_name("github-mcp", "Authorization", &existing);
        assert_eq!(b, "MCP_GITHUB_MCP_AUTHORIZATION_2");
    }
}
