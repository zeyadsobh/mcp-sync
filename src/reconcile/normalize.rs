//! Normalising literal-secret client entries back into `${VAR}` templates.
//!
//! Copilot, Claude, Antigravity and Codex store literal secret values. Before those
//! entries can be compared with the manifest, each secret value is mapped back onto
//! the manifest's placeholder (or a newly minted `MCP_<SERVER>_<KEY>` variable), and
//! the literal value is recorded as an observation for secret reconciliation.

use crate::model::{ClientId, PeerId, Transport};
use crate::secrets::{
    FieldKind, extract_placeholders, is_unredacted_secret, mint_var_name, split_auth_scheme,
    split_single_placeholder,
};
use std::collections::{BTreeMap, BTreeSet};

/// Maps literal secrets back to variables. One per sync pass, shared by every client,
/// so a field gets the same minted variable in each client.
pub(super) struct Normalizer {
    /// Variables already in use; minted names avoid them.
    known_vars: BTreeSet<String>,
    /// The variable minted for each `(server, kind, key)` field in this pass.
    minted_for_field: BTreeMap<(String, FieldKind, String), String>,
    /// Literal values seen per variable, with the client they came from.
    pub(super) observations: BTreeMap<String, Vec<(PeerId, String)>>,
    /// Variables minted in this pass, per server.
    pub(super) minted_by_server: BTreeMap<String, BTreeSet<String>>,
}

impl Normalizer {
    pub(super) fn new(known_vars: BTreeSet<String>) -> Self {
        Self {
            known_vars,
            minted_for_field: BTreeMap::new(),
            observations: BTreeMap::new(),
            minted_by_server: BTreeMap::new(),
        }
    }

    /// `transport` with every secret `env` or header value replaced by its template.
    /// `manifest_transport` supplies the templates; `fallback_templates` (from the
    /// ledger) covers a server deleted from the manifest.
    pub(super) fn transport(
        &mut self,
        server: &str,
        client: ClientId,
        transport: &Transport,
        manifest_transport: Option<&Transport>,
        fallback_templates: Option<&BTreeMap<String, String>>,
    ) -> Transport {
        match transport {
            Transport::Stdio {
                command,
                args,
                cwd,
                env,
            } => {
                let manifest_env = match manifest_transport {
                    Some(Transport::Stdio { env, .. }) => Some(env),
                    _ => None,
                };
                let mut norm_env = BTreeMap::new();
                for (k, v) in env {
                    let tpl = manifest_env
                        .and_then(|m| m.get(k))
                        .or_else(|| fallback_templates.and_then(|ft| ft.get(&format!("env:{k}"))))
                        .map(String::as_str);
                    let norm_v = self.field(server, client, FieldKind::Env, k, v, tpl);
                    norm_env.insert(k.clone(), norm_v);
                }
                Transport::Stdio {
                    command: command.clone(),
                    args: args.clone(),
                    cwd: cwd.clone(),
                    env: norm_env,
                }
            }
            Transport::Remote {
                url,
                transport,
                auth,
                headers,
            } => {
                let manifest_headers = match manifest_transport {
                    Some(Transport::Remote { headers, .. }) => Some(headers),
                    _ => None,
                };
                let mut norm_headers = BTreeMap::new();
                for (k, v) in headers {
                    let tpl = manifest_headers
                        .and_then(|m| m.get(k))
                        .or_else(|| {
                            fallback_templates.and_then(|ft| ft.get(&format!("header:{k}")))
                        })
                        .map(String::as_str);
                    let norm_v = self.field(server, client, FieldKind::Header, k, v, tpl);
                    norm_headers.insert(k.clone(), norm_v);
                }
                Transport::Remote {
                    url: url.clone(),
                    transport: *transport,
                    auth: auth.clone(),
                    headers: norm_headers,
                }
            }
        }
    }

    /// One field's value, normalized; records the literal secret it held.
    fn field(
        &mut self,
        server: &str,
        client: ClientId,
        kind: FieldKind,
        key: &str,
        raw_value: &str,
        manifest_template: Option<&str>,
    ) -> String {
        // If client value literally contains `${VAR}` placeholders (e.g., unresolved missing secret),
        // preserve it as a template without treating the literal placeholder text as a rotated secret.
        if !extract_placeholders(raw_value).is_empty()
            && !is_unredacted_secret(kind, key, raw_value)
        {
            return raw_value.to_string();
        }

        // 1. If manifest already maps this field to a single `${VAR}` template, reuse that variable!
        if let Some(tpl) = manifest_template
            && let Some((prefix, var, suffix)) = split_single_placeholder(tpl)
        {
            if raw_value.starts_with(prefix)
                && raw_value.ends_with(suffix)
                && raw_value.len() >= prefix.len() + suffix.len()
            {
                let payload = &raw_value[prefix.len()..raw_value.len() - suffix.len()];
                if !payload.is_empty() {
                    self.observations
                        .entry(var.to_string())
                        .or_default()
                        .push((PeerId::from(client), payload.to_string()));
                }
                return tpl.to_string();
            }
            // Auth scheme prefix may have been changed (e.g., `Bearer ` -> `Token `) while
            // still carrying a secret for the same mapped variable.
            if let Some((new_prefix, payload)) = split_auth_scheme(raw_value) {
                self.observations
                    .entry(var.to_string())
                    .or_default()
                    .push((PeerId::from(client), payload.to_string()));
                return format!("{new_prefix}${{{var}}}");
            }
            // Fallback: if value is still secret, reuse `var` directly.
            if is_unredacted_secret(kind, key, raw_value) {
                self.observations
                    .entry(var.to_string())
                    .or_default()
                    .push((PeerId::from(client), raw_value.to_string()));
                return format!("${{{var}}}");
            }
        }

        // 2. No existing template: check if the field is a secret that needs extraction + minting.
        if !is_unredacted_secret(kind, key, raw_value) {
            return raw_value.to_string();
        }

        let field_key = (server.to_string(), kind, key.to_string());
        let var = if let Some(existing) = self.minted_for_field.get(&field_key) {
            existing.clone()
        } else {
            let minted = mint_var_name(server, key, &self.known_vars);
            self.known_vars.insert(minted.clone());
            self.minted_for_field.insert(field_key, minted.clone());
            minted
        };

        self.minted_by_server
            .entry(server.to_string())
            .or_default()
            .insert(var.clone());

        if let Some((prefix, payload)) = split_auth_scheme(raw_value) {
            self.observations
                .entry(var.clone())
                .or_default()
                .push((PeerId::from(client), payload.to_string()));
            format!("{prefix}${{{var}}}")
        } else {
            self.observations
                .entry(var.clone())
                .or_default()
                .push((PeerId::from(client), raw_value.to_string()));
            format!("${{{var}}}")
        }
    }
}
