use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

/// Supported MCP client identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientId {
    OpenClaw,
    Hermes,
    Copilot,
    Claude,
    Agy,
    Codex,
}

impl ClientId {
    pub const ALL: [ClientId; 6] = [
        ClientId::OpenClaw,
        ClientId::Hermes,
        ClientId::Copilot,
        ClientId::Claude,
        ClientId::Agy,
        ClientId::Codex,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ClientId::OpenClaw => "openclaw",
            ClientId::Hermes => "hermes",
            ClientId::Copilot => "copilot",
            ClientId::Claude => "claude",
            ClientId::Agy => "agy",
            ClientId::Codex => "codex",
        }
    }

    /// Whether this client has a native per-server enabled/disabled field.
    pub fn supports_native_disable(self) -> bool {
        matches!(
            self,
            ClientId::OpenClaw | ClientId::Hermes | ClientId::Agy | ClientId::Codex
        )
    }

    /// Whether this client stores `${VAR}` placeholders directly instead of resolved secrets.
    pub fn uses_placeholder_secrets(self) -> bool {
        matches!(self, ClientId::OpenClaw | ClientId::Hermes)
    }

    /// The clients that keep `${VAR}` placeholders and read values from a `.env` file.
    pub fn placeholder_clients() -> impl Iterator<Item = ClientId> {
        Self::ALL
            .into_iter()
            .filter(|c| c.uses_placeholder_secrets())
    }

    /// Whether this client supports pure SSE remote transport (`transport = "sse"`).
    pub fn supports_sse(self) -> bool {
        !matches!(self, ClientId::Agy)
    }

    /// Whether this client stores a remote transport type (`http` vs `sse`).
    pub fn stores_remote_transport(self) -> bool {
        matches!(
            self,
            ClientId::OpenClaw | ClientId::Hermes | ClientId::Copilot | ClientId::Claude
        )
    }

    /// Whether this client stores the `auth` field natively.
    pub fn stores_auth(self) -> bool {
        matches!(self, ClientId::OpenClaw | ClientId::Hermes)
    }

    /// Whether a server spec should be materialized into this client's config file.
    pub fn should_materialize(self, server: &ServerSpec) -> bool {
        if !server.clients.contains(&self) {
            return false;
        }
        if !server.enabled && !self.supports_native_disable() {
            return false;
        }
        !server.transport.is_sse() || self.supports_sse()
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ClientId {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "openclaw" => Ok(ClientId::OpenClaw),
            "hermes" => Ok(ClientId::Hermes),
            "copilot" => Ok(ClientId::Copilot),
            "claude" => Ok(ClientId::Claude),
            "agy" => Ok(ClientId::Agy),
            "codex" => Ok(ClientId::Codex),
            other => Err(format!(
                "invalid client id '{other}' (expected one of: openclaw, hermes, copilot, claude, agy, codex)"
            )),
        }
    }
}

/// Reconciliation peer identifier (for conflict reporting and `--prefer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerId {
    Manifest,
    OpenClaw,
    Hermes,
    Copilot,
    Claude,
    Agy,
    Codex,
}

impl PeerId {
    pub fn as_str(self) -> &'static str {
        match self {
            PeerId::Manifest => "manifest",
            PeerId::OpenClaw => "openclaw",
            PeerId::Hermes => "hermes",
            PeerId::Copilot => "copilot",
            PeerId::Claude => "claude",
            PeerId::Agy => "agy",
            PeerId::Codex => "codex",
        }
    }

    pub fn as_client(self) -> Option<ClientId> {
        match self {
            PeerId::Manifest => None,
            PeerId::OpenClaw => Some(ClientId::OpenClaw),
            PeerId::Hermes => Some(ClientId::Hermes),
            PeerId::Copilot => Some(ClientId::Copilot),
            PeerId::Claude => Some(ClientId::Claude),
            PeerId::Agy => Some(ClientId::Agy),
            PeerId::Codex => Some(ClientId::Codex),
        }
    }
}

impl From<ClientId> for PeerId {
    fn from(value: ClientId) -> Self {
        match value {
            ClientId::OpenClaw => PeerId::OpenClaw,
            ClientId::Hermes => PeerId::Hermes,
            ClientId::Copilot => PeerId::Copilot,
            ClientId::Claude => PeerId::Claude,
            ClientId::Agy => PeerId::Agy,
            ClientId::Codex => PeerId::Codex,
        }
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PeerId {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "manifest" => Ok(PeerId::Manifest),
            other => ClientId::from_str(other).map(PeerId::from).map_err(|_| {
                format!(
                    "invalid peer '{other}' (expected one of: manifest, openclaw, hermes, copilot, claude, agy, codex)"
                )
            }),
        }
    }
}

/// Remote MCP transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RemoteTransport {
    Http,
    Sse,
}

impl RemoteTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            RemoteTransport::Http => "http",
            RemoteTransport::Sse => "sse",
        }
    }
}

impl FromStr for RemoteTransport {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "http" | "streamable-http" | "streamable_http" => Ok(RemoteTransport::Http),
            "sse" => Ok(RemoteTransport::Sse),
            other => Err(format!(
                "invalid remote transport '{other}' (expected 'http' or 'sse')"
            )),
        }
    }
}

/// Server transport specification (mutually exclusive Stdio vs Remote).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Transport {
    Stdio {
        command: String,
        args: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
    },
    Remote {
        url: String,
        transport: Option<RemoteTransport>,
        auth: Option<String>,
        headers: BTreeMap<String, String>,
    },
}

impl Transport {
    pub fn effective_remote_transport(&self) -> Option<RemoteTransport> {
        match self {
            Transport::Stdio { .. } => None,
            Transport::Remote { transport, .. } => Some(transport.unwrap_or(RemoteTransport::Http)),
        }
    }

    pub fn is_sse(&self) -> bool {
        self.effective_remote_transport() == Some(RemoteTransport::Sse)
    }

    /// Merge updated shared fields from `client` onto `base`, preserving fields that `client`
    /// cannot natively store (such as `auth` on non-OpenClaw/Hermes clients or `transport` on Agy/Codex).
    pub fn merge_from_client(&self, updated: &Transport, client: ClientId) -> Transport {
        match (self, updated) {
            (
                Transport::Remote {
                    transport: base_transport,
                    auth: base_auth,
                    ..
                },
                Transport::Remote {
                    url,
                    transport,
                    auth,
                    headers,
                },
            ) => Transport::Remote {
                url: url.clone(),
                transport: if client.stores_remote_transport() {
                    *transport
                } else {
                    *base_transport
                },
                auth: if client.stores_auth() {
                    auth.clone()
                } else {
                    base_auth.clone()
                },
                headers: headers.clone(),
            },
            (_, other) => other.clone(),
        }
    }
}

/// Canonical server specification in `manifest.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSpec {
    pub clients: BTreeSet<ClientId>,
    pub enabled: bool,
    pub transport: Transport,
    pub ext: BTreeMap<ClientId, BTreeMap<String, JsonValue>>,
}

impl ServerSpec {
    /// A spec for `client` alone, taken from that client's entry.
    pub fn from_client_entry(client: ClientId, entry: &ClientServerEntry) -> Self {
        let mut ext = BTreeMap::new();
        if !entry.ext.is_empty() {
            ext.insert(client, entry.ext.clone());
        }
        Self {
            clients: BTreeSet::from([client]),
            enabled: entry.enabled.unwrap_or(true),
            transport: entry.transport.clone(),
            ext,
        }
    }

    pub fn ext_for(&self, client: ClientId) -> BTreeMap<String, JsonValue> {
        self.ext.get(&client).cloned().unwrap_or_default()
    }
}

/// Canonical manifest loaded from `manifest.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Manifest {
    pub servers: BTreeMap<String, ServerSpec>,
}

/// Server entry as read from a single client's config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientServerEntry {
    pub transport: Transport,
    pub enabled: Option<bool>,
    pub ext: BTreeMap<String, JsonValue>,
}

/// Serialize any JSON value with recursively sorted object keys for deterministic hashing.
pub fn canonical_json(value: &JsonValue) -> String {
    let normalized = sort_json_value(value);
    // `Value`'s Display writes compact JSON and cannot fail.
    normalized.to_string()
}

fn sort_json_value(value: &JsonValue) -> JsonValue {
    match value {
        JsonValue::Object(map) => {
            let mut entries: Vec<(&String, &JsonValue)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::new();
            for (k, v) in entries {
                out.insert(k.clone(), sort_json_value(v));
            }
            JsonValue::Object(out)
        }
        JsonValue::Array(arr) => JsonValue::Array(arr.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// The shared transport fields as JSON, keeping the remote transport and `auth` only
/// when asked: a client that can't store them must not be compared on them.
fn shared_fields(transport: &Transport, with_transport: bool, with_auth: bool) -> JsonValue {
    match transport {
        Transport::Stdio {
            command,
            args,
            cwd,
            env,
        } => serde_json::json!({
            "kind": "stdio",
            "command": command,
            "args": args,
            "cwd": cwd,
            "env": env,
        }),
        Transport::Remote {
            url,
            transport,
            auth,
            headers,
        } => {
            let mut obj = serde_json::json!({ "kind": "remote", "url": url, "headers": headers });
            if with_transport {
                obj["transport"] = transport.unwrap_or(RemoteTransport::Http).as_str().into();
            }
            if with_auth && let Some(a) = auth {
                obj["auth"] = a.as_str().into();
            }
            obj
        }
    }
}

/// Fingerprint of all shared transport fields, as the manifest stores them.
pub fn manifest_shared_fp(transport: &Transport) -> String {
    sha256_hex(canonical_json(&shared_fields(transport, true, true)).as_bytes())
}

/// Fingerprint of shared transport fields projected to what `client` can natively store.
pub fn client_projected_shared_fp(transport: &Transport, client: ClientId) -> String {
    let fields = shared_fields(
        transport,
        client.stores_remote_transport(),
        client.stores_auth(),
    );
    sha256_hex(canonical_json(&fields).as_bytes())
}

/// Fingerprint of per-client extension fields, accounting for client defaults (e.g., Copilot `tools = ["*"]`).
pub fn ext_fp(ext: &BTreeMap<String, JsonValue>, client: ClientId) -> String {
    let mut normalized = serde_json::Map::new();
    for (k, v) in ext {
        if client == ClientId::Copilot && k == "tools" && v == &serde_json::json!(["*"]) {
            continue;
        }
        normalized.insert(k.clone(), sort_json_value(v));
    }
    sha256_hex(canonical_json(&JsonValue::Object(normalized)).as_bytes())
}

/// Check if two transports agree on all fields supported by both clients (or manifest + client).
pub fn transports_compatible_for_client(
    manifest_transport: &Transport,
    client_transport: &Transport,
    client: ClientId,
) -> bool {
    client_projected_shared_fp(manifest_transport, client)
        == client_projected_shared_fp(client_transport, client)
}

/// Check if two clients' transports agree on the intersection of fields both support.
pub fn transports_compatible_between_clients(
    a: &Transport,
    client_a: ClientId,
    b: &Transport,
    client_b: ClientId,
) -> bool {
    let with_transport = client_a.stores_remote_transport() && client_b.stores_remote_transport();
    let with_auth = client_a.stores_auth() && client_b.stores_auth();
    shared_fields(a, with_transport, with_auth) == shared_fields(b, with_transport, with_auth)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openclaw_and_hermes_client_and_peer_capabilities() {
        assert_eq!(ClientId::ALL.len(), 6);
        for (cid, expected_str, expected_peer) in [
            (ClientId::OpenClaw, "openclaw", PeerId::OpenClaw),
            (ClientId::Hermes, "hermes", PeerId::Hermes),
        ] {
            assert_eq!(cid.as_str(), expected_str);
            assert_eq!(ClientId::from_str(expected_str).unwrap(), cid);
            assert_eq!(
                serde_json::to_string(&cid).unwrap(),
                format!("\"{expected_str}\"")
            );
            assert_eq!(
                serde_json::from_str::<ClientId>(&format!("\"{expected_str}\"")).unwrap(),
                cid
            );

            assert!(cid.supports_native_disable());
            assert!(cid.uses_placeholder_secrets());
            assert!(cid.supports_sse());
            assert!(cid.stores_remote_transport());
            assert!(cid.stores_auth());

            let peer = PeerId::from(cid);
            assert_eq!(peer, expected_peer);
            assert_eq!(peer.as_str(), expected_str);
            assert_eq!(PeerId::from_str(expected_str).unwrap(), expected_peer);
            assert_eq!(peer.as_client(), Some(cid));
        }
    }
}
