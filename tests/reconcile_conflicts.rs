//! Conflict and `--prefer` branches of the per-server three-way merge
//! (`src/reconcile/server.rs`) that the broader scenario tests don't reach.
//!
//! Each test syncs a baseline, then changes two peers in incompatible ways and checks
//! that (1) without `--prefer` the server is reported as a conflict and every peer is
//! left exactly as it was, and (2) `--prefer <peer>` picks that peer's side.

use mcp_sync::adapters::{
    ClientAdapter, agy::AgyAdapter, codex::CodexAdapter, copilot::CopilotAdapter,
    hermes::HermesAdapter,
};
use mcp_sync::manifest::load_manifest;
use mcp_sync::model::{ClientId, PeerId, Transport};
use mcp_sync::paths::SyncPaths;
use mcp_sync::reconcile::{SyncOptions, SyncReport, reconcile};
use mcp_sync::vault::MemoryVault;
use serde_json::json;
use std::fs;
use tempfile::TempDir;

struct Env {
    _tmp: TempDir,
    paths: SyncPaths,
    vault: MemoryVault,
}

impl Env {
    /// Only the clients in `clients` are installed.
    fn new(clients: &[ClientId]) -> Self {
        let tmp = TempDir::new().unwrap();
        let paths = SyncPaths::in_root(tmp.path());
        fs::create_dir_all(&paths.agents_dir).unwrap();
        for c in clients {
            let dir = match c {
                ClientId::OpenClaw => paths.openclaw_dir().to_path_buf(),
                ClientId::Hermes => paths.hermes_home.clone(),
                ClientId::Copilot => paths.copilot_dir(),
                ClientId::Claude => paths.claude_dir(),
                ClientId::Agy => paths.agy_config_dir(),
                ClientId::Codex => paths.codex_dir(),
            };
            fs::create_dir_all(dir).unwrap();
        }
        Self {
            _tmp: tmp,
            paths,
            vault: MemoryVault::new(),
        }
    }

    fn manifest(&self, toml: &str) {
        fs::write(self.paths.manifest_path(), toml).unwrap();
    }

    fn sync(&self, prefer: Option<PeerId>) -> SyncReport {
        reconcile(
            &self.paths,
            &self.vault,
            &SyncOptions {
                dry_run: false,
                prefer,
                ..SyncOptions::default()
            },
            None,
        )
        .unwrap()
    }

    fn copilot(&self, servers: serde_json::Value) {
        fs::write(
            self.paths.copilot_mcp_config_path(),
            serde_json::to_string_pretty(&json!({ "mcpServers": servers })).unwrap(),
        )
        .unwrap();
    }

    fn agy(&self, servers: serde_json::Value) {
        fs::write(
            self.paths.agy_config_path(),
            serde_json::to_string_pretty(&json!({ "mcpServers": servers })).unwrap(),
        )
        .unwrap();
    }

    fn openclaw(&self, servers: serde_json::Value) {
        fs::write(
            self.paths.openclaw_config_path(),
            serde_json::to_string_pretty(&json!({ "mcp": { "servers": servers } })).unwrap(),
        )
        .unwrap();
    }

    fn manifest_raw(&self) -> String {
        fs::read_to_string(self.paths.manifest_path()).unwrap()
    }
}

fn args_of(t: &Transport) -> Vec<String> {
    match t {
        Transport::Stdio { args, .. } => args.clone(),
        Transport::Remote { .. } => panic!("expected a stdio server"),
    }
}

fn conflict_fields(r: &SyncReport) -> Vec<String> {
    r.conflicts
        .iter()
        .map(|c| format!("{}:{}", c.server, c.field))
        .collect()
}

const BASE_TWO: &str = r#"
[servers.srv]
clients = ["copilot", "agy"]
command = "node"
args = ["v1.js"]
"#;

/// Client removes the server while the manifest edits it: conflict, then each
/// `--prefer` side wins.
#[test]
fn client_delete_vs_manifest_edit() {
    for prefer in [None, Some(PeerId::Copilot), Some(PeerId::Manifest)] {
        let env = Env::new(&[ClientId::Copilot, ClientId::Agy]);
        env.manifest(BASE_TWO);
        env.sync(None);

        env.manifest(&BASE_TWO.replace("v1.js", "v2.js"));
        env.copilot(json!({}));
        let manifest_before = env.manifest_raw();

        let r = env.sync(prefer);
        let copilot = CopilotAdapter.read(&env.paths).unwrap();
        match prefer {
            None => {
                assert_eq!(conflict_fields(&r), ["srv:delete/edit"]);
                assert!(
                    !copilot.contains_key("srv"),
                    "copilot left as the user had it"
                );
                assert_eq!(env.manifest_raw(), manifest_before, "manifest untouched");
            }
            Some(PeerId::Copilot) => {
                assert!(!r.has_conflicts());
                let m = load_manifest(&env.paths.manifest_path()).unwrap();
                assert_eq!(
                    m.servers["srv"].clients,
                    [ClientId::Agy].into_iter().collect()
                );
                assert!(!copilot.contains_key("srv"));
            }
            Some(PeerId::Manifest) => {
                assert!(!r.has_conflicts());
                assert_eq!(args_of(&copilot["srv"].transport), ["v2.js"]);
            }
            _ => unreachable!(),
        }
        // Either way the edit reached agy (or nothing changed there on conflict).
        let agy = AgyAdapter.read(&env.paths).unwrap();
        let expected = if prefer.is_none() { "v1.js" } else { "v2.js" };
        assert_eq!(args_of(&agy["srv"].transport), [expected]);
    }
}

/// A server the manifest has dropped from a client, which then appears again in that
/// client, is a membership conflict.
#[test]
fn readd_in_client_after_manifest_removed_it_is_membership_conflict() {
    for prefer in [None, Some(PeerId::Copilot), Some(PeerId::Manifest)] {
        let env = Env::new(&[ClientId::Copilot, ClientId::Agy]);
        env.manifest(BASE_TWO);
        env.sync(None);

        // Disable the server. Copilot has no disable flag, so it's removed from Copilot
        // and the ledger records it as "not expected" there.
        env.manifest(&format!("{BASE_TWO}enabled = false\n"));
        env.sync(None);
        assert!(!CopilotAdapter.read(&env.paths).unwrap().contains_key("srv"));

        // Same pass: the manifest drops Copilot from `clients`, and the user adds the
        // server back to Copilot.
        env.manifest(
            &format!("{BASE_TWO}enabled = false\n").replace(r#"["copilot", "agy"]"#, r#"["agy"]"#),
        );
        env.copilot(
            json!({"srv": {"type": "local", "command": "node", "args": ["v1.js"], "tools": ["*"]}}),
        );

        let r = env.sync(prefer);
        let m = load_manifest(&env.paths.manifest_path()).unwrap();
        match prefer {
            None => {
                assert_eq!(conflict_fields(&r), ["srv:clients"]);
                assert!(CopilotAdapter.read(&env.paths).unwrap().contains_key("srv"));
            }
            Some(PeerId::Copilot) => {
                assert!(!r.has_conflicts(), "{:?}", r.conflicts);
                assert!(m.servers["srv"].clients.contains(&ClientId::Copilot));
            }
            Some(PeerId::Manifest) => {
                assert!(!r.has_conflicts(), "{:?}", r.conflicts);
                assert!(!m.servers["srv"].clients.contains(&ClientId::Copilot));
            }
            _ => unreachable!(),
        }
    }
}

/// A client that adds a server the manifest has disabled, with the server enabled,
/// is an `enabled` conflict (manifest says off, the new client says on).
#[test]
fn added_client_reenabling_a_disabled_server() {
    let base = r#"
[servers.srv]
clients = ["agy"]
enabled = false
command = "node"
args = ["v1.js"]
"#;
    for prefer in [None, Some(PeerId::OpenClaw), Some(PeerId::Manifest)] {
        let env = Env::new(&[ClientId::OpenClaw, ClientId::Agy]);
        env.manifest(base);
        env.sync(None);

        // OpenClaw adds the same server, enabled.
        env.openclaw(json!({"srv": {"command": "node", "args": ["v1.js"]}}));
        let r = env.sync(prefer);
        let m = load_manifest(&env.paths.manifest_path()).unwrap();
        match prefer {
            None => assert_eq!(conflict_fields(&r), ["srv:enabled"]),
            Some(PeerId::OpenClaw) => {
                assert!(!r.has_conflicts(), "{:?}", r.conflicts);
                assert!(m.servers["srv"].enabled);
                assert!(m.servers["srv"].clients.contains(&ClientId::OpenClaw));
            }
            Some(PeerId::Manifest) => {
                assert!(!r.has_conflicts(), "{:?}", r.conflicts);
                assert!(!m.servers["srv"].enabled);
            }
            _ => unreachable!(),
        }
    }
}

/// Manifest and a client change the same client's `ext` block differently.
#[test]
fn conflicting_ext_edits() {
    let base = r#"
[servers.srv]
clients = ["codex"]
command = "node"

[servers.srv.ext.codex]
tool_timeout_sec = 10
"#;
    for prefer in [None, Some(PeerId::Codex), Some(PeerId::Manifest)] {
        let env = Env::new(&[ClientId::Codex]);
        env.manifest(base);
        env.sync(None);

        env.manifest(&base.replace("= 10", "= 20"));
        let codex = fs::read_to_string(env.paths.codex_config_path()).unwrap();
        fs::write(
            env.paths.codex_config_path(),
            codex.replace("tool_timeout_sec = 10", "tool_timeout_sec = 30"),
        )
        .unwrap();

        let r = env.sync(prefer);
        let ext = &CodexAdapter.read(&env.paths).unwrap()["srv"].ext;
        match prefer {
            None => {
                assert_eq!(conflict_fields(&r), ["srv:ext.codex"]);
                assert_eq!(ext["tool_timeout_sec"], json!(30), "client untouched");
            }
            Some(PeerId::Codex) => {
                assert!(!r.has_conflicts());
                assert_eq!(ext["tool_timeout_sec"], json!(30));
                assert!(env.manifest_raw().contains("tool_timeout_sec = 30"));
            }
            Some(PeerId::Manifest) => {
                assert!(!r.has_conflicts());
                assert_eq!(ext["tool_timeout_sec"], json!(20));
            }
            _ => unreachable!(),
        }
    }
}

/// A server added to the manifest and to a client in the same pass merges when the
/// definitions match and conflicts when they don't.
#[test]
fn new_server_in_manifest_and_client_same_pass() {
    let manifest = r#"
[servers.srv]
clients = ["agy"]
command = "node"
args = ["v1.js"]
"#;
    // Matching definitions: clean merge, the client is added to the list and its ext
    // is kept.
    let env = Env::new(&[ClientId::Copilot, ClientId::Agy]);
    env.manifest("");
    env.sync(None);
    env.manifest(manifest);
    env.copilot(
        json!({"srv": {"type": "local", "command": "node", "args": ["v1.js"], "tools": ["read"]}}),
    );
    let r = env.sync(None);
    assert!(!r.has_conflicts(), "{:?}", r.conflicts);
    let m = load_manifest(&env.paths.manifest_path()).unwrap();
    assert!(m.servers["srv"].clients.contains(&ClientId::Copilot));
    assert_eq!(
        m.servers["srv"].ext[&ClientId::Copilot]["tools"],
        json!(["read"])
    );

    // Divergent definitions.
    for prefer in [
        None,
        Some(PeerId::Copilot),
        Some(PeerId::Manifest),
        Some(PeerId::Hermes),
    ] {
        let env = Env::new(&[ClientId::Copilot, ClientId::Agy]);
        env.manifest("");
        env.sync(None);
        env.manifest(manifest);
        env.copilot(json!({"srv": {"type": "local", "command": "node", "args": ["other.js"], "tools": ["*"]}}));
        let r = env.sync(prefer);
        let m = load_manifest(&env.paths.manifest_path()).unwrap();
        match prefer {
            // Hermes isn't a party, so it can't resolve anything.
            None | Some(PeerId::Hermes) => {
                assert_eq!(conflict_fields(&r), ["srv:shared"])
            }
            Some(PeerId::Copilot) => {
                assert!(!r.has_conflicts());
                assert_eq!(args_of(&m.servers["srv"].transport), ["other.js"]);
            }
            Some(PeerId::Manifest) => {
                assert!(!r.has_conflicts());
                assert_eq!(args_of(&m.servers["srv"].transport), ["v1.js"]);
                assert_eq!(
                    args_of(&CopilotAdapter.read(&env.paths).unwrap()["srv"].transport),
                    ["v1.js"]
                );
            }
            _ => unreachable!(),
        }
    }
}

/// A new server added in two clients with different definitions (no manifest entry).
#[test]
fn new_server_in_two_clients_divergent() {
    for prefer in [None, Some(PeerId::Agy), Some(PeerId::Hermes)] {
        let env = Env::new(&[ClientId::Copilot, ClientId::Agy]);
        env.manifest("");
        env.sync(None);
        env.copilot(
            json!({"srv": {"type": "local", "command": "node", "args": ["a.js"], "tools": ["*"]}}),
        );
        env.agy(json!({"srv": {"command": "node", "args": ["b.js"]}}));
        let r = env.sync(prefer);
        let m = load_manifest(&env.paths.manifest_path()).unwrap();
        match prefer {
            None | Some(PeerId::Hermes) => {
                assert_eq!(conflict_fields(&r), ["srv:shared"]);
                assert!(!m.servers.contains_key("srv"));
            }
            Some(PeerId::Agy) => {
                assert!(!r.has_conflicts());
                assert_eq!(args_of(&m.servers["srv"].transport), ["b.js"]);
                assert_eq!(
                    m.servers["srv"].clients,
                    [ClientId::Copilot, ClientId::Agy].into_iter().collect()
                );
            }
            _ => unreachable!(),
        }
    }
}

/// Manifest deletes a server while a client edits it; `--prefer <client>` keeps the
/// client's version for that client only.
#[test]
fn manifest_delete_vs_client_edit_prefer_client_keeps_it() {
    let env = Env::new(&[ClientId::Copilot, ClientId::Agy]);
    env.manifest(BASE_TWO);
    env.sync(None);

    env.manifest("");
    env.agy(json!({"srv": {"command": "node", "args": ["agy-edit.js"], "disabled": false}}));
    let r = env.sync(Some(PeerId::Agy));
    assert!(!r.has_conflicts(), "{:?}", r.conflicts);
    let m = load_manifest(&env.paths.manifest_path()).unwrap();
    assert_eq!(
        m.servers["srv"].clients,
        [ClientId::Agy].into_iter().collect()
    );
    assert_eq!(args_of(&m.servers["srv"].transport), ["agy-edit.js"]);
    assert!(!CopilotAdapter.read(&env.paths).unwrap().contains_key("srv"));
}

/// Two clients edit shared fields differently; `--prefer` a client that doesn't have
/// the server is still a conflict, and the message says why.
#[test]
fn prefer_client_without_the_server_stays_a_conflict() {
    let env = Env::new(&[ClientId::Copilot, ClientId::Agy, ClientId::Hermes]);
    env.manifest(BASE_TWO);
    env.sync(None);
    env.copilot(
        json!({"srv": {"type": "local", "command": "node", "args": ["c.js"], "tools": ["*"]}}),
    );
    env.agy(json!({"srv": {"command": "node", "args": ["a.js"], "disabled": false}}));
    let r = env.sync(Some(PeerId::Hermes));
    assert_eq!(conflict_fields(&r), ["srv:shared"]);
    assert!(
        r.conflicts[0].detail.contains("does not have server"),
        "{}",
        r.conflicts[0].detail
    );
    assert!(!HermesAdapter.read(&env.paths).unwrap().contains_key("srv"));
}
