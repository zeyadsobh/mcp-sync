use mcp_sync::adapters::{
    ClientAdapter, agy::AgyAdapter, claude::ClaudeAdapter, codex::CodexAdapter,
    copilot::CopilotAdapter, hermes::HermesAdapter, openclaw::OpenClawAdapter,
};
use mcp_sync::manifest::{load_manifest, parse_manifest_str};
use mcp_sync::model::{ClientId, PeerId, Transport};
use mcp_sync::paths::SyncPaths;
use mcp_sync::reconcile::{SyncOptions, reconcile};
use mcp_sync::vault::{MemoryVault, SecretVault};
use std::fs;
use tempfile::TempDir;

fn setup_env(root: &TempDir) -> SyncPaths {
    let paths = SyncPaths::in_root(root.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(paths.openclaw_dir()).unwrap();
    fs::create_dir_all(&paths.hermes_home).unwrap();
    fs::create_dir_all(paths.copilot_dir()).unwrap();
    fs::create_dir_all(paths.claude_dir()).unwrap();
    fs::create_dir_all(paths.agy_config_dir()).unwrap();
    fs::create_dir_all(paths.codex_dir()).unwrap();
    paths
}

#[test]
fn manifest_validation_rejects_invalid_schemas_and_accepts_all_six_clients() {
    // Valid 6-client manifest
    let valid = parse_manifest_str(
        "[servers.all6]\nclients = [\"openclaw\", \"hermes\", \"copilot\", \"claude\", \"agy\", \"codex\"]\ncommand = \"node\"\n",
    )
    .unwrap();
    assert_eq!(valid.servers["all6"].clients.len(), 6);

    // Missing `clients`
    assert!(parse_manifest_str("[servers.a]\ncommand = \"node\"\n").is_err());
    // Invalid client id
    assert!(
        parse_manifest_str(
            "[servers.a]\nclients = [\"openclaw\", \"vscode\"]\ncommand = \"node\"\n"
        )
        .is_err()
    );
    // Both `command` and `url`
    assert!(
        parse_manifest_str(
            "[servers.a]\nclients = [\"openclaw\"]\ncommand = \"node\"\nurl = \"https://x\"\n"
        )
        .is_err()
    );
    // Neither `command` nor `url`
    assert!(parse_manifest_str("[servers.a]\nclients = [\"openclaw\"]\n").is_err());
}

#[test]
fn bootstrap_manifest_authoritative_and_adopts_extra_client_servers() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_env(&tmp);

    // Pre-existing manifest with `alpha` (including comment to verify preservation).
    fs::write(
        paths.manifest_path(),
        "\
# Canonical MCP manifest
[servers.alpha]
# Alpha comment
clients = [\"openclaw\", \"hermes\", \"claude\"]
command = \"uvx\"
args = [\"alpha-mcp\"]
",
    )
    .unwrap();

    // Pre-existing Copilot config with an extra server `beta`.
    fs::write(
        paths.copilot_mcp_config_path(),
        serde_json::to_string_pretty(&serde_json::json!({
            "mcpServers": {
                "beta": {
                    "type": "local",
                    "command": "npx",
                    "args": ["-y", "beta-mcp"],
                    "tools": ["*"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let vault = MemoryVault::new();
    let report = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(report.is_bootstrap);
    assert!(!report.has_conflicts());

    let loaded = load_manifest(&paths.manifest_path()).unwrap();
    assert!(loaded.servers.contains_key("alpha"));
    assert!(loaded.servers.contains_key("beta"));
    assert_eq!(
        loaded.servers["beta"].clients,
        [ClientId::Copilot].into_iter().collect()
    );

    let raw_manifest = fs::read_to_string(paths.manifest_path()).unwrap();
    assert!(raw_manifest.contains("# Canonical MCP manifest"));
    assert!(raw_manifest.contains("# Alpha comment"));

    assert!(OpenClawAdapter.read(&paths).unwrap().contains_key("alpha"));
    assert!(HermesAdapter.read(&paths).unwrap().contains_key("alpha"));
    assert!(ClaudeAdapter.read(&paths).unwrap().contains_key("alpha"));
}

#[test]
fn add_in_client_new_vs_existing_matching_vs_divergent() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_env(&tmp);
    let vault = MemoryVault::new();

    fs::write(
        paths.manifest_path(),
        r#"
[servers.shared]
clients = ["openclaw", "hermes"]
url = "https://mcp.example.com/v1"
"#,
    )
    .unwrap();

    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();

    // 1. Add a brand-new server `local_only` in Claude + add MATCHING `shared` in Claude.
    fs::write(
        paths.claude_config_path(),
        serde_json::to_string_pretty(&serde_json::json!({
            "mcpServers": {
                "shared": {
                    "type": "http",
                    "url": "https://mcp.example.com/v1"
                },
                "local_only": {
                    "type": "stdio",
                    "command": "python",
                    "args": ["srv.py"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let r1 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r1.has_conflicts());

    let m1 = load_manifest(&paths.manifest_path()).unwrap();
    assert_eq!(
        m1.servers["shared"].clients,
        [ClientId::OpenClaw, ClientId::Hermes, ClientId::Claude]
            .into_iter()
            .collect()
    );
    assert_eq!(
        m1.servers["local_only"].clients,
        [ClientId::Claude].into_iter().collect()
    );

    // 2. Add DIVERGENT `shared` in Copilot -> conflict (exit 2), never clobbered silently!
    fs::write(
        paths.copilot_mcp_config_path(),
        serde_json::to_string_pretty(&serde_json::json!({
            "mcpServers": {
                "shared": {
                    "type": "http",
                    "url": "https://DIFFERENT.example.com/v2",
                    "tools": ["*"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let r2 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(r2.has_conflicts());
    assert_eq!(r2.conflicts[0].server, "shared");
    let cop_after = CopilotAdapter.read(&paths).unwrap();
    match &cop_after["shared"].transport {
        Transport::Remote { url, .. } => assert_eq!(url, "https://DIFFERENT.example.com/v2"),
        _ => panic!("expected remote"),
    }

    // 3. Resolve with `--prefer copilot` -> updates manifest, OpenClaw, Hermes, and Claude!
    let r3 = reconcile(
        &paths,
        &vault,
        &SyncOptions {
            dry_run: false,
            prefer: Some(PeerId::Copilot),
            ..SyncOptions::default()
        },
        None,
    )
    .unwrap();
    assert!(!r3.has_conflicts());

    let m3 = load_manifest(&paths.manifest_path()).unwrap();
    assert!(m3.servers["shared"].clients.contains(&ClientId::Copilot));
    match &m3.servers["shared"].transport {
        Transport::Remote { url, .. } => assert_eq!(url, "https://DIFFERENT.example.com/v2"),
        _ => panic!("expected remote"),
    }
    match &HermesAdapter.read(&paths).unwrap()["shared"].transport {
        Transport::Remote { url, .. } => assert_eq!(url, "https://DIFFERENT.example.com/v2"),
        _ => panic!("expected remote"),
    }
}

#[test]
fn delete_in_client_symmetric_membership_and_empty_clients_cleanup() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_env(&tmp);

    fs::write(
        paths.manifest_path(),
        r#"
[servers.doomed]
clients = ["openclaw", "hermes", "copilot"]
url = "https://doomed.example.com/mcp"

[servers.doomed.headers]
Authorization = "Bearer ${DOOMED_TOKEN}"

[servers.keeper]
clients = ["openclaw", "hermes"]
url = "https://keeper.example.com/mcp"

[servers.keeper.headers]
Authorization = "Bearer ${KEEPER_TOKEN}"
"#,
    )
    .unwrap();

    let vault = MemoryVault::with_entries([
        ("DOOMED_TOKEN", "secret-doomed"),
        ("KEEPER_TOKEN", "secret-keeper"),
    ]);

    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(vault.get("DOOMED_TOKEN").unwrap().is_some());

    // Step 1: Delete `doomed` from Copilot and Hermes -> keeps "openclaw", cleans DOOMED_TOKEN from hermes .env!
    fs::write(paths.copilot_mcp_config_path(), r#"{"mcpServers": {}}"#).unwrap();
    fs::write(
        paths.hermes_config_path(),
        "\
mcp_servers:
  keeper:
    url: https://keeper.example.com/mcp
    headers:
      Authorization: Bearer ${KEEPER_TOKEN}
",
    )
    .unwrap();
    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();

    let m1 = load_manifest(&paths.manifest_path()).unwrap();
    assert_eq!(
        m1.servers["doomed"].clients,
        [ClientId::OpenClaw].into_iter().collect()
    );
    assert!(vault.get("DOOMED_TOKEN").unwrap().is_some());
    let hermes_env_mid = mcp_sync::secrets::read_env_file(&paths.hermes_env_path()).unwrap();
    assert!(!hermes_env_mid.contains_key("DOOMED_TOKEN"));
    assert_eq!(
        hermes_env_mid.get("KEEPER_TOKEN").map(String::as_str),
        Some("secret-keeper")
    );

    // Step 2: Delete `doomed` from OpenClaw (last remaining client!) ->
    // `clients` becomes empty -> server deleted from manifest, orphaned vault secret deleted!
    fs::write(
        paths.openclaw_config_path(),
        serde_json::to_string_pretty(&serde_json::json!({
            "mcp": {
                "servers": {
                    "keeper": {
                        "url": "https://keeper.example.com/mcp",
                        "transport": "streamable-http",
                        "headers": {
                            "Authorization": "Bearer ${KEEPER_TOKEN}"
                        }
                    }
                }
            }
        }))
        .unwrap()
            + "\n",
    )
    .unwrap();
    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();

    let m2 = load_manifest(&paths.manifest_path()).unwrap();
    assert!(!m2.servers.contains_key("doomed"));
    assert!(m2.servers.contains_key("keeper"));
    assert!(
        vault.get("DOOMED_TOKEN").unwrap().is_none(),
        "orphaned vault secret should be deleted"
    );
    assert_eq!(
        vault.get("KEEPER_TOKEN").unwrap().as_deref(),
        Some("secret-keeper")
    );
    let oc_env_after = mcp_sync::secrets::read_env_file(&paths.openclaw_env_path()).unwrap();
    assert!(!oc_env_after.contains_key("DOOMED_TOKEN"));
    assert_eq!(
        oc_env_after.get("KEEPER_TOKEN").map(String::as_str),
        Some("secret-keeper")
    );
}

#[test]
fn edit_in_client_shared_vs_ext_only_and_preserves_other_client_extensions() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_env(&tmp);
    let vault = MemoryVault::new();

    fs::write(
        paths.manifest_path(),
        r#"
[servers.docs]
clients = ["openclaw", "hermes", "copilot", "claude"]
url = "https://docs.example.com/v1"
auth = "oauth"

[servers.docs.ext.openclaw]
connectionTimeoutMs = 15000

[servers.docs.ext.hermes]
display_name = "Docs"

[servers.docs.ext.copilot]
tools = ["search_docs"]
"#,
    )
    .unwrap();

    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();

    // 1. Shared field edit in Claude (changes URL).
    fs::write(
        paths.claude_config_path(),
        serde_json::to_string_pretty(&serde_json::json!({
            "mcpServers": {
                "docs": {
                    "type": "http",
                    "url": "https://docs.example.com/v2"
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let r1 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r1.has_conflicts());

    let m1 = load_manifest(&paths.manifest_path()).unwrap();
    match &m1.servers["docs"].transport {
        Transport::Remote { url, auth, .. } => {
            assert_eq!(url, "https://docs.example.com/v2");
            assert_eq!(auth.as_deref(), Some("oauth"));
        }
        _ => panic!("expected remote"),
    }
    assert_eq!(
        OpenClawAdapter.read(&paths).unwrap()["docs"].ext["connectionTimeoutMs"],
        serde_json::json!(15000)
    );
    assert_eq!(
        HermesAdapter.read(&paths).unwrap()["docs"].ext["display_name"],
        serde_json::json!("Docs")
    );
    assert_eq!(
        CopilotAdapter.read(&paths).unwrap()["docs"].ext["tools"],
        serde_json::json!(["search_docs"])
    );

    // 2. Extension-only edit in OpenClaw -> updates manifest `ext.openclaw` WITHOUT touching Hermes, Copilot, or Claude!
    let mut oc_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(paths.openclaw_config_path()).unwrap()).unwrap();
    oc_json["mcp"]["servers"]["docs"]["requestTimeoutMs"] = serde_json::json!(60000);
    fs::write(
        paths.openclaw_config_path(),
        serde_json::to_string_pretty(&oc_json).unwrap() + "\n",
    )
    .unwrap();

    let r2 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r2.has_conflicts());
    assert!(r2.manifest_changed);
    assert!(!r2.clients_changed.contains(&ClientId::Hermes));
    assert!(!r2.clients_changed.contains(&ClientId::Copilot));
    assert!(!r2.clients_changed.contains(&ClientId::Claude));

    let m2 = load_manifest(&paths.manifest_path()).unwrap();
    assert_eq!(
        m2.servers["docs"].ext[&ClientId::OpenClaw]["requestTimeoutMs"],
        serde_json::json!(60000)
    );
}

#[test]
fn simultaneous_conflicting_edits_preserve_peers_and_resolve_with_prefer() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_env(&tmp);
    let vault = MemoryVault::new();

    fs::write(
        paths.manifest_path(),
        r#"
[servers.conflict_srv]
clients = ["copilot", "claude"]
command = "node"
args = ["v1.js"]

[servers.clean_srv]
clients = ["copilot", "claude"]
command = "python"
args = ["clean_v1.py"]
"#,
    )
    .unwrap();
    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();

    fs::write(
        paths.manifest_path(),
        r#"
[servers.conflict_srv]
clients = ["copilot", "claude"]
command = "node"
args = ["v1.js"]

[servers.clean_srv]
clients = ["copilot", "claude"]
command = "python"
args = ["clean_v2.py"]
"#,
    )
    .unwrap();
    fs::write(
        paths.copilot_mcp_config_path(),
        serde_json::to_string_pretty(&serde_json::json!({
            "mcpServers": {
                "conflict_srv": {"type": "local", "command": "node", "args": ["copilot.js"], "tools": ["*"]},
                "clean_srv": {"type": "local", "command": "python", "args": ["clean_v1.py"], "tools": ["*"]}
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        paths.claude_config_path(),
        serde_json::to_string_pretty(&serde_json::json!({
            "mcpServers": {
                "conflict_srv": {"type": "stdio", "command": "node", "args": ["claude.js"]},
                "clean_srv": {"type": "stdio", "command": "python", "args": ["clean_v1.py"]}
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let dry = reconcile(
        &paths,
        &vault,
        &SyncOptions {
            dry_run: true,
            prefer: None,
            ..SyncOptions::default()
        },
        None,
    )
    .unwrap();
    assert!(dry.has_conflicts());

    let r1 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(r1.has_conflicts());
    assert_eq!(r1.conflicts[0].server, "conflict_srv");

    let cop = CopilotAdapter.read(&paths).unwrap();
    let cla = ClaudeAdapter.read(&paths).unwrap();
    match &cop["conflict_srv"].transport {
        Transport::Stdio { args, .. } => assert_eq!(args, &["copilot.js"]),
        _ => panic!(),
    }
    match &cla["conflict_srv"].transport {
        Transport::Stdio { args, .. } => assert_eq!(args, &["claude.js"]),
        _ => panic!(),
    }
    match &cop["clean_srv"].transport {
        Transport::Stdio { args, .. } => assert_eq!(args, &["clean_v2.py"]),
        _ => panic!(),
    }

    let r2 = reconcile(
        &paths,
        &vault,
        &SyncOptions {
            dry_run: false,
            prefer: Some(PeerId::Claude),
            ..SyncOptions::default()
        },
        None,
    )
    .unwrap();
    assert!(!r2.has_conflicts());
    let cop2 = CopilotAdapter.read(&paths).unwrap();
    match &cop2["conflict_srv"].transport {
        Transport::Stdio { args, .. } => assert_eq!(args, &["claude.js"]),
        _ => panic!(),
    }
}

#[test]
fn disabled_server_never_triggers_phantom_deletion_loops_across_all_six_clients() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_env(&tmp);
    let vault = MemoryVault::new();

    fs::write(
        paths.manifest_path(),
        r#"
[servers.toggle_me]
clients = ["openclaw", "hermes", "copilot", "claude", "agy", "codex"]
enabled = true
command = "npx"
args = ["demo"]
"#,
    )
    .unwrap();
    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();

    // Flip `enabled = false` in manifest.toml.
    fs::write(
        paths.manifest_path(),
        r#"
[servers.toggle_me]
clients = ["openclaw", "hermes", "copilot", "claude", "agy", "codex"]
enabled = false
command = "npx"
args = ["demo"]
"#,
    )
    .unwrap();
    let r_disable = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r_disable.has_conflicts());

    // Native-disable clients (OpenClaw, Hermes, Agy, Codex) keep it disabled; Copilot & Claude omit it.
    assert_eq!(
        OpenClawAdapter.read(&paths).unwrap()["toggle_me"].enabled,
        Some(false)
    );
    assert_eq!(
        HermesAdapter.read(&paths).unwrap()["toggle_me"].enabled,
        Some(false)
    );
    assert_eq!(
        AgyAdapter.read(&paths).unwrap()["toggle_me"].enabled,
        Some(false)
    );
    assert_eq!(
        CodexAdapter.read(&paths).unwrap()["toggle_me"].enabled,
        Some(false)
    );
    assert!(
        !CopilotAdapter
            .read(&paths)
            .unwrap()
            .contains_key("toggle_me")
    );
    assert!(
        !ClaudeAdapter
            .read(&paths)
            .unwrap()
            .contains_key("toggle_me")
    );

    for _ in 0..3 {
        let r = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
        assert!(!r.has_conflicts());
        assert!(!r.manifest_changed);
        assert!(r.clients_changed.is_empty());
        let m = load_manifest(&paths.manifest_path()).unwrap();
        assert_eq!(m.servers["toggle_me"].clients.len(), 6);
        assert!(!m.servers["toggle_me"].enabled);
    }

    // Re-enable -> re-materializes into Copilot & Claude!
    fs::write(
        paths.manifest_path(),
        r#"
[servers.toggle_me]
clients = ["openclaw", "hermes", "copilot", "claude", "agy", "codex"]
enabled = true
command = "npx"
args = ["demo"]
"#,
    )
    .unwrap();
    let r_enable = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r_enable.has_conflicts());
    assert!(
        CopilotAdapter
            .read(&paths)
            .unwrap()
            .contains_key("toggle_me")
    );
    assert!(
        ClaudeAdapter
            .read(&paths)
            .unwrap()
            .contains_key("toggle_me")
    );
    assert_eq!(
        OpenClawAdapter.read(&paths).unwrap()["toggle_me"].enabled,
        Some(true)
    );
    assert_eq!(
        HermesAdapter.read(&paths).unwrap()["toggle_me"].enabled,
        Some(true)
    );
    assert_eq!(
        AgyAdapter.read(&paths).unwrap()["toggle_me"].enabled,
        Some(true)
    );
    assert_eq!(
        CodexAdapter.read(&paths).unwrap()["toggle_me"].enabled,
        Some(true)
    );
}

#[test]
fn direct_manifest_edit_delete_and_delete_vs_client_edit_conflict() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_env(&tmp);

    fs::write(
        paths.manifest_path(),
        r#"
[servers.srv_a]
clients = ["openclaw", "hermes", "copilot", "claude"]
url = "https://a.example.com/v1"

[servers.srv_a.headers]
Authorization = "Bearer ${TOK_A}"

[servers.srv_b]
clients = ["openclaw", "claude"]
url = "https://b.example.com/v1"

[servers.srv_b.headers]
Authorization = "Bearer ${TOK_B}"
"#,
    )
    .unwrap();
    let vault = MemoryVault::with_entries([("TOK_A", "secret-a"), ("TOK_B", "secret-b")]);

    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();

    fs::write(
        paths.manifest_path(),
        r#"
[servers.srv_b]
clients = ["openclaw", "claude"]
url = "https://b.example.com/v2"

[servers.srv_b.headers]
Authorization = "Bearer ${TOK_B}"
"#,
    )
    .unwrap();

    let r1 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r1.has_conflicts());
    assert!(!OpenClawAdapter.read(&paths).unwrap().contains_key("srv_a"));
    assert!(!HermesAdapter.read(&paths).unwrap().contains_key("srv_a"));
    assert!(!CopilotAdapter.read(&paths).unwrap().contains_key("srv_a"));
    assert!(!ClaudeAdapter.read(&paths).unwrap().contains_key("srv_a"));
    assert!(
        vault.get("TOK_A").unwrap().is_none(),
        "orphaned TOK_A cleaned"
    );
    assert!(vault.get("TOK_B").unwrap().is_some());

    fs::write(paths.manifest_path(), "").unwrap();
    fs::write(
        paths.claude_config_path(),
        serde_json::to_string_pretty(&serde_json::json!({
            "mcpServers": {
                "srv_b": {
                    "type": "http",
                    "url": "https://b.example.com/claude-edit",
                    "headers": {"Authorization": "Bearer secret-b"}
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let r2 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(r2.has_conflicts());
    assert_eq!(r2.conflicts[0].server, "srv_b");
    assert!(ClaudeAdapter.read(&paths).unwrap().contains_key("srv_b"));

    let r3 = reconcile(
        &paths,
        &vault,
        &SyncOptions {
            dry_run: false,
            prefer: Some(PeerId::Manifest),
            ..SyncOptions::default()
        },
        None,
    )
    .unwrap();
    assert!(!r3.has_conflicts());
    assert!(!ClaudeAdapter.read(&paths).unwrap().contains_key("srv_b"));
    assert!(vault.get("TOK_B").unwrap().is_none());
}

#[test]
fn cli_exit_codes_for_clean_conflict_and_plaintext_error() {
    use mcp_sync::args::GlobalArgs;
    use mcp_sync::cli::{Command, execute_command};
    use mcp_sync::error::{EXIT_CONFLICT, EXIT_OK};
    use mcp_sync::platform::MemoryService;

    let tmp = TempDir::new().unwrap();
    let paths = setup_env(&tmp);
    let vault = MemoryVault::new();
    let reg = MemoryService::new();

    fs::write(
        paths.manifest_path(),
        r#"
[servers.demo]
clients = ["copilot", "claude"]
command = "node"
args = ["a.js"]
"#,
    )
    .unwrap();

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = execute_command(
        Command::Sync {
            dry_run: false,
            prefer: None,
        },
        &paths,
        &GlobalArgs::default(),
        &vault,
        &reg,
        &mut out,
        &mut err,
    )
    .unwrap();
    assert_eq!(code, EXIT_OK);

    fs::write(
        paths.copilot_mcp_config_path(),
        r#"{"mcpServers": {"demo": {"type": "local", "command": "node", "args": ["cop.js"], "tools": ["*"]}}}"#,
    )
    .unwrap();
    fs::write(
        paths.claude_config_path(),
        r#"{"mcpServers": {"demo": {"type": "stdio", "command": "node", "args": ["cla.js"]}}}"#,
    )
    .unwrap();

    for cmd in [
        Command::Diff,
        Command::Status,
        Command::Sync {
            dry_run: false,
            prefer: None,
        },
    ] {
        out.clear();
        err.clear();
        let code = execute_command(
            cmd,
            &paths,
            &GlobalArgs::default(),
            &vault,
            &reg,
            &mut out,
            &mut err,
        )
        .unwrap();
        assert_eq!(code, EXIT_CONFLICT);
        assert!(String::from_utf8_lossy(&err).contains("CONFLICT"));
    }
}

/// A sync pass waits for another process's pass (or `secret set`) to finish.
#[test]
fn sync_waits_for_the_sync_lock() {
    use mcp_sync::reconcile::SyncLock;
    use std::sync::mpsc;
    use std::time::Duration;

    let tmp = TempDir::new().unwrap();
    let paths = setup_env(&tmp);
    fs::write(
        paths.manifest_path(),
        "[servers.a]\nclients = [\"codex\"]\ncommand = \"node\"\n",
    )
    .unwrap();

    let held = SyncLock::acquire(&paths).unwrap();
    let (tx, rx) = mpsc::channel();
    let p = paths.clone();
    let worker = std::thread::spawn(move || {
        let vault = MemoryVault::new();
        reconcile(&p, &vault, &SyncOptions::default(), None).unwrap();
        tx.send(()).unwrap();
    });
    assert!(
        rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "sync must not run while the lock is held"
    );
    // A dry run doesn't wait.
    let dry = SyncOptions {
        dry_run: true,
        ..SyncOptions::default()
    };
    reconcile(&paths, &MemoryVault::new(), &dry, None).unwrap();

    drop(held);
    rx.recv_timeout(Duration::from_secs(10)).unwrap();
    worker.join().unwrap();
}

/// The lock lives next to the manifest, so two processes with different data folders
/// still exclude each other; and a cancelled wait skips the pass instead of blocking.
#[test]
fn sync_lock_is_shared_across_data_dirs_and_cancellable() {
    use mcp_sync::reconcile::SyncLock;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = TempDir::new().unwrap();
    let paths = setup_env(&tmp);
    let mut other = paths.clone();
    other.data_dir = tmp.path().join("other-data");
    assert_eq!(paths.sync_lock_path(), other.sync_lock_path());

    let _held = SyncLock::acquire(&paths).unwrap();
    let cancel = AtomicBool::new(false);
    let c = &cancel;
    std::thread::scope(|s| {
        let waiter = s.spawn(|| SyncLock::acquire_cancellable(&other, Some(c)).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(200));
        c.store(true, Ordering::Relaxed);
        assert!(
            waiter.join().unwrap().is_none(),
            "cancelled wait returns None"
        );
    });

    // A watcher-style pass with a set cancel flag returns without doing anything.
    let opts = SyncOptions {
        cancel: Some(Arc::new(AtomicBool::new(true))),
        ..SyncOptions::default()
    };
    let r = reconcile(&other, &MemoryVault::new(), &opts, None).unwrap();
    assert!(!r.has_changes());
}
