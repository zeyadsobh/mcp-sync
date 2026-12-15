use mcp_sync::adapters::{
    ClientAdapter, ClientWriteContext, claude::ClaudeAdapter, codex::CodexAdapter,
    copilot::CopilotAdapter, hermes::HermesAdapter, openclaw::OpenClawAdapter,
};
use mcp_sync::cli::{secret_list, secret_rm, secret_set_value};
use mcp_sync::error::SyncError;
use mcp_sync::manifest::load_manifest;
use mcp_sync::model::{ClientId, PeerId, ServerSpec, Transport};
use mcp_sync::paths::SyncPaths;
use mcp_sync::reconcile::{SyncOptions, reconcile};
use mcp_sync::secrets::read_env_file;
use mcp_sync::vault::{MemoryVault, SecretVault};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use tempfile::TempDir;

fn setup_openclaw_without_hermes(root: &TempDir) -> SyncPaths {
    let paths = SyncPaths::in_root(root.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(paths.openclaw_dir()).unwrap();
    fs::create_dir_all(paths.copilot_dir()).unwrap();
    fs::create_dir_all(paths.claude_dir()).unwrap();
    fs::create_dir_all(paths.agy_config_dir()).unwrap();
    fs::create_dir_all(paths.codex_dir()).unwrap();
    paths
}

fn setup_all_six_clients(root: &TempDir) -> SyncPaths {
    let paths = setup_openclaw_without_hermes(root);
    fs::create_dir_all(&paths.hermes_home).unwrap();
    paths
}

#[test]
fn multi_directional_secret_sync_openclaw_only_with_hermes_absent() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_openclaw_without_hermes(&tmp);
    assert!(!paths.hermes_home.exists());

    // Pre-existing OpenClaw `.env` with unrelated user secret + initial MCP secret.
    fs::write(
        paths.openclaw_env_path(),
        "\
# User's unrelated LLM key
OPENAI_API_KEY=sk-unrelated-keep-me
GH_MCP_TOKEN=ghp_initial_from_env
",
    )
    .unwrap();

    // Manifest referencing `${GH_MCP_TOKEN}` across both `openclaw` and absent `hermes`.
    fs::write(
        paths.manifest_path(),
        r#"
[servers.calendar]
clients = ["openclaw", "hermes", "copilot", "claude", "agy", "codex"]
command = "uvx"
args = ["calendar-mcp"]

[servers.calendar.env]
CALDAV_BASE_URL = "https://caldav.example.com"
CALENDAR_TIMEZONE = "Etc/UTC"
CALENDAR_SESSION_DIR = "C:/Users/example/.calendar-mcp"
CALENDAR_DEFAULT_NAME = "Personal"
CALENDAR_LOCATION_HINT = "London"
AZURE_TENANT_ID = "tenant-1234"

[servers.github]
clients = ["openclaw", "hermes", "copilot", "claude"]
url = "https://api.githubcopilot.com/mcp/"

[servers.github.headers]
Authorization = "Bearer ${GH_MCP_TOKEN}"
"#,
    )
    .unwrap();

    // Vault starts EMPTY -> bootstrap seeds `GH_MCP_TOKEN` from OpenClaw `.env`, leaving Hermes absent!
    let vault = MemoryVault::new();
    let r1 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r1.has_conflicts());
    assert!(!paths.hermes_home.exists());
    assert_eq!(
        vault.get("GH_MCP_TOKEN").unwrap().as_deref(),
        Some("ghp_initial_from_env")
    );

    match &CopilotAdapter.read(&paths).unwrap()["github"].transport {
        Transport::Remote { headers, .. } => {
            assert_eq!(headers["Authorization"], "Bearer ghp_initial_from_env");
        }
        _ => panic!(),
    }
    match &OpenClawAdapter.read(&paths).unwrap()["github"].transport {
        Transport::Remote { headers, .. } => {
            assert_eq!(headers["Authorization"], "Bearer ${GH_MCP_TOKEN}");
        }
        _ => panic!(),
    }
    match &CodexAdapter.read(&paths).unwrap()["calendar"].transport {
        Transport::Stdio { env, .. } => {
            assert_eq!(env["CALDAV_BASE_URL"], "https://caldav.example.com");
            assert_eq!(env["CALENDAR_TIMEZONE"], "Etc/UTC");
            assert_eq!(env["AZURE_TENANT_ID"], "tenant-1234");
        }
        _ => panic!(),
    }
    let state_raw = fs::read_to_string(paths.state_path()).unwrap();
    assert!(!state_raw.contains("ghp_initial_from_env"));

    // --- DIRECTION 1: Edit OpenClaw `.env` -> updates vault -> re-materializes Copilot & Claude! ---
    fs::write(
        paths.openclaw_env_path(),
        "\
# User's unrelated LLM key
OPENAI_API_KEY=sk-unrelated-keep-me
GH_MCP_TOKEN=ghp_rotated_in_env
",
    )
    .unwrap();
    let r2 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r2.has_conflicts());
    assert!(!paths.hermes_home.exists());
    assert_eq!(
        vault.get("GH_MCP_TOKEN").unwrap().as_deref(),
        Some("ghp_rotated_in_env")
    );
    match &ClaudeAdapter.read(&paths).unwrap()["github"].transport {
        Transport::Remote { headers, .. } => {
            assert_eq!(headers["Authorization"], "Bearer ghp_rotated_in_env");
        }
        _ => panic!(),
    }

    // --- DIRECTION 2: Rotate literal in Copilot -> updates vault -> OpenClaw `.env` + Claude! ---
    let mut cop_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(paths.copilot_mcp_config_path()).unwrap())
            .unwrap();
    cop_json["mcpServers"]["github"]["headers"]["Authorization"] =
        serde_json::json!("Bearer ghp_rotated_in_copilot");
    fs::write(
        paths.copilot_mcp_config_path(),
        serde_json::to_string_pretty(&cop_json).unwrap(),
    )
    .unwrap();

    let r3 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r3.has_conflicts());
    assert!(!paths.hermes_home.exists());
    assert_eq!(
        vault.get("GH_MCP_TOKEN").unwrap().as_deref(),
        Some("ghp_rotated_in_copilot")
    );
    let env_after = read_env_file(&paths.openclaw_env_path()).unwrap();
    assert_eq!(
        env_after.get("GH_MCP_TOKEN").map(String::as_str),
        Some("ghp_rotated_in_copilot")
    );
    assert_eq!(
        env_after.get("OPENAI_API_KEY").map(String::as_str),
        Some("sk-unrelated-keep-me"),
        "unrelated .env key must never be lost"
    );
    match &ClaudeAdapter.read(&paths).unwrap()["github"].transport {
        Transport::Remote { headers, .. } => {
            assert_eq!(headers["Authorization"], "Bearer ghp_rotated_in_copilot");
        }
        _ => panic!(),
    }
    let m3 = load_manifest(&paths.manifest_path()).unwrap();
    match &m3.servers["github"].transport {
        Transport::Remote { headers, .. } => {
            assert_eq!(headers["Authorization"], "Bearer ${GH_MCP_TOKEN}");
        }
        _ => panic!(),
    }

    // --- DIRECTION 3: Add brand-new literal secret in Claude -> mints `MCP_<SERVER>_<KEY>`! ---
    let mut claude_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(paths.claude_config_path()).unwrap()).unwrap();
    claude_json["mcpServers"]["stripe-mcp"] = serde_json::json!({
        "type": "stdio",
        "command": "npx",
        "args": ["-y", "stripe-mcp"],
        "env": {
            "STRIPE_SECRET_KEY": "sk-live-minted9999",
            "STRIPE_MODE": "test"
        }
    });
    fs::write(
        paths.claude_config_path(),
        serde_json::to_string_pretty(&claude_json).unwrap(),
    )
    .unwrap();

    let r4 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r4.has_conflicts());
    assert!(!paths.hermes_home.exists());

    let m4 = load_manifest(&paths.manifest_path()).unwrap();
    match &m4.servers["stripe-mcp"].transport {
        Transport::Stdio { env, .. } => {
            assert_eq!(
                env["STRIPE_SECRET_KEY"],
                "${MCP_STRIPE_MCP_STRIPE_SECRET_KEY}"
            );
            assert_eq!(env["STRIPE_MODE"], "test");
        }
        _ => panic!(),
    }
    assert_eq!(
        vault
            .get("MCP_STRIPE_MCP_STRIPE_SECRET_KEY")
            .unwrap()
            .as_deref(),
        Some("sk-live-minted9999")
    );
    let manifest_raw = fs::read_to_string(paths.manifest_path()).unwrap();
    assert!(!manifest_raw.contains("sk-live-minted9999"));

    // --- DIRECTION 4: Simultaneous conflicting secret edit in OpenClaw `.env` & Copilot ---
    fs::write(
        paths.openclaw_env_path(),
        "OPENAI_API_KEY=sk-unrelated-keep-me\nGH_MCP_TOKEN=ghp_from_openclaw_conflict\n",
    )
    .unwrap();
    let mut cop_json2: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(paths.copilot_mcp_config_path()).unwrap())
            .unwrap();
    cop_json2["mcpServers"]["github"]["headers"]["Authorization"] =
        serde_json::json!("Bearer ghp_from_copilot_conflict");
    fs::write(
        paths.copilot_mcp_config_path(),
        serde_json::to_string_pretty(&cop_json2).unwrap(),
    )
    .unwrap();

    let r_conflict = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(r_conflict.has_conflicts());
    assert!(r_conflict.conflicts[0].field.contains("GH_MCP_TOKEN"));

    let r_resolved = reconcile(
        &paths,
        &vault,
        &SyncOptions {
            dry_run: false,
            prefer: Some(PeerId::OpenClaw),
            ..SyncOptions::default()
        },
        None,
    )
    .unwrap();
    assert!(!r_resolved.has_conflicts());
    assert!(!paths.hermes_home.exists());
    assert_eq!(
        vault.get("GH_MCP_TOKEN").unwrap().as_deref(),
        Some("ghp_from_openclaw_conflict")
    );
    match &CopilotAdapter.read(&paths).unwrap()["github"].transport {
        Transport::Remote { headers, .. } => {
            assert_eq!(
                headers["Authorization"],
                "Bearer ghp_from_openclaw_conflict"
            );
        }
        _ => panic!(),
    }
}

#[test]
fn dual_openclaw_and_hermes_env_reconciliation_conflict_and_stale_reinstall() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_all_six_clients(&tmp);

    // Seed Hermes `.env` with initial token + unrelated key, and OpenClaw `.env` with unrelated key only.
    fs::write(
        paths.hermes_env_path(),
        "HERMES_CUSTOM=keep-hermes\nGH_MCP_TOKEN=ghp_seed_from_hermes\n",
    )
    .unwrap();
    fs::write(paths.openclaw_env_path(), "OPENCLAW_CUSTOM=keep-openclaw\n").unwrap();

    fs::write(
        paths.manifest_path(),
        r#"
[servers.github]
clients = ["openclaw", "hermes", "copilot", "claude"]
url = "https://api.githubcopilot.com/mcp/"

[servers.github.headers]
Authorization = "Bearer ${GH_MCP_TOKEN}"
"#,
    )
    .unwrap();

    // 1. Bootstrap seeds vault from Hermes `.env` AND populates OpenClaw `.env` + Copilot + Claude!
    let vault = MemoryVault::new();
    let r1 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r1.has_conflicts());
    assert!(r1.env_changed.contains(&ClientId::OpenClaw));
    assert_eq!(
        vault.get("GH_MCP_TOKEN").unwrap().as_deref(),
        Some("ghp_seed_from_hermes")
    );
    assert_eq!(
        read_env_file(&paths.openclaw_env_path()).unwrap()["GH_MCP_TOKEN"],
        "ghp_seed_from_hermes"
    );
    assert_eq!(
        read_env_file(&paths.openclaw_env_path()).unwrap()["OPENCLAW_CUSTOM"],
        "keep-openclaw"
    );
    assert!(HermesAdapter.read(&paths).unwrap().contains_key("github"));
    assert!(OpenClawAdapter.read(&paths).unwrap().contains_key("github"));

    // 2. Rotate in Hermes `.env` -> propagates to vault, OpenClaw `.env`, Copilot, and Claude!
    fs::write(
        paths.hermes_env_path(),
        "HERMES_CUSTOM=keep-hermes\nGH_MCP_TOKEN=ghp_rotated_in_hermes\n",
    )
    .unwrap();
    let r2 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r2.has_conflicts());
    assert_eq!(
        vault.get("GH_MCP_TOKEN").unwrap().as_deref(),
        Some("ghp_rotated_in_hermes")
    );
    assert_eq!(
        read_env_file(&paths.openclaw_env_path()).unwrap()["GH_MCP_TOKEN"],
        "ghp_rotated_in_hermes"
    );
    match &CopilotAdapter.read(&paths).unwrap()["github"].transport {
        Transport::Remote { headers, .. } => {
            assert_eq!(headers["Authorization"], "Bearer ghp_rotated_in_hermes");
        }
        _ => panic!(),
    }

    // 3. Rotate in OpenClaw `.env` -> propagates to vault, Hermes `.env`, Copilot, and Claude!
    fs::write(
        paths.openclaw_env_path(),
        "OPENCLAW_CUSTOM=keep-openclaw\nGH_MCP_TOKEN=ghp_rotated_in_openclaw\n",
    )
    .unwrap();
    let r3 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r3.has_conflicts());
    assert_eq!(
        vault.get("GH_MCP_TOKEN").unwrap().as_deref(),
        Some("ghp_rotated_in_openclaw")
    );
    assert_eq!(
        read_env_file(&paths.hermes_env_path()).unwrap()["GH_MCP_TOKEN"],
        "ghp_rotated_in_openclaw"
    );
    assert_eq!(
        read_env_file(&paths.hermes_env_path()).unwrap()["HERMES_CUSTOM"],
        "keep-hermes"
    );

    // 4. Simultaneous conflicting edits in OpenClaw `.env` and Hermes `.env` -> Conflict, resolved via `--prefer hermes`!
    fs::write(
        paths.openclaw_env_path(),
        "OPENCLAW_CUSTOM=keep-openclaw\nGH_MCP_TOKEN=ghp_oc_divergent\n",
    )
    .unwrap();
    fs::write(
        paths.hermes_env_path(),
        "HERMES_CUSTOM=keep-hermes\nGH_MCP_TOKEN=ghp_he_divergent\n",
    )
    .unwrap();

    let r_conflict = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(r_conflict.has_conflicts());
    assert_eq!(
        r_conflict.conflicts[0].peers,
        vec![PeerId::OpenClaw, PeerId::Hermes]
    );
    // Neither `.env` was clobbered during conflict.
    assert_eq!(
        read_env_file(&paths.openclaw_env_path()).unwrap()["GH_MCP_TOKEN"],
        "ghp_oc_divergent"
    );
    assert_eq!(
        read_env_file(&paths.hermes_env_path()).unwrap()["GH_MCP_TOKEN"],
        "ghp_he_divergent"
    );

    let r_resolved = reconcile(
        &paths,
        &vault,
        &SyncOptions {
            dry_run: false,
            prefer: Some(PeerId::Hermes),
            ..SyncOptions::default()
        },
        None,
    )
    .unwrap();
    assert!(!r_resolved.has_conflicts());
    assert_eq!(
        vault.get("GH_MCP_TOKEN").unwrap().as_deref(),
        Some("ghp_he_divergent")
    );
    assert_eq!(
        read_env_file(&paths.openclaw_env_path()).unwrap()["GH_MCP_TOKEN"],
        "ghp_he_divergent"
    );

    // 5. Offline/stale restore: take Hermes offline, rotate in OpenClaw `.env`, then bring Hermes back with its old `config.yaml` + `.env`!
    let saved_stale_hermes_cfg = fs::read_to_string(paths.hermes_config_path()).unwrap();
    let saved_stale_hermes_env = fs::read_to_string(paths.hermes_env_path()).unwrap();
    fs::remove_dir_all(&paths.hermes_home).unwrap();
    assert!(!paths.hermes_home.exists());

    fs::write(
        paths.openclaw_env_path(),
        "OPENCLAW_CUSTOM=keep-openclaw\nGH_MCP_TOKEN=ghp_v2_while_hermes_uninstalled\n",
    )
    .unwrap();
    let r_while_absent = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r_while_absent.has_conflicts());
    assert!(!paths.hermes_home.exists());
    assert_eq!(
        vault.get("GH_MCP_TOKEN").unwrap().as_deref(),
        Some("ghp_v2_while_hermes_uninstalled")
    );

    // Restore Hermes with its previous `config.yaml` and stale `.env` (`ghp_he_divergent`):
    // per-file `hermes_env_digests` recognizes that Hermes did not edit the token, so
    // `ghp_v2_while_hermes_uninstalled` updates `hermes/.env` cleanly!
    fs::create_dir_all(&paths.hermes_home).unwrap();
    fs::write(paths.hermes_config_path(), &saved_stale_hermes_cfg).unwrap();
    fs::write(paths.hermes_env_path(), &saved_stale_hermes_env).unwrap();

    let r_reinstalled = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r_reinstalled.has_conflicts());
    assert_eq!(
        vault.get("GH_MCP_TOKEN").unwrap().as_deref(),
        Some("ghp_v2_while_hermes_uninstalled")
    );
    assert_eq!(
        read_env_file(&paths.hermes_env_path()).unwrap()["GH_MCP_TOKEN"],
        "ghp_v2_while_hermes_uninstalled"
    );
}

#[test]
fn plaintext_guard_refuses_manifest_openclaw_and_hermes_configs() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_all_six_clients(&tmp);
    let vault = MemoryVault::new();

    // 1. Plaintext secret in manifest.toml env key -> refused!
    fs::write(
        paths.manifest_path(),
        r#"
[servers.bad]
clients = ["openclaw"]
command = "node"
args = ["x.js"]

[servers.bad.env]
GITHUB_TOKEN = "ghp_plaintext123456"
"#,
    )
    .unwrap();
    let err = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap_err();
    assert!(matches!(err, SyncError::PlaintextSecret { .. }));

    // 2. Plaintext `Bearer <literal>` in manifest.toml header -> refused!
    fs::write(
        paths.manifest_path(),
        r#"
[servers.bad2]
clients = ["hermes"]
url = "https://example.com/mcp"

[servers.bad2.headers]
Authorization = "Bearer literal_token_oops"
"#,
    )
    .unwrap();
    let err = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap_err();
    assert!(matches!(err, SyncError::PlaintextSecret { .. }));

    // 3. Plaintext secret shape in `openclaw.json` on read -> refused!
    fs::write(paths.manifest_path(), "").unwrap();
    fs::write(
        paths.openclaw_config_path(),
        serde_json::to_string_pretty(&serde_json::json!({
            "mcp": {
                "servers": {
                    "leaked": {
                        "command": "node",
                        "env": {
                            "NOTES": "AIzaSyDummyLeakedGoogleKey123"
                        }
                    }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let err = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap_err();
    assert!(matches!(err, SyncError::PlaintextSecret { .. }));
    fs::remove_file(paths.openclaw_config_path()).unwrap();

    // 4. Plaintext secret shape in Hermes `config.yaml` on read -> refused!
    fs::write(
        paths.hermes_config_path(),
        "\
mcp_servers:
  leaked:
    command: node
    env:
      NOTES: AIzaSyDummyLeakedGoogleKey123
",
    )
    .unwrap();
    let err = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap_err();
    assert!(matches!(err, SyncError::PlaintextSecret { .. }));
    fs::remove_file(paths.hermes_config_path()).unwrap();

    // 5. Plaintext secret guard enforced directly on `OpenClawAdapter::write` and `HermesAdapter::write`!
    let mut bad_servers = BTreeMap::new();
    bad_servers.insert(
        "unredacted_write".to_string(),
        ServerSpec {
            clients: [ClientId::OpenClaw, ClientId::Hermes].into_iter().collect(),
            enabled: true,
            transport: Transport::Remote {
                url: "https://api.example.com/mcp".to_string(),
                transport: None,
                auth: None,
                headers: [("Authorization".to_string(), "Bearer raw_secret".to_string())]
                    .into_iter()
                    .collect(),
            },
            ext: BTreeMap::new(),
        },
    );
    let removed = BTreeSet::new();
    let ctx = ClientWriteContext {
        paths: &paths,
        vault: &vault,
        servers: &bad_servers,
        removed_servers: &removed,
        dry_run: false,
    };
    assert!(matches!(
        OpenClawAdapter.write(&ctx, None).unwrap_err(),
        SyncError::PlaintextSecret { .. }
    ));
    assert!(matches!(
        HermesAdapter.write(&ctx, None).unwrap_err(),
        SyncError::PlaintextSecret { .. }
    ));
}

#[test]
fn plaintext_guard_catches_all_known_credential_shapes() {
    use mcp_sync::secrets::{FieldKind, is_unredacted_secret};

    let leaked_shapes = [
        "ghp_1234567890abcdef",
        "github_pat_11ABCDEF123456",
        "sk-proj-abc123456789",
        "xoxb-1234567890-abcdef",
        "AIzaSyDummyKey123456",
        "AKIAIOSFODNN7EXAMPLE",
        "Bearer raw_literal_jwt_token",
        "Basic dXNlcjpwYXNz",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----",
    ];

    for val in leaked_shapes {
        assert!(
            is_unredacted_secret(FieldKind::Env, "GENERIC_VALUE", val),
            "expected credential shape to be flagged: {val}"
        );
    }
}

#[test]
fn secret_cli_commands_set_list_rm_never_leak_values() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_all_six_clients(&tmp);
    let vault = MemoryVault::new();

    fs::write(
        paths.manifest_path(),
        r#"
[servers.svc_both]
clients = ["openclaw", "hermes", "copilot"]
url = "https://a.example.com"

[servers.svc_both.headers]
Authorization = "Bearer ${SHARED_SECRET}"

[servers.svc_openclaw_only]
clients = ["openclaw", "copilot"]
url = "https://oc.example.com"

[servers.svc_openclaw_only.headers]
X-API-Key = "${OC_ONLY_SECRET}"

[servers.svc_copilot_only]
clients = ["copilot"]
url = "https://b.example.com"

[servers.svc_copilot_only.headers]
X-API-Key = "${COPILOT_ONLY_SECRET}"
"#,
    )
    .unwrap();

    // Invalid var name rejected.
    assert!(matches!(
        secret_set_value(&paths, &vault, "bad-name", "val"),
        Err(SyncError::InvalidSecretName(_))
    ));
    assert!(matches!(
        secret_set_value(&paths, &vault, "123BAD", "val"),
        Err(SyncError::InvalidSecretName(_))
    ));

    // Set SHARED_SECRET -> updates vault, OpenClaw `.env`, Hermes `.env`, AND Copilot!
    let rep_shared = secret_set_value(&paths, &vault, "SHARED_SECRET", "super-secret-xyz").unwrap();
    assert!(rep_shared.env_changed.contains(&ClientId::OpenClaw));
    assert!(rep_shared.env_changed.contains(&ClientId::Hermes));
    assert_eq!(
        vault.get("SHARED_SECRET").unwrap().as_deref(),
        Some("super-secret-xyz")
    );
    assert_eq!(
        read_env_file(&paths.openclaw_env_path()).unwrap()["SHARED_SECRET"],
        "super-secret-xyz"
    );
    assert_eq!(
        read_env_file(&paths.hermes_env_path()).unwrap()["SHARED_SECRET"],
        "super-secret-xyz"
    );
    match &CopilotAdapter.read(&paths).unwrap()["svc_both"].transport {
        Transport::Remote { headers, .. } => {
            assert_eq!(headers["Authorization"], "Bearer super-secret-xyz");
        }
        _ => panic!(),
    }

    // Set OC_ONLY_SECRET -> updates vault + OpenClaw `.env` + Copilot, NOT Hermes `.env`!
    secret_set_value(&paths, &vault, "OC_ONLY_SECRET", "oc-secret-777").unwrap();
    assert!(
        read_env_file(&paths.openclaw_env_path())
            .unwrap()
            .contains_key("OC_ONLY_SECRET")
    );
    assert!(
        !read_env_file(&paths.hermes_env_path())
            .unwrap()
            .contains_key("OC_ONLY_SECRET")
    );

    // Set COPILOT_ONLY_SECRET -> updates vault & Copilot, MUST NOT write to either `.env`!
    secret_set_value(&paths, &vault, "COPILOT_ONLY_SECRET", "cop-secret-999").unwrap();
    assert!(
        !read_env_file(&paths.openclaw_env_path())
            .unwrap()
            .contains_key("COPILOT_ONLY_SECRET")
    );
    assert!(
        !read_env_file(&paths.hermes_env_path())
            .unwrap()
            .contains_key("COPILOT_ONLY_SECRET")
    );

    // `secret list` prints presence metadata and NEVER prints secret values!
    let mut out = Vec::new();
    secret_list(&paths, &vault, &mut out).unwrap();
    let list_str = String::from_utf8(out).unwrap();
    assert!(
        list_str.contains("SHARED_SECRET\tvault: yes\topenclaw .env: yes\thermes .env: yes"),
        "got:\n{list_str}"
    );
    assert!(
        list_str.contains("OC_ONLY_SECRET\tvault: yes\topenclaw .env: yes\thermes .env: no"),
        "got:\n{list_str}"
    );
    assert!(
        list_str.contains("COPILOT_ONLY_SECRET\tvault: yes\topenclaw .env: no\thermes .env: no"),
        "got:\n{list_str}"
    );
    assert!(!list_str.contains("super-secret-xyz"));
    assert!(!list_str.contains("oc-secret-777"));
    assert!(!list_str.contains("cop-secret-999"));

    // `secret rm` removes from vault and prints warning to stderr because still referenced.
    let mut rm_out = Vec::new();
    let mut rm_err = Vec::new();
    secret_rm(&paths, &vault, "SHARED_SECRET", &mut rm_out, &mut rm_err).unwrap();
    assert!(vault.get("SHARED_SECRET").unwrap().is_none());
    let err_str = String::from_utf8(rm_err).unwrap();
    assert!(err_str.contains("warning") && err_str.contains("svc_both"));
}

#[cfg(windows)]
#[test]
fn windows_owner_only_ntfs_dacl_verified_on_all_sensitive_files() {
    use mcp_sync::fs_atomic::verify_owner_only_dacl;

    let tmp = TempDir::new().unwrap();
    let paths = setup_all_six_clients(&tmp);

    fs::write(
        paths.manifest_path(),
        r#"
[servers.sec]
clients = ["openclaw", "hermes", "copilot", "claude", "agy", "codex"]
url = "https://sec.example.com/mcp"

[servers.sec.headers]
Authorization = "Bearer ${SEC_TOKEN}"
"#,
    )
    .unwrap();
    let vault = MemoryVault::with_entries([("SEC_TOKEN", "ghp_dacltestsecret")]);

    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();

    let sensitive_files = [
        paths.state_path(),
        paths.openclaw_config_path(),
        paths.openclaw_env_path(),
        paths.hermes_env_path(),
        paths.copilot_mcp_config_path(),
        paths.claude_config_path(),
        paths.agy_config_path(),
        paths.codex_config_path(),
    ];

    for file in &sensitive_files {
        assert!(file.is_file(), "expected {} to exist", file.display());
        let audit = verify_owner_only_dacl(file)
            .unwrap_or_else(|e| panic!("failed to audit DACL on {}: {e}", file.display()));
        assert!(
            audit.is_strictly_owner_only(),
            "DACL on {} is not strictly owner-only: {audit:?}",
            file.display()
        );
    }

    assert!(
        mcp_sync::adapters::agy::AgyAdapter
            .read(&paths)
            .unwrap()
            .contains_key("sec")
    );
    assert!(HermesAdapter.read(&paths).unwrap().contains_key("sec"));
    assert!(OpenClawAdapter.read(&paths).unwrap().contains_key("sec"));
}

/// After switching secret stores, a stale value in the newly selected store must not
/// silently replace the value the clients still have.
#[test]
fn switching_stores_with_a_stale_value_is_a_conflict() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_openclaw_without_hermes(&tmp);
    fs::write(
        paths.manifest_path(),
        "[servers.gh]\nclients = [\"openclaw\", \"claude\"]\nurl = \"https://example.com/mcp\"\n\n[servers.gh.headers]\nAuthorization = \"Bearer ${GH_TOKEN}\"\n",
    )
    .unwrap();

    // Store "a" holds the current token; store "b" still holds an old one.
    let a = MemoryVault::with_entries([("GH_TOKEN", "fake-current")]).with_store_id("a");
    let b = MemoryVault::with_entries([("GH_TOKEN", "fake-stale")]).with_store_id("b");
    reconcile(&paths, &a, &SyncOptions::default(), None).unwrap();

    let r = reconcile(&paths, &b, &SyncOptions::default(), None).unwrap();
    assert_eq!(r.conflicts.len(), 1, "{:?}", r.conflicts);
    assert!(
        r.conflicts[0]
            .detail
            .contains("newly selected secret store")
    );
    assert!(!r.conflicts[0].detail.contains("fake-"));
    let claude = fs::read_to_string(paths.claude_config_path()).unwrap();
    assert!(
        claude.contains("Bearer fake-current"),
        "clients keep the current value"
    );

    // Still a conflict on the next plain pass: the stale value must never be accepted
    // just because a conflicted pass ran once.
    let r = reconcile(&paths, &b, &SyncOptions::default(), None).unwrap();
    assert_eq!(r.conflicts.len(), 1, "{:?}", r.conflicts);

    // --prefer claude takes the clients' value into the new store.
    let r = reconcile(
        &paths,
        &b,
        &SyncOptions {
            dry_run: false,
            prefer: Some(PeerId::Claude),
            ..SyncOptions::default()
        },
        None,
    )
    .unwrap();
    assert!(!r.has_conflicts(), "{:?}", r.conflicts);
    assert_eq!(b.get("GH_TOKEN").unwrap().as_deref(), Some("fake-current"));

    // Next pass on the same store is clean.
    let r = reconcile(&paths, &b, &SyncOptions::default(), None).unwrap();
    assert!(!r.has_conflicts() && !r.has_changes(), "{:?}", r.actions);
}

/// Switching to a store that already has the same value is not a conflict.
#[test]
fn switching_stores_with_the_same_value_is_clean() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_openclaw_without_hermes(&tmp);
    fs::write(
        paths.manifest_path(),
        "[servers.gh]\nclients = [\"claude\"]\nurl = \"https://example.com/mcp\"\n\n[servers.gh.headers]\nAuthorization = \"Bearer ${GH_TOKEN}\"\n",
    )
    .unwrap();
    let a = MemoryVault::with_entries([("GH_TOKEN", "fake-same")]).with_store_id("a");
    let b = MemoryVault::with_entries([("GH_TOKEN", "fake-same")]).with_store_id("b");
    reconcile(&paths, &a, &SyncOptions::default(), None).unwrap();
    let r = reconcile(&paths, &b, &SyncOptions::default(), None).unwrap();
    assert!(!r.has_conflicts(), "{:?}", r.conflicts);
}

/// Switching stores when only some secrets can be reconciled must not let the switch
/// back silently roll back a secret that was rotated in a client meanwhile.
#[test]
fn partial_store_switch_then_switch_back_keeps_rotated_value() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_openclaw_without_hermes(&tmp);
    fs::write(
        paths.manifest_path(),
        "[servers.a]\nclients = [\"claude\"]\ncommand = \"node\"\n\n[servers.a.env]\nA_TOKEN = \"${A}\"\n\n[servers.b]\nclients = [\"claude\"]\ncommand = \"node\"\n\n[servers.b.env]\nB_TOKEN = \"${B}\"\n",
    )
    .unwrap();
    let os = MemoryVault::with_entries([("A", "fake-a1"), ("B", "fake-b1")]).with_store_id("os");
    reconcile(&paths, &os, &SyncOptions::default(), None).unwrap();

    // Rotate A in Claude, and switch to a file store whose A matches the rotation but
    // whose B is stale. B conflicts; A is reconciled against the file store.
    let claude = fs::read_to_string(paths.claude_config_path()).unwrap();
    fs::write(
        paths.claude_config_path(),
        claude.replace("fake-a1", "fake-a2"),
    )
    .unwrap();
    let file =
        MemoryVault::with_entries([("A", "fake-a2"), ("B", "fake-b0")]).with_store_id("file:x");
    let r = reconcile(&paths, &file, &SyncOptions::default(), None).unwrap();
    assert_eq!(r.conflicts.len(), 1, "{:?}", r.conflicts);
    assert!(r.conflicts[0].field.contains('B'), "{:?}", r.conflicts);

    // Switch back to the OS store, which still has the old A. That must be a conflict
    // for A, not a silent rollback of Claude to fake-a1.
    let r = reconcile(&paths, &os, &SyncOptions::default(), None).unwrap();
    assert!(
        r.conflicts.iter().any(|c| c.field == "secret:A"),
        "{:?}",
        r.conflicts
    );
    let claude = fs::read_to_string(paths.claude_config_path()).unwrap();
    assert!(claude.contains("fake-a2"), "Claude keeps the rotated value");
}

/// A secret used only by a placeholder client whose `.env` was deleted: switching to a
/// store with an older value must not recreate `.env` with that stale value.
#[test]
fn store_switch_with_only_a_missing_env_is_still_a_conflict() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_openclaw_without_hermes(&tmp);
    fs::write(
        paths.manifest_path(),
        "[servers.a]\nclients = [\"openclaw\"]\ncommand = \"node\"\n\n[servers.a.env]\nA_TOKEN = \"${A}\"\n",
    )
    .unwrap();
    let os = MemoryVault::with_entries([("A", "fake-new")]).with_store_id("os");
    reconcile(&paths, &os, &SyncOptions::default(), None).unwrap();
    fs::remove_file(paths.openclaw_env_path()).unwrap();

    let file = MemoryVault::with_entries([("A", "fake-old")]).with_store_id("file:x");
    let r = reconcile(&paths, &file, &SyncOptions::default(), None).unwrap();
    assert!(
        r.conflicts.iter().any(|c| c.field == "secret:A"),
        "{:?}",
        r.conflicts
    );
    let env = fs::read_to_string(paths.openclaw_env_path()).unwrap_or_default();
    assert!(
        !env.contains("fake-old"),
        ".env must not get the stale value"
    );
}

/// After a store switch, `secret set` is authoritative for that variable: it updates
/// clients that use only literal values instead of reporting a conflict.
#[test]
fn secret_set_after_store_switch_updates_literal_clients() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_openclaw_without_hermes(&tmp);
    fs::write(
        paths.manifest_path(),
        "[servers.gh]\nclients = [\"claude\"]\nurl = \"https://example.com/mcp\"\n\n[servers.gh.headers]\nAuthorization = \"Bearer ${GH_TOKEN}\"\n",
    )
    .unwrap();
    let os = MemoryVault::with_entries([("GH_TOKEN", "fake-v1")]).with_store_id("os");
    reconcile(&paths, &os, &SyncOptions::default(), None).unwrap();

    let file = MemoryVault::new().with_store_id("file:x");
    let r = secret_set_value(&paths, &file, "GH_TOKEN", "fake-v2").unwrap();
    // A constant message: assertion output must never carry anything derived from a
    // secret-handling call.
    assert!(
        !r.has_conflicts(),
        "secret set after a store switch must not conflict"
    );
    let claude = fs::read_to_string(paths.claude_config_path()).unwrap();
    assert!(claude.contains("Bearer fake-v2"));
}
