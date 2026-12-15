//! Secret reconciliation branches (`src/reconcile/secret.rs`, `normalize.rs`) and how
//! every adapter handles a malformed file.

use mcp_sync::adapters::{ClientAdapter, copilot::CopilotAdapter};
use mcp_sync::model::PeerId;
use mcp_sync::paths::SyncPaths;
use mcp_sync::reconcile::{SyncOptions, reconcile};
use mcp_sync::secrets::read_env_file;
use mcp_sync::vault::{MemoryVault, SecretVault};
use serde_json::json;
use std::fs;
use tempfile::TempDir;

fn env(clients: &[&str]) -> (TempDir, SyncPaths) {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    for c in clients {
        let dir = match *c {
            "openclaw" => paths.openclaw_dir().to_path_buf(),
            "hermes" => paths.hermes_home.clone(),
            "copilot" => paths.copilot_dir(),
            "claude" => paths.claude_dir(),
            "agy" => paths.agy_config_dir(),
            "codex" => paths.codex_dir(),
            other => panic!("{other}"),
        };
        fs::create_dir_all(dir).unwrap();
    }
    (tmp, paths)
}

fn sync(
    paths: &SyncPaths,
    vault: &MemoryVault,
    prefer: Option<PeerId>,
) -> mcp_sync::reconcile::SyncReport {
    reconcile(
        paths,
        vault,
        &SyncOptions {
            dry_run: false,
            prefer,
            ..SyncOptions::default()
        },
        None,
    )
    .unwrap()
}

const MANIFEST: &str = r#"
[servers.gh]
clients = ["openclaw", "hermes", "claude"]
url = "https://example.com/mcp"

[servers.gh.headers]
Authorization = "Bearer ${GH_TOKEN}"
"#;

/// First run with the vault and both `.env` files disagreeing: the vault wins, and the
/// `.env` files are brought in line. No conflict on bootstrap.
#[test]
fn bootstrap_with_disagreeing_values_prefers_the_vault() {
    let (_t, paths) = env(&["openclaw", "hermes", "claude"]);
    fs::write(paths.manifest_path(), MANIFEST).unwrap();
    fs::write(paths.openclaw_env_path(), "GH_TOKEN=fake-from-openclaw\n").unwrap();
    fs::write(paths.hermes_env_path(), "GH_TOKEN=fake-from-hermes\n").unwrap();
    let vault = MemoryVault::with_entries([("GH_TOKEN", "fake-from-vault")]);

    let r = sync(&paths, &vault, None);
    assert!(!r.has_conflicts(), "{:?}", r.conflicts);
    assert_eq!(
        vault.get("GH_TOKEN").unwrap().as_deref(),
        Some("fake-from-vault")
    );
    for p in [paths.openclaw_env_path(), paths.hermes_env_path()] {
        assert_eq!(read_env_file(&p).unwrap()["GH_TOKEN"], "fake-from-vault");
    }
}

/// First run, no vault value, the two `.env` files disagree: a conflict, and nothing is
/// written anywhere. `--prefer hermes` then takes Hermes' value everywhere.
#[test]
fn bootstrap_env_disagreement_is_a_conflict_until_prefer() {
    let (_t, paths) = env(&["openclaw", "hermes", "claude"]);
    fs::write(paths.manifest_path(), MANIFEST).unwrap();
    fs::write(paths.openclaw_env_path(), "GH_TOKEN=fake-from-openclaw\n").unwrap();
    fs::write(paths.hermes_env_path(), "GH_TOKEN=fake-from-hermes\n").unwrap();
    let vault = MemoryVault::new();

    let r = sync(&paths, &vault, None);
    assert_eq!(r.conflicts.len(), 1, "{:?}", r.conflicts);
    assert_eq!(r.conflicts[0].field, "secret:GH_TOKEN");
    assert_eq!(r.conflicts[0].server, "gh");
    assert!(
        !r.conflicts[0].detail.contains("fake-from"),
        "conflict text must not contain values"
    );
    assert_eq!(vault.get("GH_TOKEN").unwrap(), None);
    assert_eq!(
        read_env_file(&paths.openclaw_env_path()).unwrap()["GH_TOKEN"],
        "fake-from-openclaw"
    );

    let r = sync(&paths, &vault, Some(PeerId::Hermes));
    assert!(!r.has_conflicts(), "{:?}", r.conflicts);
    assert_eq!(
        vault.get("GH_TOKEN").unwrap().as_deref(),
        Some("fake-from-hermes")
    );
    assert_eq!(
        read_env_file(&paths.openclaw_env_path()).unwrap()["GH_TOKEN"],
        "fake-from-hermes"
    );
    let claude = fs::read_to_string(paths.claude_config_path()).unwrap();
    assert!(claude.contains("Bearer fake-from-hermes"));
}

/// After a baseline, the vault and Claude change the same secret to different values:
/// conflict, then `--prefer manifest` keeps the vault's value.
#[test]
fn vault_and_literal_client_rotate_differently() {
    let (_t, paths) = env(&["openclaw", "claude"]);
    fs::write(paths.manifest_path(), MANIFEST).unwrap();
    let vault = MemoryVault::with_entries([("GH_TOKEN", "fake-v1")]);
    sync(&paths, &vault, None);

    vault.set("GH_TOKEN", "fake-v2-vault").unwrap();
    let claude = fs::read_to_string(paths.claude_config_path()).unwrap();
    fs::write(
        paths.claude_config_path(),
        claude.replace("Bearer fake-v1", "Bearer fake-v2-claude"),
    )
    .unwrap();

    let r = sync(&paths, &vault, None);
    assert_eq!(r.conflicts.len(), 1, "{:?}", r.conflicts);
    let claude_now = fs::read_to_string(paths.claude_config_path()).unwrap();
    assert!(
        claude_now.contains("fake-v2-claude"),
        "client untouched on conflict"
    );

    let r = sync(&paths, &vault, Some(PeerId::Manifest));
    assert!(!r.has_conflicts(), "{:?}", r.conflicts);
    let claude_now = fs::read_to_string(paths.claude_config_path()).unwrap();
    assert!(claude_now.contains("Bearer fake-v2-vault"));
    assert_eq!(
        read_env_file(&paths.openclaw_env_path()).unwrap()["GH_TOKEN"],
        "fake-v2-vault"
    );
}

/// A literal-secret client changes the auth scheme (`Bearer` -> `Token`) along with the
/// token. The manifest keeps the same variable with the new prefix.
#[test]
fn literal_client_changes_auth_scheme() {
    let (_t, paths) = env(&["claude"]);
    let manifest = r#"
[servers.gh]
clients = ["claude"]
url = "https://example.com/mcp"

[servers.gh.headers]
Authorization = "Bearer ${GH_TOKEN}"
"#;
    fs::write(paths.manifest_path(), manifest).unwrap();
    let vault = MemoryVault::with_entries([("GH_TOKEN", "fake-v1")]);
    sync(&paths, &vault, None);

    let claude = fs::read_to_string(paths.claude_config_path()).unwrap();
    fs::write(
        paths.claude_config_path(),
        claude.replace("Bearer fake-v1", "Token fake-v2"),
    )
    .unwrap();
    let r = sync(&paths, &vault, None);
    assert!(!r.has_conflicts(), "{:?}", r.conflicts);
    assert_eq!(vault.get("GH_TOKEN").unwrap().as_deref(), Some("fake-v2"));
    let m = fs::read_to_string(paths.manifest_path()).unwrap();
    assert!(m.contains("Authorization = \"Token ${GH_TOKEN}\""), "{m}");
    assert!(!m.contains("fake-v2"));
}

/// A server adopted from two literal-secret clients that hold the same new token mints
/// one variable, not two.
#[test]
fn same_literal_secret_in_two_clients_mints_one_variable() {
    let (_t, paths) = env(&["copilot", "claude"]);
    fs::write(paths.manifest_path(), "").unwrap();
    let vault = MemoryVault::new();
    sync(&paths, &vault, None);

    let server = json!({"type": "http", "url": "https://example.com/mcp",
        "headers": {"Authorization": "Bearer fake-shared-token"}});
    fs::write(
        paths.copilot_mcp_config_path(),
        json!({"mcpServers": {"gh": server.clone()}}).to_string(),
    )
    .unwrap();
    fs::write(
        paths.claude_config_path(),
        json!({"mcpServers": {"gh": server}}).to_string(),
    )
    .unwrap();

    let r = sync(&paths, &vault, None);
    assert!(!r.has_conflicts(), "{:?}", r.conflicts);
    assert_eq!(vault.snapshot().len(), 1, "{:?}", vault.snapshot().keys());
    assert_eq!(
        vault.get("MCP_GH_AUTHORIZATION").unwrap().as_deref(),
        Some("fake-shared-token")
    );
    let m = fs::read_to_string(paths.manifest_path()).unwrap();
    assert!(m.contains("Bearer ${MCP_GH_AUTHORIZATION}"), "{m}");
}

/// Every adapter that reads JSON, JSON5 or TOML (Copilot, Claude, Codex, OpenClaw, Agy;
/// Hermes's YAML has its own tests) must fail cleanly on a malformed file, must not
/// echo the file in the error, and the sync must not overwrite the file.
#[test]
fn malformed_client_files_fail_without_overwriting() {
    type Case = (
        &'static str,
        fn(&SyncPaths) -> std::path::PathBuf,
        &'static str,
    );
    let cases: [Case; 8] = [
        (
            "copilot",
            |p| p.copilot_mcp_config_path(),
            "{\"mcpServers\": {\"x\": fake-leak",
        ),
        (
            "copilot",
            |p| p.copilot_mcp_config_path(),
            "{\"mcpServers\": {\"x\": 5}}",
        ),
        ("claude", |p| p.claude_config_path(), "[\"fake-leak\"]"),
        (
            "claude",
            |p| p.claude_config_path(),
            "{\"mcpServers\": {\"x\": {\"type\": \"ws\", \"url\": \"fake-leak\"}}}",
        ),
        (
            "codex",
            |p| p.codex_config_path(),
            "[mcp_servers.x]\nargs = \"fake-leak\"\ncommand = \"n\"\n",
        ),
        (
            "openclaw",
            |p| p.openclaw_config_path(),
            "{ mcp: { servers: { x: { command: 'n', url: 'fake-leak' } } } }",
        ),
        (
            "agy",
            |p| p.agy_config_path(),
            "{\"mcpServers\": {\"x\": {\"command\": \"fake-leak\"",
        ),
        (
            "agy",
            |p| p.agy_config_path(),
            "{\"mcpServers\": {\"x\": {\"url\": [\"fake-leak\"]}}}",
        ),
    ];
    for (client, path_of, body) in cases {
        let (_t, paths) = env(&[client]);
        fs::write(
            paths.manifest_path(),
            format!("[servers.y]\nclients = [\"{client}\"]\ncommand = \"node\"\n"),
        )
        .unwrap();
        let file = path_of(&paths);
        fs::write(&file, body).unwrap();

        let err = reconcile(&paths, &MemoryVault::new(), &SyncOptions::default(), None)
            .expect_err(&format!("{client}: malformed config must fail"))
            .to_string();
        assert!(
            !err.contains("fake-leak"),
            "{client}: error echoed the file: {err}"
        );
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            body,
            "{client}: file was rewritten"
        );
        assert!(
            !paths.state_path().exists(),
            "{client}: no ledger on a failed pass"
        );
    }
}

/// The default `tools = ["*"]` that Copilot writes must not show up as an ext edit, and
/// an explicit non-default `tools` list is kept.
#[test]
fn copilot_default_tools_is_not_drift() {
    let (_t, paths) = env(&["copilot"]);
    fs::write(
        paths.manifest_path(),
        "[servers.x]\nclients = [\"copilot\"]\ncommand = \"node\"\n",
    )
    .unwrap();
    let vault = MemoryVault::new();
    sync(&paths, &vault, None);
    let r = sync(&paths, &vault, None);
    assert!(!r.has_changes(), "{:?}", r.actions);

    let cfg = fs::read_to_string(paths.copilot_mcp_config_path()).unwrap();
    fs::write(
        paths.copilot_mcp_config_path(),
        cfg.replace("\"*\"", "\"read_file\""),
    )
    .unwrap();
    let r = sync(&paths, &vault, None);
    assert!(!r.has_conflicts());
    let m = fs::read_to_string(paths.manifest_path()).unwrap();
    assert!(m.contains("[servers.x.ext.copilot]"), "{m}");
    assert!(m.contains("read_file"), "{m}");
    assert_eq!(
        CopilotAdapter.read(&paths).unwrap()["x"].ext["tools"],
        json!(["read_file"])
    );
}
