//! Keeps `examples/manifest.toml` valid and syncable as the code evolves.

use mcp_sync::manifest::parse_manifest_str;
use mcp_sync::model::{ClientId, Transport};
use mcp_sync::paths::SyncPaths;
use mcp_sync::reconcile::{SyncOptions, reconcile};
use mcp_sync::vault::MemoryVault;
use std::fs;
use tempfile::TempDir;

const EXAMPLE: &str = include_str!("../examples/manifest.toml");

#[test]
fn example_manifest_parses() {
    let manifest = parse_manifest_str(EXAMPLE).expect("example manifest must be valid");
    assert!(manifest.servers.len() >= 4);

    let github = &manifest.servers["github"];
    assert!(github.clients.contains(&ClientId::Copilot));
    assert!(matches!(github.transport, Transport::Remote { .. }));
    assert!(!manifest.servers["experimental"].enabled);
}

#[test]
fn example_manifest_syncs_to_every_client() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    for dir in [
        paths.agents_dir.clone(),
        paths.openclaw_home.clone(),
        paths.hermes_home.clone(),
        paths.copilot_dir(),
        paths.claude_dir(),
        paths.agy_config_dir(),
        paths.codex_dir(),
    ] {
        fs::create_dir_all(dir).unwrap();
    }
    fs::write(paths.manifest_path(), EXAMPLE).unwrap();

    let vault = MemoryVault::with_entries([
        ("WEATHER_API_KEY", "example-weather-key"),
        ("GITHUB_MCP_TOKEN", "example-github-token"),
    ]);
    let report = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!report.has_conflicts(), "{:?}", report.conflicts);
    assert!(report.missing_secrets.is_empty());

    // A second pass must be a no-op.
    let again = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!again.has_changes(), "{:?}", again.actions);
}
