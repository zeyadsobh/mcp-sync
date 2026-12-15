use mcp_sync::adapters::hermes::{
    cleanup_oauth_tokens, safe_token_filename, splice_mcp_servers_yaml,
};
use mcp_sync::adapters::{
    ClientAdapter, agy::AgyAdapter, claude::ClaudeAdapter, codex::CodexAdapter,
    copilot::CopilotAdapter, hermes::HermesAdapter, openclaw::OpenClawAdapter,
};
use mcp_sync::cli::{secret_list, secret_set_value};
use mcp_sync::error::SyncError;
use mcp_sync::manifest::load_manifest;
use mcp_sync::model::{ClientId, RemoteTransport, Transport};
use mcp_sync::paths::SyncPaths;
use mcp_sync::reconcile::{SyncOptions, reconcile};
use mcp_sync::vault::MemoryVault;
use serde_json::Value as JsonValue;
use std::fs;
use tempfile::TempDir;

fn setup_all_clients(root: &TempDir) -> SyncPaths {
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
fn openclaw_preserves_sibling_root_and_mcp_keys_and_cleans_empty_servers() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(paths.openclaw_dir()).unwrap();

    let initial_openclaw = serde_json::json!({
        "meta": {
            "lastTouchedVersion": "2026.12.1",
            "profile": "default"
        },
        "gateway": {
            "port": 18789,
            "bind": "127.0.0.1"
        },
        "agents": {
            "defaults": {
                "model": "gemini-2.5-pro"
            }
        },
        "channels": {
            "telegram": {"enabled": true}
        },
        "plugins": {
            "entries": {"voice": {"enabled": false}}
        },
        "hooks": {
            "internal": {"enabled": true}
        },
        "mcp": {
            "clientDefaults": {
                "retryCount": 2
            },
            "servers": {
                "stale_server": {
                    "command": "echo",
                    "args": ["stale"]
                }
            }
        }
    });
    fs::write(
        paths.openclaw_config_path(),
        serde_json::to_string_pretty(&initial_openclaw).unwrap() + "\n",
    )
    .unwrap();

    let manifest = r#"
[servers.calendar]
clients = ["openclaw"]
command = "uvx"
args = ["calendar-mcp"]
cwd = "C:/tools"

[servers.calendar.env]
CALDAV_BASE_URL = "https://caldav.example.com"
CALENDAR_APP_PASSWORD = "${CALENDAR_APP_PASSWORD}"
"#;
    fs::write(paths.manifest_path(), manifest).unwrap();
    let vault = MemoryVault::with_entries([("CALENDAR_APP_PASSWORD", "app-pw-secret")]);

    // Bootstrap adopts `stale_server` and materializes `calendar`.
    let r1 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r1.has_conflicts());

    let raw_cfg = fs::read_to_string(paths.openclaw_config_path()).unwrap();
    assert!(!raw_cfg.contains('\r'), "openclaw.json must use LF endings");
    assert!(
        raw_cfg.ends_with('\n'),
        "openclaw.json must end with trailing LF"
    );
    // Secret stays as `${VAR}` placeholder, never resolved literal.
    assert!(raw_cfg.contains("${CALENDAR_APP_PASSWORD}"));
    assert!(!raw_cfg.contains("app-pw-secret"));

    let parsed: JsonValue = serde_json::from_str(&raw_cfg).unwrap();
    assert_eq!(parsed["meta"], initial_openclaw["meta"]);
    assert_eq!(parsed["gateway"], initial_openclaw["gateway"]);
    assert_eq!(parsed["agents"], initial_openclaw["agents"]);
    assert_eq!(parsed["channels"], initial_openclaw["channels"]);
    assert_eq!(parsed["plugins"], initial_openclaw["plugins"]);
    assert_eq!(parsed["hooks"], initial_openclaw["hooks"]);
    assert_eq!(
        parsed["mcp"]["clientDefaults"],
        initial_openclaw["mcp"]["clientDefaults"]
    );

    // Verify top-level key order is preserved intact.
    let root_keys: Vec<&str> = parsed
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        root_keys,
        vec![
            "meta", "gateway", "agents", "channels", "plugins", "hooks", "mcp"
        ]
    );

    let calendar_json = &parsed["mcp"]["servers"]["calendar"];
    assert_eq!(calendar_json["command"], "uvx");
    assert_eq!(calendar_json["args"], serde_json::json!(["calendar-mcp"]));
    assert_eq!(calendar_json["cwd"], "C:/tools");
    assert!(calendar_json.get("workingDirectory").is_none());
    assert!(calendar_json.get("enabled").is_none());
    assert!(calendar_json.get("disabled").is_none());
    assert!(calendar_json.get("transport").is_none());

    // Remove all servers from manifest -> removes `servers` from `mcp`, while keeping `mcp.clientDefaults`!
    fs::write(paths.manifest_path(), "").unwrap();
    let r2 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r2.has_conflicts());

    let parsed_empty_servers: JsonValue =
        serde_json::from_str(&fs::read_to_string(paths.openclaw_config_path()).unwrap()).unwrap();
    assert!(parsed_empty_servers["mcp"].get("servers").is_none());
    assert_eq!(
        parsed_empty_servers["mcp"]["clientDefaults"],
        serde_json::json!({"retryCount": 2})
    );
    assert_eq!(parsed_empty_servers["meta"], initial_openclaw["meta"]);
    assert_eq!(parsed_empty_servers["hooks"], initial_openclaw["hooks"]);

    // Now test when `mcp` has ONLY `servers`: emptying servers removes `mcp` from root entirely!
    let only_servers_cfg = serde_json::json!({
        "meta": {"v": 1},
        "gateway": {"port": 18789},
        "hooks": {"internal": {"enabled": true}},
        "mcp": {
            "servers": {
                "temp_srv": {"command": "npx", "args": ["temp"]}
            }
        }
    });
    fs::write(
        paths.openclaw_config_path(),
        serde_json::to_string_pretty(&only_servers_cfg).unwrap() + "\n",
    )
    .unwrap();
    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    fs::write(paths.manifest_path(), "").unwrap();
    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();

    let after_full_clean: JsonValue =
        serde_json::from_str(&fs::read_to_string(paths.openclaw_config_path()).unwrap()).unwrap();
    assert!(
        after_full_clean.get("mcp").is_none(),
        "empty mcp object must be removed from root"
    );
    assert_eq!(after_full_clean["meta"], serde_json::json!({"v": 1}));
    assert_eq!(
        after_full_clean["gateway"],
        serde_json::json!({"port": 18789})
    );
    assert_eq!(
        after_full_clean["hooks"],
        serde_json::json!({"internal": {"enabled": true}})
    );
}

#[test]
fn openclaw_remote_transport_streamable_http_vs_url_only_sse_and_schema_guards() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(paths.openclaw_dir()).unwrap();
    fs::create_dir_all(paths.claude_dir()).unwrap();

    let seed_cfg = serde_json::json!({
        "mcp": {
            "servers": {
                "implicit_sse": {
                    "url": "https://events.example.com/mcp"
                },
                "explicit_stdio": {
                    "command": "node",
                    "transport": "stdio"
                }
            }
        }
    });
    fs::write(
        paths.openclaw_config_path(),
        serde_json::to_string_pretty(&seed_cfg).unwrap() + "\n",
    )
    .unwrap();

    let read_seed = OpenClawAdapter.read(&paths).unwrap();
    match &read_seed["implicit_sse"].transport {
        Transport::Remote { url, transport, .. } => {
            assert_eq!(url, "https://events.example.com/mcp");
            assert_eq!(*transport, Some(RemoteTransport::Sse));
        }
        _ => panic!("expected remote SSE"),
    }
    match &read_seed["explicit_stdio"].transport {
        Transport::Stdio { command, args, .. } => {
            assert_eq!(command, "node");
            assert!(args.is_empty());
        }
        _ => panic!("expected stdio"),
    }
    assert!(
        !read_seed["explicit_stdio"].ext.contains_key("transport"),
        "optional 'transport: stdio' must not leak into ext"
    );

    let manifest = r#"
[servers.http_default]
clients = ["openclaw", "claude"]
url = "https://api.example.com/mcp"

[servers.http_explicit]
clients = ["openclaw"]
url = "https://api2.example.com/mcp"
transport = "http"

[servers.sse_explicit]
clients = ["openclaw"]
url = "https://sse.example.com/mcp"
transport = "sse"
"#;
    fs::write(paths.manifest_path(), manifest).unwrap();
    let vault = MemoryVault::new();

    let r1 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r1.has_conflicts());

    let written: JsonValue =
        serde_json::from_str(&fs::read_to_string(paths.openclaw_config_path()).unwrap()).unwrap();
    assert_eq!(
        written["mcp"]["servers"]["http_default"]["transport"],
        "streamable-http"
    );
    assert_eq!(
        written["mcp"]["servers"]["http_explicit"]["transport"],
        "streamable-http"
    );
    assert_eq!(
        written["mcp"]["servers"]["sse_explicit"]["transport"],
        "sse"
    );
    assert_eq!(
        written["mcp"]["servers"]["implicit_sse"]["transport"],
        "sse"
    );
    assert!(
        written["mcp"]["servers"]["explicit_stdio"]
            .get("transport")
            .is_none()
    );
    assert!(
        written["mcp"]["servers"]["explicit_stdio"]
            .get("args")
            .is_none()
    );

    let r2 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r2.has_conflicts());
    assert!(!r2.manifest_changed);
    assert!(r2.clients_changed.is_empty());

    fs::write(
        paths.openclaw_config_path(),
        r#"{"mcp": {"servers": {"bad_http": {"url": "https://x.example.com", "transport": "http"}}}}"#,
    )
    .unwrap();
    assert!(matches!(
        OpenClawAdapter.read(&paths),
        Err(SyncError::InvalidClientConfig { .. })
    ));

    fs::write(
        paths.openclaw_config_path(),
        r#"{"mcp": {"servers": {"bad_disabled": {"command": "npx", "disabled": true}}}}"#,
    )
    .unwrap();
    assert!(matches!(
        OpenClawAdapter.read(&paths),
        Err(SyncError::InvalidClientConfig { .. })
    ));
}

#[test]
fn openclaw_oauth_and_extensions_round_trip_cleanly() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(paths.openclaw_dir()).unwrap();
    fs::create_dir_all(paths.claude_dir()).unwrap();

    let manifest = r#"
[servers.enterprise]
clients = ["openclaw", "claude"]
url = "https://mcp.enterprise.example.com/v1"
transport = "http"
auth = "oauth"

[servers.enterprise.headers]
Authorization = "Bearer ${ENTERPRISE_TOKEN}"

[servers.enterprise.ext.openclaw]
connectionTimeoutMs = 10000
requestTimeoutMs = 45000
supportsParallelToolCalls = true

[servers.enterprise.ext.openclaw.oauth]
identity = "shared"
clientMetadataUrl = "https://mcp.enterprise.example.com/.well-known/oauth-client.json"
scope = "mcp:tools"

[servers.enterprise.ext.openclaw.toolFilter]
include = ["calendar_*", "reminders_*"]
exclude = ["delete_*"]
"#;
    fs::write(paths.manifest_path(), manifest).unwrap();
    let vault = MemoryVault::with_entries([("ENTERPRISE_TOKEN", "tok-ent-999")]);

    let r1 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r1.has_conflicts());

    let cfg: JsonValue =
        serde_json::from_str(&fs::read_to_string(paths.openclaw_config_path()).unwrap()).unwrap();
    let ent = &cfg["mcp"]["servers"]["enterprise"];
    assert_eq!(ent["url"], "https://mcp.enterprise.example.com/v1");
    assert_eq!(ent["transport"], "streamable-http");
    assert_eq!(ent["auth"], "oauth");
    assert_eq!(
        ent["headers"]["Authorization"],
        "Bearer ${ENTERPRISE_TOKEN}"
    );
    assert_eq!(ent["connectionTimeoutMs"], 10000);
    assert_eq!(ent["requestTimeoutMs"], 45000);
    assert_eq!(ent["supportsParallelToolCalls"], true);
    assert_eq!(
        ent["oauth"]["clientMetadataUrl"],
        "https://mcp.enterprise.example.com/.well-known/oauth-client.json"
    );

    let read_back = OpenClawAdapter.read(&paths).unwrap();
    let entry = &read_back["enterprise"];
    match &entry.transport {
        Transport::Remote {
            url,
            transport,
            auth,
            headers,
        } => {
            assert_eq!(url, "https://mcp.enterprise.example.com/v1");
            assert_eq!(*transport, Some(RemoteTransport::Http));
            assert_eq!(auth.as_deref(), Some("oauth"));
            assert_eq!(headers["Authorization"], "Bearer ${ENTERPRISE_TOKEN}");
        }
        _ => panic!("expected remote"),
    }

    let r2 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r2.has_conflicts());
    assert!(!r2.has_changes());

    let mut edited_cfg = cfg.clone();
    edited_cfg["mcp"]["servers"]["enterprise"]["oauth"]["clientMetadataUrl"] =
        serde_json::json!("https://mcp.enterprise.example.com/.well-known/oauth-v2.json");
    fs::write(
        paths.openclaw_config_path(),
        serde_json::to_string_pretty(&edited_cfg).unwrap() + "\n",
    )
    .unwrap();

    let r3 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r3.has_conflicts());
    assert!(r3.manifest_changed);
    let m3 = load_manifest(&paths.manifest_path()).unwrap();
    assert_eq!(
        m3.servers["enterprise"].ext[&ClientId::OpenClaw]["oauth"]["clientMetadataUrl"],
        "https://mcp.enterprise.example.com/.well-known/oauth-v2.json"
    );
}

#[test]
fn openclaw_json5_comments_trailing_commas_and_unquoted_keys_parsed_cleanly() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(paths.openclaw_dir()).unwrap();

    let json5_config = r#"{
  // OpenClaw configuration with JSON5 features
  meta: {
    lastTouchedVersion: '2026.12.0',
    /* multi-line block comment
       inside meta object */
    notes: "urls like https://example.com//not-a-comment/*still-string*/ stay intact",
  },
  gateway: {
    port: 18789,
  },
  mcp: {
    servers: {
      'json5-stdio': {
        command: 'uvx',
        args: [
          'mcp-server-git',
          '--repository',
          'C:/src/repo', // trailing comma in array
        ],
        cwd: 'C:/src/repo',
        connectionTimeoutMs: 15000,
      },
      json5_remote: {
        url: "https://mcp.example.com/stream",
        transport: "streamable-http",
        auth: "oauth",
        oauth: {
          clientMetadataUrl: "https://mcp.example.com/oauth/client.json",
        },
      }, // trailing comma in servers
    },
  },
}
"#;
    fs::write(paths.openclaw_config_path(), json5_config).unwrap();

    let entries = OpenClawAdapter.read(&paths).unwrap();
    assert_eq!(entries.len(), 2);

    fs::write(
        paths.manifest_path(),
        r#"
[servers.added_from_manifest]
clients = ["openclaw"]
command = "npx"
args = ["-y", "added-mcp"]
"#,
    )
    .unwrap();
    let vault = MemoryVault::new();
    let report = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!report.has_conflicts());

    let rewritten_raw = fs::read_to_string(paths.openclaw_config_path()).unwrap();
    assert!(rewritten_raw.ends_with('\n'));
    assert!(!rewritten_raw.contains('\r'));

    let strict_json: JsonValue = serde_json::from_str(&rewritten_raw).unwrap();
    assert_eq!(strict_json["meta"]["lastTouchedVersion"], "2026.12.0");
    assert_eq!(
        strict_json["meta"]["notes"],
        "urls like https://example.com//not-a-comment/*still-string*/ stay intact"
    );
    assert_eq!(strict_json["gateway"]["port"], 18789);
    assert!(
        strict_json["mcp"]["servers"]
            .get("added_from_manifest")
            .is_some()
    );
    assert!(strict_json["mcp"]["servers"].get("json5-stdio").is_some());
    assert!(strict_json["mcp"]["servers"].get("json5_remote").is_some());
}

#[test]
fn hermes_surgical_yaml_splice_preserves_surrounding_bytes_exactly() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(&paths.hermes_home).unwrap();

    let before_block = "\
# Top comment — MUST remain byte-for-byte identical!
model:
  default: gemini-2.5-pro
  temperature: 0.2 # inline comment

# Section heading right before mcp_servers
";
    let old_block = "\
mcp_servers:
  old_server:
    command: echo
    args: [\"old\"]
";
    let after_block = "\n# Trailing comment belonging to memory section!
memory:
  enabled: true
  # indented comment with  weird   spacing
  notes: \"keep: verbatim\"
";
    let orig_yaml = format!("{before_block}{old_block}{after_block}");
    fs::write(paths.hermes_config_path(), &orig_yaml).unwrap();

    let manifest = r#"
[servers.calendar]
clients = ["hermes"]
command = "uvx"
args = ["calendar-mcp"]
cwd = "C:/tools"

[servers.calendar.env]
CALDAV_BASE_URL = "https://caldav.example.com"
CALENDAR_APP_PASSWORD = "${CALENDAR_APP_PASSWORD}"

[servers.calendar.ext.hermes]
display_name = "Calendar"
impersonate = "claude"
timeout = 45
connect_timeout = 10
keepalive_interval = 30
trust = true
lazy = false
single_instance = true
spend_limit = 5.5
cost_unit = "usd"
custom_future_flag = "keep-me"

[servers.calendar.ext.hermes.tools]
include = ["calendar_*", "reminders_*"]
exclude = ["delete_*"]

[servers.calendar.ext.hermes.oauth]
client_id = "my-client"

[servers.calendar.ext.hermes.sampling]
enabled = true

[servers.calendar.ext.hermes.events]
notify = true

[servers.calendar.ext.hermes.tool_costs]
calendar_list = 0.01
"#;
    fs::write(paths.manifest_path(), manifest).unwrap();
    let vault = MemoryVault::with_entries([("CALENDAR_APP_PASSWORD", "app-pw-secret")]);

    let report = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!report.has_conflicts());

    let updated_yaml = fs::read_to_string(paths.hermes_config_path()).unwrap();
    assert!(
        updated_yaml.starts_with(before_block),
        "bytes before mcp_servers changed!\nGOT:\n{updated_yaml}"
    );
    assert!(
        updated_yaml.ends_with(after_block),
        "bytes after mcp_servers changed!\nGOT:\n{updated_yaml}"
    );
    assert!(updated_yaml.contains("${CALENDAR_APP_PASSWORD}"));
    assert!(!updated_yaml.contains("app-pw-secret"));

    let read_back = HermesAdapter.read(&paths).unwrap();
    let calendar = read_back.get("calendar").expect("calendar server present");
    assert_eq!(calendar.ext["display_name"], serde_json::json!("Calendar"));
    assert_eq!(calendar.ext["impersonate"], serde_json::json!("claude"));
    assert_eq!(calendar.ext["timeout"], serde_json::json!(45));
    assert_eq!(calendar.ext["connect_timeout"], serde_json::json!(10));
    assert_eq!(calendar.ext["keepalive_interval"], serde_json::json!(30));
    assert_eq!(calendar.ext["trust"], serde_json::json!(true));
    assert_eq!(calendar.ext["lazy"], serde_json::json!(false));
    assert_eq!(calendar.ext["single_instance"], serde_json::json!(true));
    assert_eq!(calendar.ext["spend_limit"], serde_json::json!(5.5));
    assert_eq!(calendar.ext["cost_unit"], serde_json::json!("usd"));
    assert_eq!(
        calendar.ext["custom_future_flag"],
        serde_json::json!("keep-me")
    );
    assert_eq!(
        calendar.ext["tools"],
        serde_json::json!({"include": ["calendar_*", "reminders_*"], "exclude": ["delete_*"]})
    );
    assert_eq!(
        calendar.ext["oauth"],
        serde_json::json!({"client_id": "my-client"})
    );
    assert_eq!(
        calendar.ext["sampling"],
        serde_json::json!({"enabled": true})
    );
    assert_eq!(calendar.ext["events"], serde_json::json!({"notify": true}));
    assert_eq!(
        calendar.ext["tool_costs"],
        serde_json::json!({"calendar_list": 0.01})
    );
}

#[test]
fn hermes_oauth_token_safe_filename_and_lifecycle() {
    assert_eq!(safe_token_filename("team-mail"), "team-mail");
    assert_eq!(safe_token_filename("  my.server/v1!  "), "my_server_v1");
    assert_eq!(safe_token_filename("..."), "default");
    let long = "a".repeat(200);
    assert_eq!(safe_token_filename(&long).len(), 128);

    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(paths.hermes_tokens_dir()).unwrap();
    fs::create_dir_all(paths.claude_dir()).unwrap();

    let tok_json = paths.hermes_tokens_dir().join("my_outlook.tokens.json");
    let tok_meta = paths.hermes_tokens_dir().join("my_outlook.client.json");
    let other_tok = paths.hermes_tokens_dir().join("other_srv.tokens.json");
    fs::write(&tok_json, "{}").unwrap();
    fs::write(&tok_meta, "{}").unwrap();
    fs::write(&other_tok, "{}").unwrap();

    let manifest = r#"
[servers."my.outlook"]
clients = ["hermes", "claude"]
url = "https://mcp.example.com/outlook"
auth = "oauth"
"#;
    fs::write(paths.manifest_path(), manifest).unwrap();
    let vault = MemoryVault::new();

    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(tok_json.exists());
    assert!(tok_meta.exists());

    let manifest_disabled = r#"
[servers."my.outlook"]
clients = ["hermes", "claude"]
enabled = false
url = "https://mcp.example.com/outlook-v2"
auth = "oauth"
"#;
    fs::write(paths.manifest_path(), manifest_disabled).unwrap();
    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(
        tok_json.exists(),
        "token must be preserved on update/disable"
    );
    assert!(
        tok_meta.exists(),
        "token must be preserved on update/disable"
    );

    let manifest_no_hermes = r#"
[servers."my.outlook"]
clients = ["claude"]
enabled = true
url = "https://mcp.example.com/outlook-v2"
auth = "oauth"
"#;
    fs::write(paths.manifest_path(), manifest_no_hermes).unwrap();
    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(
        !tok_json.exists(),
        "token must be cleaned when hermes removed"
    );
    assert!(
        !tok_meta.exists(),
        "token must be cleaned when hermes removed"
    );
    assert!(
        other_tok.exists(),
        "unrelated server token must remain untouched"
    );

    assert_eq!(cleanup_oauth_tokens(&paths, "missing", false).unwrap(), 0);
}

#[test]
fn hermes_yaml_splice_edge_cases_absent_inline_eof_and_crlf() {
    let no_block = "# header\nmodel: foo\n";
    let spliced = splice_mcp_servers_yaml(no_block, "mcp_servers:\n  a:\n    command: node\n");
    assert!(spliced.starts_with(no_block));
    assert!(spliced.ends_with("mcp_servers:\n  a:\n    command: node\n"));

    let crlf_before = "# top\r\nmodel: bar\r\n";
    let crlf_after = "\r\n# next\r\nmemory:\r\n  enabled: true\r\n";
    let crlf_doc = format!("{crlf_before}mcp_servers: {{}}\r\n{crlf_after}");
    let crlf_spliced =
        splice_mcp_servers_yaml(&crlf_doc, "mcp_servers:\n  x:\n    url: https://x\n");
    assert!(crlf_spliced.starts_with(crlf_before));
    assert!(crlf_spliced.ends_with(crlf_after));
    assert!(crlf_spliced.contains("mcp_servers:\r\n  x:\r\n    url: https://x\r\n"));

    let eof_doc = "model: baz\nmcp_servers: {}";
    let eof_spliced = splice_mcp_servers_yaml(eof_doc, "mcp_servers:\n  z:\n    command: uvx\n");
    assert_eq!(
        eof_spliced,
        "model: baz\nmcp_servers:\n  z:\n    command: uvx\n"
    );
}

#[test]
fn copilot_formats_and_disabled_mcp_servers_settings_preservation() {
    let tmp = TempDir::new().unwrap();
    let paths = setup_all_clients(&tmp);

    let orig_settings = serde_json::json!({
        "ahpEnvironment": "prod",
        "theme": "dark",
        "disabledMcpServers": ["unrelated-manual"]
    });
    fs::write(
        paths.copilot_settings_path(),
        serde_json::to_string_pretty(&orig_settings).unwrap(),
    )
    .unwrap();

    let manifest = r#"
[servers.local_tool]
clients = ["openclaw", "hermes", "copilot"]
command = "node"
args = ["server.js"]
cwd = "C:/work"

[servers.local_tool.env]
API_TOKEN = "${LOCAL_API_TOKEN}"
PLAIN_ENV = "hello"

[servers.local_tool.ext.copilot]
tools = ["read_file", "search"]
customKey = 123

[servers.remote_sse]
clients = ["copilot"]
url = "https://sse.example.com/events"
transport = "sse"

[servers.remote_sse.headers]
Authorization = "Bearer ${SSE_TOKEN}"
"#;
    fs::write(paths.manifest_path(), manifest).unwrap();
    let vault = MemoryVault::with_entries([
        ("LOCAL_API_TOKEN", "tok-local-123"),
        ("SSE_TOKEN", "tok-sse-456"),
    ]);

    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();

    let cfg: JsonValue =
        serde_json::from_str(&fs::read_to_string(paths.copilot_mcp_config_path()).unwrap())
            .unwrap();
    let local = &cfg["mcpServers"]["local_tool"];
    assert_eq!(local["type"], "local");
    assert_eq!(local["command"], "node");
    assert_eq!(local["args"], serde_json::json!(["server.js"]));
    assert_eq!(local["cwd"], "C:/work");
    assert_eq!(local["env"]["API_TOKEN"], "tok-local-123");
    assert_eq!(local["env"]["PLAIN_ENV"], "hello");
    assert_eq!(local["tools"], serde_json::json!(["read_file", "search"]));
    assert_eq!(local["customKey"], 123);

    let sse = &cfg["mcpServers"]["remote_sse"];
    assert_eq!(sse["type"], "sse");
    assert_eq!(sse["url"], "https://sse.example.com/events");
    assert_eq!(sse["headers"]["Authorization"], "Bearer tok-sse-456");
    assert_eq!(sse["tools"], serde_json::json!(["*"]));

    let updated_settings = serde_json::json!({
        "ahpEnvironment": "prod",
        "theme": "dark",
        "disabledMcpServers": ["unrelated-manual", "local_tool"]
    });
    fs::write(
        paths.copilot_settings_path(),
        serde_json::to_string_pretty(&updated_settings).unwrap(),
    )
    .unwrap();

    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();

    let manifest_after = load_manifest(&paths.manifest_path()).unwrap();
    let clients = &manifest_after.servers["local_tool"].clients;
    assert!(clients.contains(&ClientId::OpenClaw));
    assert!(clients.contains(&ClientId::Hermes));
    assert!(!clients.contains(&ClientId::Copilot));

    let cfg_after: JsonValue =
        serde_json::from_str(&fs::read_to_string(paths.copilot_mcp_config_path()).unwrap())
            .unwrap();
    assert!(cfg_after["mcpServers"].get("local_tool").is_none());
    assert!(cfg_after["mcpServers"].get("remote_sse").is_some());

    let settings_after: JsonValue =
        serde_json::from_str(&fs::read_to_string(paths.copilot_settings_path()).unwrap()).unwrap();
    assert_eq!(settings_after["ahpEnvironment"], "prod");
    assert_eq!(settings_after["theme"], "dark");
    assert_eq!(
        settings_after["disabledMcpServers"],
        serde_json::json!(["unrelated-manual"])
    );
}

#[test]
fn claude_merges_only_mcp_servers_preserving_all_unrelated_keys() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(&paths.home_dir).unwrap();

    let orig_claude = serde_json::json!({
        "numStartups": 42,
        "tipsHistory": {"foo": 3},
        "oauthAccount": {"emailAddress": "dev@example.com"},
        "projects": {"C:/src/example": {"allowedTools": ["Bash"]}}
    });
    fs::write(
        paths.claude_config_path(),
        serde_json::to_string_pretty(&orig_claude).unwrap(),
    )
    .unwrap();
    assert!(ClaudeAdapter.is_present(&paths));

    let manifest = r#"
[servers.docs]
clients = ["claude"]
url = "https://learn.microsoft.com/api/mcp"
"#;
    fs::write(paths.manifest_path(), manifest).unwrap();
    let vault = MemoryVault::new();

    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();

    let after: JsonValue =
        serde_json::from_str(&fs::read_to_string(paths.claude_config_path()).unwrap()).unwrap();
    assert_eq!(after["numStartups"], 42);
    assert_eq!(after["tipsHistory"]["foo"], 3);
    assert_eq!(after["oauthAccount"]["emailAddress"], "dev@example.com");
    assert_eq!(
        after["projects"]["C:/src/example"]["allowedTools"],
        serde_json::json!(["Bash"])
    );
    assert_eq!(after["mcpServers"]["docs"]["type"], "http");
    assert_eq!(
        after["mcpServers"]["docs"]["url"],
        "https://learn.microsoft.com/api/mcp"
    );
}

#[test]
fn agy_zero_byte_file_sse_skip_disabled_flag_and_key_preservation() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(paths.agy_config_dir()).unwrap();
    fs::write(paths.agy_config_path(), "").unwrap();

    assert!(AgyAdapter.is_present(&paths));
    assert!(AgyAdapter.read(&paths).unwrap().is_empty());

    fs::write(paths.agy_config_path(), "   \n\t  \n").unwrap();
    assert!(AgyAdapter.read(&paths).unwrap().is_empty());

    let manifest = r#"
[servers.http_srv]
clients = ["agy"]
enabled = false
url = "https://api.example.com/mcp"

[servers.http_srv.headers]
X-API-Key = "${AGY_KEY}"

[servers.http_srv.ext.agy]
autoApprove = ["read_doc"]

[servers.sse_only]
clients = ["agy"]
url = "https://sse.example.com/stream"
transport = "sse"
"#;
    fs::write(paths.manifest_path(), manifest).unwrap();
    let vault = MemoryVault::with_entries([("AGY_KEY", "agy-secret-key")]);

    let report = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!report.has_conflicts());
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("sse_only") && w.contains("SSE")),
        "expected SSE skip warning, got: {:?}",
        report.warnings
    );

    let cfg: JsonValue =
        serde_json::from_str(&fs::read_to_string(paths.agy_config_path()).unwrap()).unwrap();
    assert_eq!(
        cfg["mcpServers"]["http_srv"]["url"],
        "https://api.example.com/mcp"
    );
    assert_eq!(
        cfg["mcpServers"]["http_srv"]["headers"]["X-API-Key"],
        "agy-secret-key"
    );
    assert_eq!(cfg["mcpServers"]["http_srv"]["disabled"], true);
    assert_eq!(
        cfg["mcpServers"]["http_srv"]["autoApprove"],
        serde_json::json!(["read_doc"])
    );
    assert!(cfg["mcpServers"].get("sse_only").is_none());

    let report2 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!report2.has_conflicts());
    assert!(!report2.manifest_changed);
    let loaded = load_manifest(&paths.manifest_path()).unwrap();
    assert!(loaded.servers["sse_only"].clients.contains(&ClientId::Agy));
}

#[test]
fn codex_preserves_comments_and_unrelated_tables_with_http_headers() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(paths.codex_dir()).unwrap();

    let orig_codex = "\
# User's Codex configuration
model = \"o3\"

[profiles.dev]
# Keep this comment intact!
approval_policy = \"on-request\"
";
    fs::write(paths.codex_config_path(), orig_codex).unwrap();

    let manifest = r#"
[servers.gh]
clients = ["codex"]
url = "https://api.githubcopilot.com/mcp/"

[servers.gh.headers]
Authorization = "Bearer ${GH_PAT}"

[servers.gh.ext.codex]
startup_timeout_sec = 20
"#;
    fs::write(paths.manifest_path(), manifest).unwrap();
    let vault = MemoryVault::with_entries([("GH_PAT", "ghp_codextest123")]);

    reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();

    let after = fs::read_to_string(paths.codex_config_path()).unwrap();
    assert!(after.contains("# User's Codex configuration"));
    assert!(after.contains("model = \"o3\""));
    assert!(after.contains("[profiles.dev]"));
    assert!(after.contains("# Keep this comment intact!"));
    assert!(after.contains("approval_policy = \"on-request\""));
    assert!(after.contains("http_headers"));
    assert!(after.contains("Bearer ghp_codextest123"));
    assert!(after.contains("startup_timeout_sec = 20"));

    let entries = CodexAdapter.read(&paths).unwrap();
    assert_eq!(
        entries["gh"].ext["startup_timeout_sec"],
        serde_json::json!(20)
    );
    assert_eq!(entries["gh"].enabled, Some(true));
}

/// A broken TOML file that holds a literal token must not echo the token in the error
/// (toml_edit's own message quotes the offending line).
#[test]
fn codex_parse_error_does_not_echo_file_contents() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(paths.codex_dir()).unwrap();
    fs::write(
        paths.codex_config_path(),
        "[mcp_servers.gh.http_headers]\nAuthorization = \"Bearer ghp_fakeLeakCheck123\nx = 1\n",
    )
    .unwrap();

    let err = CodexAdapter.read(&paths).unwrap_err().to_string();
    assert!(err.contains("line 2"), "{err}");
    assert!(
        !err.contains("ghp_fakeLeakCheck123"),
        "error leaked file contents"
    );

    let err = reconcile(&paths, &MemoryVault::new(), &SyncOptions::default(), None)
        .unwrap_err()
        .to_string();
    assert!(
        !err.contains("ghp_fakeLeakCheck123"),
        "error leaked file contents"
    );
}

/// Every other TOML path (manifest load and save, settings) must also report a
/// position without echoing a token, including duplicate-key errors whose key or table
/// name is itself the token.
#[test]
fn toml_parse_errors_never_echo_tokens_on_any_path() {
    use mcp_sync::manifest::{parse_manifest_str, save_manifest};
    use mcp_sync::model::Manifest;
    use mcp_sync::settings::Settings;

    const TOKEN: &str = "ghp_fakeLeakCheck456";
    let bodies = [
        format!("[servers.gh.headers]\nAuthorization = \"Bearer {TOKEN}\nx = 1\n"),
        format!("[{TOKEN}]\n[{TOKEN}]\n"),
        format!("\"{TOKEN}\" = 1\n\"{TOKEN}\" = 2\n"),
        format!("x = {TOKEN}\n"),
        format!("[servers.a]\n{TOKEN}\n"),
    ];
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(&paths.data_dir).unwrap();

    for body in &bodies {
        let check = |what: &str, err: String| {
            assert!(err.contains("line "), "{what}: no position in {err}");
            assert!(!err.contains(TOKEN), "{what}: error leaked the token");
        };
        check(
            "parse_manifest_str",
            parse_manifest_str(body).unwrap_err().to_string(),
        );

        fs::write(paths.manifest_path(), body).unwrap();
        check(
            "load_manifest",
            load_manifest(&paths.manifest_path())
                .unwrap_err()
                .to_string(),
        );
        check(
            "save_manifest",
            save_manifest(&paths.manifest_path(), &Manifest::default(), None)
                .unwrap_err()
                .to_string(),
        );

        fs::write(paths.settings_path(), body).unwrap();
        check(
            "Settings::load",
            Settings::load(&paths.settings_path())
                .unwrap_err()
                .to_string(),
        );
    }
}

/// A Codex file that breaks between the read and the write of one pass must not echo
/// a token either: the write path parses the file again.
#[test]
fn codex_write_parse_error_does_not_echo_file_contents() {
    use mcp_sync::adapters::ClientWriteContext;
    use std::collections::{BTreeMap, BTreeSet};

    const TOKEN: &str = "ghp_fakeLeakCheck789";
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(paths.codex_dir()).unwrap();
    fs::write(
        paths.codex_config_path(),
        format!("[{TOKEN}]\na = 1\n[{TOKEN}]\nb = 2\n"),
    )
    .unwrap();

    let vault = MemoryVault::new();
    let servers = BTreeMap::new();
    let removed = BTreeSet::new();
    let ctx = ClientWriteContext {
        paths: &paths,
        vault: &vault,
        servers: &servers,
        removed_servers: &removed,
        dry_run: false,
    };
    let err = CodexAdapter.write(&ctx, None).unwrap_err().to_string();
    assert!(err.contains("line "), "{err}");
    assert!(!err.contains(TOKEN), "error leaked file contents");
}

#[test]
fn missing_client_directories_including_absent_hermes_stay_non_existent_until_created() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(paths.openclaw_dir()).unwrap();
    // Hermes, Copilot, Claude, Agy, Codex are ALL absent!
    assert!(!paths.hermes_home.exists());
    assert!(!HermesAdapter.is_present(&paths));

    let manifest = r#"
[servers.shared_srv]
clients = ["openclaw", "hermes", "copilot", "claude", "agy", "codex"]
command = "npx"
args = ["-y", "demo-mcp"]

[servers.shared_srv.env]
DEMO_TOKEN = "${DEMO_TOKEN}"
"#;
    fs::write(paths.manifest_path(), manifest).unwrap();
    let vault = MemoryVault::new();

    // `secret set` and `sync` when Hermes is absent MUST NOT create `hermes_home` or `hermes/.env`!
    secret_set_value(&paths, &vault, "DEMO_TOKEN", "tok-demo-123").unwrap();
    assert!(!paths.hermes_home.exists());
    assert!(!paths.hermes_env_path().exists());
    assert!(paths.openclaw_env_path().is_file());

    let mut list_out = Vec::new();
    secret_list(&paths, &vault, &mut list_out).unwrap();
    let list_str = String::from_utf8(list_out).unwrap();
    assert!(list_str.contains("openclaw .env: yes"));
    assert!(list_str.contains("hermes .env: n/a"));
    assert!(!paths.hermes_home.exists());

    // Pass 1: only OpenClaw present -> absent clients NOT treated as deletions!
    let r1 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r1.has_conflicts());
    assert!(r1.client_presence[&ClientId::OpenClaw]);
    assert!(!r1.client_presence[&ClientId::Hermes]);
    assert!(!r1.client_presence[&ClientId::Codex]);
    assert!(!paths.hermes_home.exists());
    assert!(!paths.codex_dir().exists());
    assert!(!paths.copilot_dir().exists());

    let m1 = load_manifest(&paths.manifest_path()).unwrap();
    assert_eq!(m1.servers["shared_srv"].clients.len(), 6);

    // Later: user installs Hermes, Codex, and Agy CLI -> materializes immediately!
    fs::create_dir_all(&paths.hermes_home).unwrap();
    fs::create_dir_all(paths.codex_dir()).unwrap();
    fs::create_dir_all(paths.agy_cli_dir()).unwrap();
    assert!(HermesAdapter.is_present(&paths));
    assert!(CodexAdapter.is_present(&paths));
    assert!(AgyAdapter.is_present(&paths));
    assert!(!CopilotAdapter.is_present(&paths));

    let r2 = reconcile(&paths, &vault, &SyncOptions::default(), None).unwrap();
    assert!(!r2.has_conflicts());
    assert!(r2.clients_changed.contains(&ClientId::Hermes));
    assert!(r2.clients_changed.contains(&ClientId::Codex));
    assert!(r2.clients_changed.contains(&ClientId::Agy));
    assert!(r2.env_changed.contains(&ClientId::Hermes));
    assert!(paths.hermes_config_path().is_file());
    assert!(paths.hermes_env_path().is_file());
    assert!(paths.codex_config_path().is_file());
    assert!(paths.agy_config_path().is_file());

    assert!(
        HermesAdapter
            .read(&paths)
            .unwrap()
            .contains_key("shared_srv")
    );
    assert!(
        CodexAdapter
            .read(&paths)
            .unwrap()
            .contains_key("shared_srv")
    );
    assert!(AgyAdapter.read(&paths).unwrap().contains_key("shared_srv"));

    // Symmetrically verify an absent `.openclaw` directory is never created when only Hermes exists!
    let tmp_he = TempDir::new().unwrap();
    let paths_he = SyncPaths::in_root(tmp_he.path());
    fs::create_dir_all(&paths_he.agents_dir).unwrap();
    fs::create_dir_all(&paths_he.hermes_home).unwrap();
    assert!(!paths_he.openclaw_dir().exists());
    assert!(!OpenClawAdapter.is_present(&paths_he));

    fs::write(paths_he.manifest_path(), manifest).unwrap();
    let vault_he = MemoryVault::new();
    secret_set_value(&paths_he, &vault_he, "DEMO_TOKEN", "tok-demo-456").unwrap();
    reconcile(&paths_he, &vault_he, &SyncOptions::default(), None).unwrap();
    assert!(!paths_he.openclaw_dir().exists());
    assert!(!paths_he.openclaw_env_path().exists());
    assert!(paths_he.hermes_env_path().is_file());
}
