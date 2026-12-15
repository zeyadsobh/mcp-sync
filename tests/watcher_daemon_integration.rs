use mcp_sync::adapters::{
    ClientAdapter, codex::CodexAdapter, copilot::CopilotAdapter, hermes::HermesAdapter,
    openclaw::OpenClawAdapter,
};
use mcp_sync::args::GlobalArgs;
use mcp_sync::cli::{
    Command as CliCommand, DaemonAction, SecretAction, execute_command, secret_set_value,
};
use mcp_sync::daemon::{
    daemon_install, daemon_status, daemon_stop, daemon_uninstall, resolve_daemon_launch,
};
use mcp_sync::error::SyncError;
use mcp_sync::fs_atomic::{WriteTracker, atomic_write};
use mcp_sync::paths::SyncPaths;
use mcp_sync::platform::{MemoryService, Service, ServiceState};
use mcp_sync::vault::{LazyVault, MemoryVault, SecretStoreKind};
use mcp_sync::watch::{
    DaemonLock, RETRY_AFTER_ERROR, RelevantChange, WatchFilter, run_daemon_with_retry,
};
use std::fs;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[test]
fn write_tracker_suppresses_self_writes_and_detects_external_edits() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("mcp-config.json");
    let mut tracker = WriteTracker::new();

    atomic_write(&file, b"{\"mcpServers\": {}}\n", false, Some(&mut tracker)).unwrap();
    assert!(tracker.is_self_write(&file));
    assert!(tracker.is_self_write(&file));

    fs::write(&file, b"{\"mcpServers\": {\"x\": {}}}\n").unwrap();
    assert!(!tracker.is_self_write(&file));
    assert!(!tracker.is_self_write(&file));
}

#[test]
fn watch_filter_matches_only_target_configs_and_client_dirs_for_all_six_clients() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    let filter = WatchFilter::from_paths(&paths);

    assert_eq!(
        filter.classify(&paths.manifest_path()),
        Some(RelevantChange::ConfigFile)
    );
    assert_eq!(
        filter.classify(&paths.openclaw_config_path()),
        Some(RelevantChange::ConfigFile)
    );
    assert_eq!(
        filter.classify(&paths.openclaw_env_path()),
        Some(RelevantChange::ConfigFile)
    );
    assert_eq!(
        filter.classify(&paths.hermes_config_path()),
        Some(RelevantChange::ConfigFile)
    );
    assert_eq!(
        filter.classify(&paths.hermes_env_path()),
        Some(RelevantChange::ConfigFile)
    );
    assert_eq!(
        filter.classify(&paths.claude_config_path()),
        Some(RelevantChange::ConfigFile)
    );
    assert_eq!(
        filter.classify(&paths.copilot_mcp_config_path()),
        Some(RelevantChange::ConfigFile)
    );
    assert_eq!(
        filter.classify(&paths.copilot_settings_path()),
        Some(RelevantChange::ConfigFile)
    );
    assert_eq!(
        filter.classify(&paths.agy_config_path()),
        Some(RelevantChange::ConfigFile)
    );
    assert_eq!(
        filter.classify(&paths.codex_config_path()),
        Some(RelevantChange::ConfigFile)
    );
    assert_eq!(
        filter.classify(paths.openclaw_dir()),
        Some(RelevantChange::ClientDir)
    );
    assert_eq!(
        filter.classify(paths.hermes_dir()),
        Some(RelevantChange::ClientDir)
    );
    assert_eq!(
        filter.classify(&paths.codex_dir()),
        Some(RelevantChange::ClientDir)
    );

    // Must ignore state ledger, OpenClaw backups/SQLite journals/subdirs, Hermes tokens, temp files, and unrelated user files!
    assert_eq!(filter.classify(&paths.state_path()), None);
    assert_eq!(
        filter.classify(&paths.openclaw_dir().join("openclaw.json.bak")),
        None
    );
    assert_eq!(
        filter.classify(&paths.openclaw_dir().join("openclaw.json.bak.1")),
        None
    );
    assert_eq!(
        filter.classify(&paths.openclaw_dir().join("openclaw.json.last-good")),
        None
    );
    assert_eq!(
        filter.classify(&paths.openclaw_dir().join(".openclaw.json.mcp-sync.1.0.tmp")),
        None
    );
    assert_eq!(
        filter.classify(&paths.openclaw_dir().join("openclaw.sqlite")),
        None
    );
    assert_eq!(
        filter.classify(&paths.openclaw_dir().join("openclaw.sqlite-wal")),
        None
    );
    assert_eq!(
        filter.classify(&paths.openclaw_dir().join("openclaw.sqlite-shm")),
        None
    );
    assert_eq!(filter.classify(&paths.openclaw_dir().join("agents")), None);
    assert_eq!(filter.classify(&paths.hermes_tokens_dir()), None);
    assert_eq!(filter.classify(&paths.home_dir.join("unrelated.txt")), None);
    assert_eq!(
        filter.classify(&paths.agents_dir.join(".manifest.toml.mcp-sync.1.0.tmp")),
        None
    );
}

#[test]
fn daemon_singleton_lock_blocks_second_instance() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());

    let lock1 = DaemonLock::acquire(&paths).unwrap();

    let err = DaemonLock::acquire(&paths)
        .err()
        .expect("second lock must fail");
    assert!(matches!(err, SyncError::AlreadyRunning(_)));

    drop(lock1);

    let _lock2 = DaemonLock::acquire(&paths).unwrap();
}

/// A vault that fails until `available` is set, like a keychain locked at login.
struct LockedUntil {
    inner: MemoryVault,
    available: Arc<AtomicBool>,
}

impl mcp_sync::vault::SecretVault for LockedUntil {
    fn store_id(&self) -> String {
        self.inner.store_id()
    }
    fn get(&self, var: &str) -> mcp_sync::error::Result<Option<String>> {
        if !self.available.load(Ordering::SeqCst) {
            return Err(SyncError::Daemon("vault locked (test)".into()));
        }
        self.inner.get(var)
    }
    fn set(&self, var: &str, value: &str) -> mcp_sync::error::Result<()> {
        self.inner.set(var, value)
    }
    fn delete(&self, var: &str) -> mcp_sync::error::Result<bool> {
        self.inner.delete(var)
    }
}

/// After a failed sync the watcher retries on its own, with no file event: unlocking a
/// keychain doesn't touch any file it watches.
#[test]
fn watcher_retries_a_failed_sync_without_file_events() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(paths.claude_dir()).unwrap();
    fs::write(
        paths.manifest_path(),
        "[servers.gh]\nclients = [\"claude\"]\nurl = \"https://example.com/mcp\"\n\n[servers.gh.headers]\nAuthorization = \"Bearer ${GH_TOKEN}\"\n",
    )
    .unwrap();

    let available = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let handle = {
        let (paths, available, stop) = (paths.clone(), Arc::clone(&available), Arc::clone(&stop));
        thread::spawn(move || {
            let vault = LockedUntil {
                inner: MemoryVault::with_entries([("GH_TOKEN", "fake-token")]),
                available,
            };
            run_daemon_with_retry(&paths, &vault, 50, stop, Duration::from_millis(300))
        })
    };

    // The first sync fails: nothing written.
    thread::sleep(Duration::from_millis(200));
    assert!(!paths.claude_config_path().exists());

    available.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !paths.claude_config_path().exists() {
        thread::sleep(Duration::from_millis(50));
    }
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap().unwrap();
    let claude = fs::read_to_string(paths.claude_config_path()).unwrap_or_default();
    assert!(claude.contains("Bearer fake-token"), "retry never synced");
}

#[test]
fn watcher_end_to_end_syncs_edits_and_newly_created_openclaw_hermes_and_codex_dirs() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(paths.copilot_dir()).unwrap();
    // OpenClaw, Hermes, and Codex dirs intentionally do NOT exist at watcher startup!

    fs::write(
        paths.manifest_path(),
        r#"
[servers.watch_demo]
clients = ["openclaw", "hermes", "copilot", "codex"]
command = "node"
args = ["v1.js"]
"#,
    )
    .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let paths_clone = paths.clone();

    let handle = thread::spawn(move || {
        let vault = MemoryVault::new();
        run_daemon_with_retry(&paths_clone, &vault, 150, stop_clone, RETRY_AFTER_ERROR)
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline
        && (!mcp_sync::watch::is_watch_lock_held(&paths.watch_lock_path())
            || !paths.copilot_mcp_config_path().exists())
    {
        thread::sleep(Duration::from_millis(50));
    }
    assert!(mcp_sync::watch::is_watch_lock_held(
        &paths.watch_lock_path()
    ));
    assert!(!paths.openclaw_dir().exists());
    assert!(!paths.hermes_home.exists());
    assert!(
        CopilotAdapter
            .read(&paths)
            .unwrap()
            .contains_key("watch_demo")
    );

    // 1. Externally edit manifest.toml -> watcher debounces and updates Copilot while leaving absent dirs untouched!
    fs::write(
        paths.manifest_path(),
        r#"
[servers.watch_demo]
clients = ["openclaw", "hermes", "copilot", "codex"]
command = "node"
args = ["v2.js"]
"#,
    )
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut updated = false;
    while Instant::now() < deadline {
        if let Ok(entries) = CopilotAdapter.read(&paths)
            && let Some(e) = entries.get("watch_demo")
            && matches!(&e.transport, mcp_sync::model::Transport::Stdio { args, .. } if args == &["v2.js"])
        {
            updated = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(updated, "watcher should propagate manifest edit to copilot");
    assert!(!paths.openclaw_dir().exists());
    assert!(!paths.hermes_home.exists());

    // 2. Dynamically create `.openclaw`, `hermes`, and `.codex` dirs while watcher is running -> materializes all 3!
    fs::create_dir_all(paths.openclaw_dir()).unwrap();
    fs::write(paths.openclaw_dir().join("openclaw.json.bak"), "{}").unwrap();
    fs::write(paths.openclaw_dir().join("openclaw.sqlite-wal"), b"wal").unwrap();
    fs::create_dir_all(&paths.hermes_home).unwrap();
    fs::create_dir_all(paths.codex_dir()).unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut materialized = false;
    while Instant::now() < deadline {
        if paths.codex_config_path().is_file()
            && paths.openclaw_config_path().is_file()
            && paths.hermes_config_path().is_file()
            && let Ok(codex_entries) = CodexAdapter.read(&paths)
            && let Ok(oc_entries) = OpenClawAdapter.read(&paths)
            && let Ok(he_entries) = HermesAdapter.read(&paths)
            && codex_entries.contains_key("watch_demo")
            && oc_entries.contains_key("watch_demo")
            && he_entries.contains_key("watch_demo")
        {
            materialized = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        materialized,
        "watcher should dynamically detect new .openclaw, hermes, and .codex dirs and materialize configs"
    );

    stop.store(true, Ordering::Relaxed);
    handle.join().unwrap().unwrap();
    assert!(!mcp_sync::watch::is_watch_lock_held(
        &paths.watch_lock_path()
    ));
}

#[test]
fn daemon_service_resolution_and_lifecycle_mocked() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    #[cfg(windows)]
    let (cli_name, daemon_name) = ("mcp-sync.exe", "mcp-sync-daemon.exe");
    #[cfg(not(windows))]
    let (cli_name, daemon_name) = ("mcp-sync", "mcp-sync-daemon");

    let fake_cli = bin_dir.join(cli_name);
    fs::write(&fake_cli, b"").unwrap();

    let defaults = GlobalArgs::default();
    let spec_fallback = resolve_daemon_launch(&fake_cli, &defaults).unwrap();
    assert_eq!(spec_fallback.program, fake_cli);
    assert_eq!(spec_fallback.args, ["watch"]);

    let fake_daemon = bin_dir.join(daemon_name);
    fs::write(&fake_daemon, b"").unwrap();
    let spec_daemon = resolve_daemon_launch(&fake_cli, &defaults).unwrap();
    assert_eq!(spec_daemon.program, fake_daemon);
    assert!(spec_daemon.args.is_empty());

    // A one-run --secret-store is passed on to the service.
    let with_store = GlobalArgs {
        secret_store: Some(SecretStoreKind::File),
    };
    let spec_store = resolve_daemon_launch(&fake_cli, &with_store).unwrap();
    assert_eq!(spec_store.args, ["--secret-store", "file"]);

    let svc = MemoryService::new();
    assert!(svc.start().is_err(), "start needs an installed service");
    let installed = daemon_install(&svc, &defaults, &fake_cli).unwrap();
    assert_eq!(svc.spec(), Some(installed.clone()));

    let st = daemon_status(&paths, &svc).unwrap();
    assert_eq!(st.command, Some(installed.display_command()));
    assert_eq!(st.service, ServiceState::Running { pid: None });
    assert!(!st.watcher_running);
    assert_eq!(
        st.log_path,
        mcp_sync::logging::current_log_file(&paths.log_dir())
    );

    assert!(daemon_stop(&paths, &svc).unwrap(), "was running");
    assert!(!daemon_stop(&paths, &svc).unwrap(), "already stopped");
    assert_eq!(svc.state().unwrap(), ServiceState::Stopped);

    assert!(daemon_uninstall(&paths, &svc).unwrap());
    assert!(!daemon_uninstall(&paths, &svc).unwrap());
    assert_eq!(svc.command().unwrap(), None);
}

/// The binaries can't be pointed at a temp folder, so `--help` is the only thing the
/// tests run them for.
#[test]
fn binaries_print_help() {
    for (bin, expected) in [
        (
            env!("CARGO_BIN_EXE_mcp-sync"),
            &["sync", "diff", "watch", "daemon", "secret"][..],
        ),
        (
            env!("CARGO_BIN_EXE_mcp-sync-daemon"),
            &["--debounce-ms"][..],
        ),
    ] {
        let out = Command::new(bin).arg("--help").output().unwrap();
        assert!(out.status.success());
        let help = String::from_utf8_lossy(&out.stdout);
        for word in expected.iter().chain(&["--secret-store"]) {
            assert!(help.contains(word), "{bin} --help lacks {word}: {help}");
        }
    }
}

/// `secret store file` is saved and then picked by every later command, including the
/// daemon's: the opened store is the secrets file.
#[test]
fn saved_file_store_is_used_by_later_commands() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.agents_dir).unwrap();
    fs::create_dir_all(paths.codex_dir()).unwrap();
    fs::write(
        paths.manifest_path(),
        "[servers.demo]\nclients = [\"codex\"]\ncommand = \"node\"\n\n[servers.demo.env]\nDEMO_TOKEN = \"${DEMO_TOKEN}\"\n",
    )
    .unwrap();

    let args = GlobalArgs::default();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let store = CliCommand::Secret {
        action: SecretAction::Store {
            kind: Some(SecretStoreKind::File),
        },
    };
    let code = execute_command(
        store,
        &paths,
        &args,
        &MemoryVault::new(),
        &MemoryService::new(),
        &mut out,
        &mut err,
    )
    .unwrap();
    assert_eq!(code, 0);
    assert!(String::from_utf8_lossy(&err).contains("plain text"));

    let vault = args.open_vault(&paths).unwrap();
    assert!(
        vault.store_id().starts_with("file:"),
        "{}",
        vault.store_id()
    );
    secret_set_value(&paths, vault.as_ref(), "DEMO_TOKEN", "fake-demo-value").unwrap();
    let secrets = fs::read_to_string(paths.secrets_file_path()).unwrap();
    assert!(secrets.contains("fake-demo-value"));
    let codex = fs::read_to_string(paths.codex_config_path()).unwrap();
    assert!(codex.contains("fake-demo-value"));
}

/// A broken `config.toml` must not block the commands used to fix it: the CLI opens
/// the secret store lazily, so `daemon stop` and `secret store` never read it.
#[test]
fn broken_settings_do_not_block_repair_commands() {
    let tmp = TempDir::new().unwrap();
    let paths = SyncPaths::in_root(tmp.path());
    fs::create_dir_all(&paths.data_dir).unwrap();
    fs::write(paths.settings_path(), "secret_store = \"plain\"\n").unwrap();

    let args = GlobalArgs::default();
    let vault = LazyVault::new(|| args.open_vault(&paths));
    let service = MemoryService::new();
    let run = |cmd| {
        execute_command(
            cmd,
            &paths,
            &args,
            &vault,
            &service,
            &mut Vec::new(),
            &mut Vec::new(),
        )
    };

    run(CliCommand::Daemon {
        action: DaemonAction::Stop,
    })
    .unwrap();
    run(CliCommand::Secret {
        action: SecretAction::Store {
            kind: Some(SecretStoreKind::File),
        },
    })
    .unwrap();
    let fixed = fs::read_to_string(paths.settings_path()).unwrap();
    assert!(fixed.contains("secret_store = \"file\""), "{fixed}");
}
