use crate::adapters::all_adapters;
use crate::args::GlobalArgs;
use crate::daemon::{daemon_install, daemon_status, daemon_stop, daemon_uninstall};
use crate::error::{EXIT_CONFLICT, EXIT_ERROR, EXIT_OK, Result, SyncError};
use crate::manifest::load_manifest;
use crate::model::{ClientId, PeerId};
use crate::paths::SyncPaths;
use crate::platform::{Service, ServiceState, system_service};
use crate::reconcile::{SyncLock, SyncOptions, SyncReport, reconcile};
use crate::secrets::{
    collect_manifest_var_refs, collect_transport_vars, read_env_file, update_env_file,
    validate_var_name,
};
use crate::settings::Settings;
use crate::vault::{LazyVault, SecretStoreKind, SecretVault};
use crate::watch::{DEFAULT_DEBOUNCE_MS, run_daemon};
use clap::{Parser, Subcommand};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "mcp-sync",
    version,
    about = "Keep MCP servers and their secrets in sync across AI coding tools",
    long_about = "Keep MCP servers and their secrets in sync across AI coding tools.\n\n\
        Syncs manifest.toml with every installed client (OpenClaw, Hermes, \
        GitHub Copilot CLI, Claude Code, Antigravity, Codex CLI) in both directions. Secrets \
        are kept in the OS secret store. With no command, runs `sync`.",
    after_help = "Exit codes: 0 success, 1 error, 2 conflict (re-run with --prefer <PEER> to pick a side)."
)]
pub struct Cli {
    #[command(flatten)]
    pub args: GlobalArgs,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Sync the manifest, clients and secrets once (the default command)
    Sync {
        /// Show what would change without writing anything
        #[arg(long)]
        dry_run: bool,

        /// On conflict, take the version from this peer (`manifest` or a client name)
        #[arg(long, value_name = "PEER")]
        prefer: Option<PeerId>,
    },

    /// Show installed clients, pending changes and conflicts without writing anything
    Diff,

    /// Alias of `diff`
    Status,

    /// Watch config files and sync on change, in the foreground
    Watch {
        /// Milliseconds to wait for changes to settle before syncing
        #[arg(long, default_value_t = DEFAULT_DEBOUNCE_MS)]
        debounce_ms: u64,
    },

    /// Run the watcher as a background service that starts at login
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },

    /// Manage secrets in the OS secret store (or the opt-in secrets file)
    Secret {
        #[command(subcommand)]
        action: SecretAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum DaemonAction {
    /// Register the service with the OS service manager and start it now and at every login
    Install,
    /// Stop the service and remove it
    Uninstall,
    /// Show whether the service is installed and running, its command, and the log path
    Status,
    /// Start the installed service
    Start,
    /// Stop the service (it starts again at the next login)
    Stop,
}

#[derive(Debug, Subcommand)]
pub enum SecretAction {
    /// Store or replace a secret, read from a masked prompt or stdin
    Set {
        /// Secret variable name (`^[A-Z_][A-Z0-9_]*$`)
        var: String,
    },
    /// List the secrets the manifest uses and where each is stored
    List,
    /// Delete a secret from the secret store
    Rm {
        /// Secret variable name (`^[A-Z_][A-Z0-9_]*$`)
        var: String,
    },
    /// Show or change where secrets are kept
    ///
    /// `os` uses Windows Credential Manager, the macOS keychain or the Linux Secret
    /// Service. `file` keeps secrets as plain text in `secrets.json` in the data folder,
    /// readable only by you: use it only on machines without a secret store. Switching
    /// does not move existing secrets; run `secret set` again for each one.
    Store {
        /// `os` or `file`. Omit to show the current setting.
        kind: Option<SecretStoreKind>,
    },
}

/// CLI entrypoint returning the exact process exit code (`0` clean, `2` conflict, `1` error).
pub fn run_cli(cli: Cli) -> i32 {
    let paths = SyncPaths::from_os();
    let service = system_service();
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();

    let cmd = cli.command.unwrap_or(Command::Sync {
        dry_run: false,
        prefer: None,
    });

    // Opened on first use, so commands that don't touch secrets (`daemon ...`,
    // `secret store ...`) work even when the settings file is broken.
    let vault = LazyVault::new(|| cli.args.open_vault(&paths));
    let result = execute_command(
        cmd,
        &paths,
        &cli.args,
        &vault,
        service.as_ref(),
        &mut stdout,
        &mut stderr,
    );
    match result {
        Ok(code) => code,
        Err(err) => {
            let _ = writeln!(stderr, "error: {err}");
            EXIT_ERROR
        }
    }
}

pub fn execute_command(
    cmd: Command,
    paths: &SyncPaths,
    args: &GlobalArgs,
    vault: &dyn SecretVault,
    service: &dyn Service,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    match cmd {
        Command::Sync { dry_run, prefer } => {
            let report = reconcile(
                paths,
                vault,
                &SyncOptions {
                    dry_run,
                    prefer,
                    ..SyncOptions::default()
                },
                None,
            )?;
            print_sync_report(&report, out, err)?;
            Ok(exit_code(&report))
        }
        Command::Diff | Command::Status => {
            let report = reconcile(
                paths,
                vault,
                &SyncOptions {
                    dry_run: true,
                    prefer: None,
                    ..SyncOptions::default()
                },
                None,
            )?;
            print_status_report(paths, &report, out, err)?;
            Ok(exit_code(&report))
        }
        Command::Watch { debounce_ms } => {
            let _ = crate::logging::init(&paths.log_dir(), true);
            run_daemon(paths, vault, debounce_ms)?;
            Ok(EXIT_OK)
        }
        Command::Daemon { action } => {
            execute_daemon_action(action, paths, args, service, out)?;
            Ok(EXIT_OK)
        }
        Command::Secret { action } => match action {
            SecretAction::Set { var } => {
                validate_var_name(&var)?;
                let value = read_secret_from_stdin(&var)?;
                let report = secret_set_value(paths, vault, &var, &value)?;
                writeln!(out, "Stored secret '{var}' in vault.")?;
                for cid in &report.env_changed {
                    writeln!(out, "Updated {cid} .env for '{var}'.")?;
                }
                print_sync_report(&report, out, err)?;
                Ok(exit_code(&report))
            }
            SecretAction::List => {
                secret_list(paths, vault, out)?;
                Ok(EXIT_OK)
            }
            SecretAction::Rm { var } => {
                secret_rm(paths, vault, &var, out, err)?;
                Ok(EXIT_OK)
            }
            SecretAction::Store { kind } => {
                secret_store(paths, args, kind, out, err)?;
                Ok(EXIT_OK)
            }
        },
    }
}

fn execute_daemon_action(
    action: DaemonAction,
    paths: &SyncPaths,
    args: &GlobalArgs,
    service: &dyn Service,
    out: &mut dyn Write,
) -> Result<()> {
    match action {
        DaemonAction::Install => {
            let exe = std::env::current_exe()
                .map_err(|e| SyncError::Daemon(format!("cannot locate current executable: {e}")))?;
            let spec = daemon_install(service, args, &exe)?;
            writeln!(out, "Service:  {}", service.location())?;
            writeln!(out, "Command:  {}", spec.display_command())?;
            writeln!(out, "Started; it also starts at every login.")?;
        }
        DaemonAction::Uninstall => {
            if daemon_uninstall(paths, service)? {
                writeln!(
                    out,
                    "Stopped and removed the service ({}).",
                    service.location()
                )?;
            } else {
                writeln!(out, "The service was not installed.")?;
            }
        }
        DaemonAction::Start => {
            service.start()?;
            writeln!(out, "Service started.")?;
        }
        DaemonAction::Stop => {
            if daemon_stop(paths, service)? {
                writeln!(out, "Service stopped. It starts again at the next login.")?;
            } else {
                writeln!(out, "Service is not running.")?;
            }
        }
        DaemonAction::Status => {
            let st = daemon_status(paths, service)?;
            writeln!(out, "Service:   {}", st.location)?;
            match &st.service {
                ServiceState::NotInstalled => writeln!(out, "State:     not installed")?,
                ServiceState::Stopped => writeln!(out, "State:     stopped")?,
                ServiceState::Running { pid: Some(pid) } => {
                    writeln!(out, "State:     running (PID {pid})")?
                }
                ServiceState::Running { pid: None } => writeln!(out, "State:     running")?,
            }
            if let Some(cmd) = &st.command {
                writeln!(out, "Command:   {cmd}")?;
            }
            if st.watcher_running && !matches!(st.service, ServiceState::Running { .. }) {
                writeln!(
                    out,
                    "Note:      a watcher outside the service (`mcp-sync watch`) holds this data folder."
                )?;
            }
            writeln!(out, "Log file:  {}", st.log_path.display())?;
        }
    }
    Ok(())
}

/// Set a secret value in the vault, update `.env` for any present placeholder-secret client
/// (`openclaw`, `hermes`) referencing `${VAR}`, and run a sync pass to re-materialize affected clients.
pub fn secret_set_value(
    paths: &SyncPaths,
    vault: &dyn SecretVault,
    var: &str,
    value: &str,
) -> Result<SyncReport> {
    validate_var_name(var)?;
    if value.is_empty() {
        return Err(SyncError::EmptySecretValue);
    }

    // Hold the sync lock from the vault write through the sync below, so the daemon
    // can't run a pass in between with the old value.
    let _lock = SyncLock::acquire(paths)?;
    vault.set(var, value)?;

    // Write the `.env` files first: the sync below would otherwise see the old value
    // there as a competing edit of a secret it doesn't track yet.
    let manifest = load_manifest(&paths.manifest_path())?;
    let mut env_changed = BTreeSet::new();
    for (cid, env_path) in present_env_files(paths) {
        let used = manifest.servers.values().any(|spec| {
            spec.clients.contains(&cid) && collect_transport_vars(&spec.transport).contains(var)
        });
        let updates = BTreeMap::from([(var.to_string(), value.to_string())]);
        if used && update_env_file(&env_path, &updates, &BTreeSet::new(), None)? {
            env_changed.insert(cid);
        }
    }

    // Run a sync pass to re-materialize all affected literal-secret clients and update state digests.
    let mut report = reconcile(
        paths,
        vault,
        &SyncOptions {
            authoritative_vault: [var.to_string()].into(),
            lock_held: true,
            ..SyncOptions::default()
        },
        None,
    )?;
    report.env_changed.extend(env_changed);
    Ok(report)
}

/// List all `${VAR}` referenced in `manifest.toml` with vault + OpenClaw/Hermes `.env` presence.
/// Absent client directories are reported as `n/a` and are NEVER created or touched.
/// NEVER prints secret values.
pub fn secret_list(paths: &SyncPaths, vault: &dyn SecretVault, out: &mut dyn Write) -> Result<()> {
    let manifest = load_manifest(&paths.manifest_path())?;
    let refs = collect_manifest_var_refs(&manifest.servers);
    let envs: BTreeMap<ClientId, BTreeMap<String, String>> = present_env_files(paths)
        .into_iter()
        .map(|(cid, path)| Ok((cid, read_env_file(&path)?)))
        .collect::<Result<_>>()?;

    if refs.is_empty() {
        writeln!(out, "No ${{VAR}} secrets referenced in manifest.toml.")?;
        return Ok(());
    }

    for (var, servers) in refs {
        let in_vault = if vault.get(&var)?.is_some() {
            "yes"
        } else {
            "no"
        };
        let mut line = format!("{var}\tvault: {in_vault}");
        for cid in ClientId::placeholder_clients() {
            let state = match envs.get(&cid) {
                Some(env) if env.contains_key(&var) => "yes",
                Some(_) => "no",
                None => "n/a",
            };
            line.push_str(&format!("\t{cid} .env: {state}"));
        }
        writeln!(out, "{line}\tservers: {}", servers.join(", "))?;
    }
    Ok(())
}

/// Remove `<VAR>` from the vault, warning to `err` if still referenced by `manifest.toml`.
pub fn secret_rm(
    paths: &SyncPaths,
    vault: &dyn SecretVault,
    var: &str,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<()> {
    validate_var_name(var)?;
    // Hold the sync lock across the delete, so a running sync can't write the removed
    // value back from its cache.
    let _lock = SyncLock::acquire(paths)?;
    let manifest = load_manifest(&paths.manifest_path())?;
    let refs = collect_manifest_var_refs(&manifest.servers);

    if let Some(servers) = refs.get(var) {
        writeln!(
            err,
            "warning: '{var}' is still referenced in manifest.toml by: {}",
            servers.join(", ")
        )?;
    }

    if vault.delete(var)? {
        writeln!(out, "Removed secret '{var}' from vault.")?;
    } else {
        writeln!(out, "Secret '{var}' was not present in vault.")?;
    }
    Ok(())
}

/// Show or change the saved secret store setting.
pub fn secret_store(
    paths: &SyncPaths,
    args: &GlobalArgs,
    kind: Option<SecretStoreKind>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<()> {
    let settings_path = paths.settings_path();
    let Some(kind) = kind else {
        let saved = Settings::load(&settings_path)?.secret_store;
        writeln!(out, "Secret store: {saved}")?;
        if let Some(flag) = args.secret_store
            && flag != saved
        {
            writeln!(out, "This run overrides it with: {flag}")?;
        }
        if saved == SecretStoreKind::File {
            writeln!(out, "Secrets file: {}", paths.secrets_file_path().display())?;
        }
        return Ok(());
    };

    Settings::save_secret_store(&settings_path, kind)?;
    writeln!(out, "Secret store set to {kind}.")?;
    if kind == SecretStoreKind::File {
        writeln!(
            err,
            "warning: secrets will be stored as plain text in {}. Only your account can read \
             the file, but any program running as you can, and so can anyone with your disk or \
             backups.",
            paths.secrets_file_path().display()
        )?;
    }
    writeln!(
        out,
        "Existing secrets were not moved. Run `mcp-sync secret set <VAR>` for each one, \
         and restart the daemon if it is running."
    )?;
    Ok(())
}

/// `2` if the pass left conflicts, else `0`.
fn exit_code(report: &SyncReport) -> i32 {
    if report.has_conflicts() {
        EXIT_CONFLICT
    } else {
        EXIT_OK
    }
}

fn print_problems(report: &SyncReport, err: &mut dyn Write) -> Result<()> {
    for w in &report.warnings {
        writeln!(err, "warning: {w}")?;
    }
    for c in &report.conflicts {
        writeln!(err, "CONFLICT: {c}")?;
    }
    Ok(())
}

fn print_sync_report(report: &SyncReport, out: &mut dyn Write, err: &mut dyn Write) -> Result<()> {
    let prefix = if report.dry_run { "[dry-run] " } else { "" };
    print_problems(report, err)?;

    if !report.has_changes() {
        if !report.has_conflicts() {
            writeln!(out, "{prefix}Already in sync.")?;
        }
        return Ok(());
    }

    for act in &report.actions {
        writeln!(out, "{prefix}[{}] {}", act.peer, act.summary)?;
    }
    Ok(())
}

fn print_status_report(
    paths: &SyncPaths,
    report: &SyncReport,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<()> {
    writeln!(out, "Manifest: {}", paths.manifest_path().display())?;
    writeln!(out, "Clients:")?;
    for cid in ClientId::ALL {
        let present = report.client_presence.get(&cid).copied().unwrap_or(false);
        let status = if present { "present" } else { "absent" };
        writeln!(out, "  {:<8} {}", cid, status)?;
    }

    if !report.has_changes() && !report.has_conflicts() {
        writeln!(out, "Pending changes: none")?;
    } else {
        if !report.actions.is_empty() {
            writeln!(out, "Pending changes:")?;
            for act in &report.actions {
                writeln!(out, "  [{}] {}", act.peer, act.summary)?;
            }
        }
        if report.manifest_changed {
            writeln!(out, "  [manifest] manifest.toml would be updated")?;
        }
    }

    print_problems(report, err)
}

/// Read a secret value: from a masked prompt when stdin is a terminal, otherwise the
/// first line of stdin. Secret values are never accepted on the command line.
pub fn read_secret_from_stdin(var: &str) -> Result<String> {
    let value = if io::stdin().is_terminal() {
        let config = rpassword::ConfigBuilder::new()
            .password_feedback_mask('*')
            .build();
        rpassword::prompt_password_with_config(format!("Enter value for {var}: "), config)?
    } else {
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        line.trim().to_string()
    };
    if value.is_empty() {
        return Err(SyncError::EmptySecretValue);
    }
    Ok(value)
}

/// The installed placeholder-secret clients and their `.env` paths.
fn present_env_files(paths: &SyncPaths) -> Vec<(ClientId, PathBuf)> {
    all_adapters()
        .iter()
        .filter(|a| a.id().uses_placeholder_secrets() && a.is_present(paths))
        .filter_map(|a| Some((a.id(), paths.env_path(a.id())?)))
        .collect()
}
