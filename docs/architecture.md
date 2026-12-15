# Architecture

This document is for people working on the code. For how to use mcp-sync, see the [README](../README.md).

## Layout

The crate is one library (`src/lib.rs`) with two small binaries on top. The library is not a stable API: it exists for the binaries and the integration tests, and most modules are `#[doc(hidden)]`. The in-memory test doubles are `#[doc(hidden)]`.

- `mcp-sync` (`src/main.rs`) is the CLI. It parses arguments with clap and calls `cli::run_cli`.
- `mcp-sync-daemon` (`src/bin/mcp_sync_daemon.rs`) is built with `windows_subsystem = "windows"` on Windows so it has no console window. It calls the same `watch::run_daemon` loop as `mcp-sync watch`. Fatal errors go to the log file because there is nowhere else to show them.

Modules, roughly in dependency order:

| Module | Responsibility |
|---|---|
| `platform` | Everything that differs between operating systems: default folders, the OS service manager, the stop signal and file primitives. One implementation per OS (see below). |
| `paths` | Works out every file and directory path from the OS defaults in `platform` (`SyncPaths::from_os`). `SyncPaths::in_root` builds an isolated layout for tests. |
| `model` | Core types: `ClientId`, `PeerId`, `Transport`, `ServerSpec`, `Manifest`, and the fingerprint functions the reconciler compares. |
| `manifest` | Parses and validates `manifest.toml` and writes it back with `toml_edit` so comments survive. |
| `toml_util` | `toml_edit` helpers shared by `manifest` and the Codex adapter: update a table of `[<key>.<name>]` tables in place, set keys, convert values to and from JSON. |
| `state` | The `.mcp-sync-state.json` ledger (see below). |
| `secrets` | Decides what is a secret, extracts and resolves `${VAR}` placeholders, mints variable names, and edits `.env` files line by line. |
| `vault` | The `SecretVault` trait and its implementations: `OsSecretStore` (the OS secret store through `keyring-core` and one store crate per OS), `FileSecretStore` (the opt-in plain-text file), `MemoryVault` for tests, and `DryRunVault`, an overlay that never writes through. |
| `settings` | mcp-sync's own `config.toml` in the data folder. Today it only holds `secret_store`. |
| `fs_atomic` | Atomic writes, owner-only permissions (a DACL on Windows, mode `0600` on Unix), and `WriteTracker`, which lets the watcher recognise its own writes. |
| `adapters` | One `ClientAdapter` per client that reads and writes that client's config format. `adapters/json.rs` has the JSON code the four JSON clients share. |
| `reconcile` | The sync engine. `mod.rs` runs a pass as step functions: read a `Snapshot`, normalize literal secrets, decide secrets then servers into a `Resolution`, then write the vault, `.env` files, manifest, clients and ledger. `normalize`, `secret`, `server` and `ledger` hold the per-step logic. |
| `watch`, `logging` | The file watcher loop, and log setup on `tracing`: a daily rolling file plus stderr. |
| `args` | `GlobalArgs`, the flags both binaries take: just `--secret-store` (`MCP_SYNC_SECRET_STORE`). `open_vault` opens the chosen secret store. |
| `daemon` | `daemon install`/`uninstall`/`start`/`stop`/`status`: works out the service command and asks the OS service manager. OS details come from `platform`. |
| `cli` | Subcommands and their output. |

## The sync model

A sync involves several peers: the manifest plus every client that is installed. A client counts as installed if its directory exists. mcp-sync never creates a client directory, and a missing client is not treated as a client that deleted all its servers.

The state ledger remembers what each peer looked like after the last successful sync. Comparing each peer's current state with the ledger tells us who changed what, which is the "three-way" part.

### Fingerprints are per client

Clients can't all store the same things. Copilot and Claude have no per-server disable flag. Agy and Codex don't record the remote transport. Only OpenClaw and Hermes keep `auth = "oauth"`. Comparing raw entries would therefore turn every unsupported field into a phantom edit.

To avoid that, the ledger stores, per server and per client, a fingerprint of only the fields that client can represent, plus that client's `ext` block and a flag for whether the server is expected to appear in that client at all. A server that is disabled on Copilot, or an SSE server on Agy (which can't do SSE), is expected to be absent. Its absence is therefore not read as a deletion.

When a client edit is merged back into the manifest, fields that client can't represent are kept from the manifest.

### Rules

1. First run (no ledger): servers already in the manifest win. Servers that exist only in a client are added to the manifest with `clients = ["<that client>"]`.
2. A server added in a client is added to the manifest for that client. If a manifest entry with that name already exists, the client is appended to its list. That merge is clean if the definitions match and is a conflict otherwise.
3. A server removed from a client (or added to Copilot's `disabledMcpServers`) takes that client off the server's list. When the list is empty, the server is deleted, Hermes OAuth tokens for it are removed, and vault secrets that no remaining server uses are deleted.
4. An edit in a client updates the manifest and every other client that has the server. Each client keeps its own `ext` block. An edit to only a client's `ext` block stays with that client.
5. Edits and deletions in the manifest are pushed to every client on the server's list.
6. If two peers change the same server incompatibly, that server is a conflict. Its entry is left untouched in every peer, its ledger entry keeps the old values, and other servers still sync. The command exits with `2`. `--prefer <peer>` picks a winner.

## Platform layer

`src/platform/mod.rs` is the only place the rest of the crate asks about the OS. It picks one implementation with `use unix as sys` or `use windows as sys`, so each public function has a single body:

| File | Covers |
|---|---|
| `windows/mod.rs`, `windows/acl.rs` | A Task Scheduler task registered from XML with `schtasks` (logon trigger, `LeastPrivilege`, `IgnoreNew`, restart on failure), an owner-only stop pipe, the console handler, `MoveFileExW`, and owner-only DACLs. Handles are closed by an `OwnedHandle` guard. |
| `unix.rs` | `SIGTERM`/`SIGINT`/`SIGHUP` through `signal-hook`, `rename(2)` and mode `0600`. |
| `linux.rs` | A systemd user unit in `$XDG_CONFIG_HOME/systemd/user/mcp-sync.service` with `Restart=on-failure`, driven by `systemctl --user` (`enable`, `start`, `stop`, `disable --now`, `show`). |
| `macos.rs` | A LaunchAgent `~/Library/LaunchAgents/dev.mcp-sync.daemon.plist` with `RunAtLoad` and `KeepAlive` on an unsuccessful exit, driven by `launchctl` (`bootstrap`, `kickstart`, `bootout`, `print`). |

Default folders come from the `dirs` crate. Hermes lives in `%LOCALAPPDATA%\hermes` on Windows and `~/.hermes` elsewhere, which is where Hermes itself puts it.

The `Service` trait has a real implementation per OS and `MemoryService` for tests. The OS service manager owns the watcher process: it starts it at login, keeps one copy, restarts it after a crash and stops it. mcp-sync never spawns, tracks or kills the background process itself, so there is no PID file. The implementations skip `schtasks`/`systemctl`/`launchctl` in tests, so the task XML, unit and plist rendering and the status parsing are tested without touching the user's session.

## Clients

| Client | Installed if this exists | Files | Notes |
|---|---|---|---|
| `openclaw` | `~/.openclaw` | `openclaw.json`, `.env` | Reads JSON5 and writes JSON. Only `mcp.servers` is changed. Key order elsewhere is kept, and `servers` (or `mcp`) is removed when it becomes empty. HTTP remotes are written as `"transport": "streamable-http"`, and a bare `url` reads as SSE. Placeholders only. |
| `hermes` | `%LOCALAPPDATA%\hermes` (Windows) or `~/.hermes` | `config.yaml`, `.env`, `mcp-tokens/` | The top-level `mcp_servers:` block is replaced by byte offset, so the rest of the file is unchanged byte for byte. Placeholders only. Token files are removed when a server is removed. |
| `copilot` | `~/.copilot` | `mcp-config.json`, `settings.json` | `type` is `local`, `http` or `sse`. `tools` defaults to `["*"]`, which `ext.copilot.tools` can override. Removed servers are also cleared from `disabledMcpServers`. |
| `claude` | `~/.claude` or `~/.claude.json` | `.claude.json` | Only the top-level `mcpServers` key is changed. `type` is `stdio`, `http` or `sse`. |
| `agy` | `~/.gemini/config` or `~/.gemini/antigravity-cli` | `~/.gemini/config/mcp_config.json` | An empty file is treated as `{"mcpServers": {}}`. SSE servers are skipped with a warning. Has a `disabled` flag. |
| `codex` | `~/.codex` | `config.toml` | Edited with `toml_edit` under `[mcp_servers.<name>]`, so comments and other tables are kept. Remote headers go in `http_headers`. |

Every client except OpenClaw and Hermes needs literal secret values, so their files get owner-only permissions.

## Secrets

An env var or header counts as a secret if its name looks sensitive (contains `PASSWORD`, `SECRET`, `TOKEN`, `API_KEY` and so on, or is a header like `Authorization` or `Cookie`), or if its value looks like a known credential (`ghp_`, `github_pat_`, `sk-`, `xoxb-`, `AIza`, `AKIA`, a literal `Bearer`/`Basic` value, a PEM key). Ordinary settings such as `CALDAV_BASE_URL` or `AZURE_TENANT_ID` stay as plain values.

When a literal-secret client contains a value where the manifest has a placeholder, the value is mapped back onto that placeholder, prefix included (`Bearer ${VAR}`). This is how a token rotated in Claude reaches the vault. A new secret with no matching placeholder gets a generated name, `MCP_<SERVER>_<KEY>`.

Each secret can be present in up to four places: the vault, OpenClaw's `.env`, Hermes' `.env`, and the literal-secret clients. The ledger stores a salted hash of the value each place had at the last sync. A value that changed in only one place is copied to the others. Different new values in two places is a conflict.

### Secret stores

`OsSecretStore` builds entries directly from the platform's `keyring-core` store (`windows-native-keyring-store`, `apple-native-keyring-store` with the `keychain` feature, or `zbus-secret-service-keyring-store`). It never sets keyring-core's global default store, and it has no mock fallback. The platform store is opened on first use. Only a successful open is cached, so a daemon that started before the keyring was unlocked recovers on a later sync. If opening fails, the call returns `SecretStoreUnavailable` with an OS-specific hint, so a missing Secret Service is an error and not a silent loss of secrets.

keyring-core errors are only ever formatted with `Display`. Their `Debug` output for `BadEncoding` and `BadDataFormat` contains the raw secret bytes.

`FileSecretStore` keeps `{"secrets": {VAR: value}}` in `secrets.json` and writes it through `atomic_write` with `owner_only_dacl = true` (on Unix the temp file is created `0600`, not chmod-ed afterwards). Each `set`/`delete` holds an exclusive lock on `secrets.json.lock` across read-modify-write, so the CLI and daemon can't lose each other's updates. Parse errors report only line and column, never serde's message, which can quote values. It is only used when `secret_store = "file"` is set in `config.toml`, or for one run with `--secret-store file` / `MCP_SYNC_SECRET_STORE`. The CLI and the daemon both resolve the store the same way, through `GlobalArgs::open_vault`; `daemon start` forwards an explicit `--secret-store`.

The CLI wraps the store in a `LazyVault` that only opens it on first use, so commands that don't need secrets (`daemon ...`, `secret store ...`) still run when `config.toml` is broken. `secret store` replaces a `config.toml` it can't parse.

The ledger records which store its vault hashes came from (`vault_store`, from `SecretVault::store_id`). After a switch, a vault value that differs from copies that still match the baseline is a conflict, resolved with `secret set` or `--prefer <peer>`. The ledger keeps the old store id until no secret conflicts remain, so a stale value is never accepted by a later plain sync.

### The state ledger

`.mcp-sync-state.json` sits next to the manifest. It contains:

- a random 32-byte salt for hashing secrets;
- for each server, its client list, enabled flag, manifest fingerprints, per-client fingerprints, and the `${VAR}` template for each secret field (templates only, never values);
- salted hashes of each secret's value in the vault and in each `.env` file;
- the set of variables mcp-sync manages in each `.env` file, so it can remove its own entries later and leave yours alone.

## Writing files

`fs_atomic::atomic_write` writes to a uniquely named temp file in the same directory, locks its permissions down before writing anything if the file is sensitive, flushes it, then swaps it into place. On Windows the swap is `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` and the permissions are a protected DACL (inheritance off) that grants full access to the current user, `SYSTEM` and `Administrators` only. The DACL is built from the SDDL string `D:P(A;;FA;;;<user SID>)(A;;FA;;;SY)(A;;FA;;;BA)` in `platform/windows/acl.rs`, which also has `verify_owner_only_dacl` for tests. On Unix the temp file is created with mode `0600` and the swap is `rename(2)`.

## Watcher and daemon

The watcher uses `notify`, which uses `ReadDirectoryChangesW` on Windows, FSEvents on macOS and inotify on Linux. It watches each client directory non-recursively, plus the home directory and the parents of any overridden directories, so it notices when a client gets installed. When a client directory appears, it is added to the watch list and a sync is triggered.

Events go through `notify-debouncer-full`, which batches them once changes have been quiet for 500 ms (`--debounce-ms`), merges renames and drops access events. Every file mcp-sync writes is recorded in `WriteTracker` with its SHA-256 hash. If an event arrives for a file whose current contents match the recorded hash, mcp-sync wrote it and the event is ignored.

Every sync pass that writes takes an exclusive lock on `.mcp-sync.lock` next to the manifest (`reconcile::SyncLock`), and waits for it if another process has it. `secret set` holds it from the vault write through the sync that follows, and `secret rm` across the delete. The watcher's wait checks its stop flag, so `daemon stop` isn't held up by a long CLI sync. So the daemon never reconciles with a secret that a CLI command is changing at that moment. Dry runs (`diff`, `status`, `--dry-run`) don't take it.

Only one watcher can run per data folder. It holds an exclusive lock on `watch.lock` there, which the OS releases however the process ends. Logs go through `tracing` to `logs/mcp-sync.YYYY-MM-DD.log` (`tracing-appender`, a new file each day, the newest three kept) and to stderr, so a service manager's journal shows them too. `RUST_LOG` sets the level; the default is `info`.

`daemon install` writes the service definition (see the platform layer) for `mcp-sync-daemon` (or `mcp-sync watch` if the daemon binary isn't next to the CLI), enables it at login and starts it. The watcher finds every folder itself with `SyncPaths::from_os`, so the service has no arguments, except a one-run `--secret-store` that `resolve_daemon_launch` passes on because a service wouldn't see the shell's variables.

### Stopping

`run_daemon` takes the watch lock, then installs a stop handler, then enters the loop; it removes the handler before releasing the lock, so a watcher that starts while another shuts down never sees the old one's stop request. The loop checks a shared `AtomicBool` every 100 ms, so a stop request finishes the current sync, drops the lock and returns normally.

- Unix: `SIGTERM` (sent by systemd and launchd on stop and at logout), `SIGINT` and `SIGHUP` set the flag through `signal-hook`.
- Windows: Task Scheduler's `/end` kills the process, so the watcher also creates a named pipe `\\.\pipe\mcp-sync-stop-<hash>`, where the hash is of the lower-cased, canonical data folder, and a thread waits for a connection. A pipe rather than an event because pipes are machine-wide: `daemon stop` from another logon session (SSH, a service) still reaches the watcher in the desktop session. The pipe has the owner-only DACL and rejects remote clients. `daemon stop` and `daemon uninstall` connect to it, wait up to 10 seconds for the lock to be released, and only then ask Task Scheduler to end the task. A console Ctrl+C, close, logoff or shutdown also sets the flag for `mcp-sync watch`; for the last three the handler waits up to 4.5 s for the loop to finish. The service has no console, so Windows can end it mid-sync at logout; atomic writes keep files whole.
