# mcp-sync

[![CI](https://github.com/zeyadsobh/mcp-sync/actions/workflows/ci.yml/badge.svg)](https://github.com/zeyadsobh/mcp-sync/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/mcp-auto-sync.svg)](https://crates.io/crates/mcp-auto-sync)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/zeyadsobh/mcp-sync/blob/main/LICENSE)

mcp-sync keeps your [MCP](https://modelcontextprotocol.io) server list and the secrets those servers need in sync across the AI coding tools on your machine. It runs on Windows, macOS and Linux.

Every client stores MCP servers in its own file, in its own format. Some take `${VAR}` placeholders, others want the token pasted in. Adding one server or rotating one token means editing up to six files. With mcp-sync you keep a single `manifest.toml` and it reconciles that file with every client you have installed. Sync runs both ways: you can edit the manifest or any client's config, and the change reaches the others.

Supported clients. `~` is your home folder (`%USERPROFILE%` on Windows):

| Client | Files mcp-sync manages |
|---|---|
| OpenClaw | `~/.openclaw/openclaw.json` and `.env` |
| Hermes | `config.yaml` and `.env` in `%LOCALAPPDATA%\hermes` on Windows, `~/.hermes` on macOS and Linux |
| GitHub Copilot CLI | `~/.copilot/mcp-config.json` and `settings.json` |
| Claude Code | `~/.claude.json` |
| Antigravity (`agy`) | `~/.gemini/config/mcp_config.json` |
| OpenAI Codex CLI | `~/.codex/config.toml` |

## What it does

- It does a three-way merge. A small state file remembers what every client looked like after the last sync, so mcp-sync can tell whether you added, edited or deleted a server. If two places changed the same server in different ways, it stops and reports a conflict rather than picking one.
- It keeps secrets in your operating system's secret store (Windows Credential Manager, the macOS keychain, or the Secret Service on Linux). OpenClaw and Hermes get `${VAR}` placeholders and an `.env` file. The other clients need literal values, so they get them, written to files only your account can read. If you rotate a token in any client, the new value is copied everywhere else.
- It only touches the MCP section of each file. Comments, key order, line endings and your other settings stay as they were.
- It never creates config for a client you haven't installed. Install one later and the next sync fills it in.
- It can run in the background. The optional daemon watches the config files and syncs shortly after anything changes. It recognises its own writes and ignores them.

## Install

You need a recent stable Rust toolchain, and one of:

- Windows 10 or 11;
- macOS;
- Linux. Storing secrets needs a running Secret Service provider such as GNOME Keyring or KeePassXC. On a machine without one, see [Machines without a secret store](#machines-without-a-secret-store).

```sh
cargo install mcp-auto-sync
```

The crate is called `mcp-auto-sync` because `mcp-sync` was already taken on crates.io. It installs two programs into Cargo's `bin` folder: `mcp-sync`, the CLI, and `mcp-sync-daemon`, the background watcher. On Windows the daemon has no console window.

To build the latest code from GitHub instead:

```sh
cargo install --git https://github.com/zeyadsobh/mcp-sync
```

## Getting started

```sh
# See what the first sync would do. Servers you already have in any client
# are pulled into a new manifest.
mcp-sync sync --dry-run

# Run it. This creates ~/.agents/manifest.toml.
mcp-sync sync

# See which secrets the manifest needs, then store them. The value is read from a
# masked prompt, never from the command line.
mcp-sync secret list
mcp-sync secret set GITHUB_MCP_TOKEN

# Optional: start the watcher now and at every login.
mcp-sync daemon install
```

## The manifest

Each `[servers.<name>]` table lists the clients it belongs to and has either a `command` (a local stdio server) or a `url` (a remote one). Secrets have to be written as `${VAR}`. If mcp-sync finds a literal secret in the manifest, it refuses to read or write the file.

```toml
[servers.weather]
clients = ["openclaw", "claude", "codex"]
command = "uvx"
args = ["weather-mcp"]

[servers.weather.env]
WEATHER_UNITS = "metric"
WEATHER_API_KEY = "${WEATHER_API_KEY}"

# Anything under ext.<client> is copied into that client's entry as-is.
[servers.weather.ext.openclaw]
requestTimeoutMs = 45000

[servers.github]
clients = ["openclaw", "hermes", "copilot", "claude"]
url = "https://api.githubcopilot.com/mcp/"
transport = "http"

[servers.github.headers]
Authorization = "Bearer ${GITHUB_MCP_TOKEN}"
```

| Field | Used by | Meaning |
|---|---|---|
| `clients` | all servers | Required. Any of `openclaw`, `hermes`, `copilot`, `claude`, `agy`, `codex`. |
| `enabled` | all servers | Defaults to `true`. A disabled server is switched off in clients that have a disable flag and left out of the rest. |
| `command`, `args`, `cwd`, `env` | stdio servers | The process to start. |
| `url`, `transport`, `auth`, `headers` | remote servers | `transport` is `http` or `sse`. Set `auth = "oauth"` for clients that run the OAuth flow themselves. |
| `ext.<client>` | all servers | Extra keys for one client only. |

[`examples/manifest.toml`](https://github.com/zeyadsobh/mcp-sync/blob/main/examples/manifest.toml) has a longer example with comments.

## How changes move between clients

| If you... | mcp-sync will... |
|---|---|
| add a server in a client | add it to the manifest for that client, or add the client to an existing entry with the same name |
| remove a server from a client | take that client off the server's `clients` list, and delete the server (and any secrets nothing else uses) once the list is empty |
| edit a server in a client | update the manifest and every other client that has the server |
| edit or delete a server in `manifest.toml` | apply that to every client on its list |
| change a token in a client or an `.env` file | update the secret store and every other client |
| make conflicting edits in two places | leave both alone, print the conflict and exit with code 2 (re-run with `--prefer <peer>` to choose a side) |

## Commands

| Command | What it does |
|---|---|
| `sync [--dry-run] [--prefer <PEER>]` | One sync pass. This is the default when you give no command. `PEER` is `manifest` or a client name. |
| `diff` (alias `status`) | Shows which clients are installed, what a sync would change, and any conflicts. Writes nothing. |
| `watch [--debounce-ms 500]` | Runs the watcher in the foreground. |
| `daemon install \| uninstall \| start \| stop \| status` | Controls the background watcher and whether it starts at login. See [The background daemon](#the-background-daemon). |
| `secret set <VAR>` | Stores or replaces a secret, updates the `.env` files that use it, then syncs. |
| `secret list` | Lists every `${VAR}` the manifest uses and where it is stored. Values are never printed. |
| `secret rm <VAR>` | Deletes a secret from the secret store. |
| `secret store [os\|file]` | Shows or changes where secrets are kept. See [Machines without a secret store](#machines-without-a-secret-store). |

Exit codes are `0` for success, `1` for an error, and `2` for an unresolved conflict.

`--secret-store <os|file>` (or `MCP_SYNC_SECRET_STORE`) picks the secret store for one run; see [Machines without a secret store](#machines-without-a-secret-store).

mcp-sync always uses the default folders: the manifest is `~/.agents/manifest.toml`, and each client's files are where that client keeps them (see the table at the top). The data folder holds the watcher's lock, the logs, `config.toml` and, if you opt in, `secrets.json`:

| OS | Data folder |
|---|---|
| Windows | `%LOCALAPPDATA%\mcp-sync` |
| macOS | `~/Library/Application Support/mcp-sync` |
| Linux | `$XDG_DATA_HOME/mcp-sync`, usually `~/.local/share/mcp-sync` |

## The background daemon

The watcher runs as a service of your OS's own service manager. `mcp-sync daemon install` registers it for your user account (no admin rights needed) and starts it. From then on the service manager starts it at every login, keeps one copy running and restarts it if it crashes.

| OS | Service |
|---|---|
| Windows | The `mcp-sync` task in Task Scheduler: starts at logon, runs as you without elevation, restarts up to 3 times a minute after a crash |
| macOS | The LaunchAgent `~/Library/LaunchAgents/dev.mcp-sync.daemon.plist` (`launchctl`), restarted by launchd after a crash |
| Linux | The systemd user unit `~/.config/systemd/user/mcp-sync.service` (or under `$XDG_CONFIG_HOME`), `Restart=on-failure` |

`daemon start`, `stop` and `status` ask the service manager (`schtasks`, `launchctl`, `systemctl --user`). You can also use those tools directly.

The service runs `mcp-sync-daemon` (or `mcp-sync watch` if the daemon binary isn't installed next to the CLI). It finds every folder itself, exactly like the CLI. If you ran `daemon install` with `--secret-store` (or `MCP_SYNC_SECRET_STORE`), that is written into the service, because a service doesn't see your shell's variables. Run `daemon install` again to change it.

`daemon stop` stops the service until the next login; `daemon uninstall` stops and removes it. Either way the watcher finishes any sync in progress, logs `mcp-sync watcher stopped` and exits: systemd and launchd send it `SIGTERM`, and on Windows `daemon stop` signals it first and waits up to 10 seconds before Task Scheduler ends the task (which would otherwise kill it). Ctrl+C in `mcp-sync watch` stops cleanly too.

At logout systemd and launchd stop it with `SIGTERM`. Windows ends the task at logout without notice, so it can stop mid-sync there; every write is atomic, so files stay whole and the next sync picks up where it left off.

Only one watcher runs per data folder. While the service runs, `mcp-sync watch` in a terminal reports that a watcher is already running.

## How secrets are handled

Secret values live in the OS secret store under the service name `mcp-sync`, one entry per variable:

| OS | Store | Entry |
|---|---|---|
| Windows | Credential Manager | generic credential `<VAR>.mcp-sync` |
| macOS | login keychain | generic password, service `mcp-sync`, account `<VAR>` |
| Linux | Secret Service (GNOME Keyring, KeePassXC, KWallet with its Secret Service bridge) | item with attributes `service=mcp-sync`, `username=<VAR>` |

If the store can't be reached, mcp-sync stops with an error that says why. It never falls back to keeping secrets somewhere else on its own.

A value is also written to an `.env` file, but only for OpenClaw or Hermes and only when that client uses the variable. mcp-sync never sets user environment variables.

mcp-sync won't load `manifest.toml`, `openclaw.json` or Hermes' `config.yaml` if they contain a literal secret. It decides what counts as a secret from the key name (anything containing `TOKEN`, `SECRET` or `PASSWORD`, or headers such as `Authorization`) and from the shape of the value (`ghp_`, `sk-`, `xoxb-`, `AKIA`, PEM keys, and similar).

Any file that can hold a secret is first written to a temporary file next to it, then renamed into place. Before the secret is written, that temporary file's permissions are locked down: on Windows to your account, `SYSTEM` and `Administrators`; on macOS and Linux to mode `0600`.

The state file, `.mcp-sync-state.json`, holds salted SHA-256 hashes of secret values. It never holds the values themselves.

`secret set` reads the value from a masked prompt (it shows `*` for each character) or from stdin, so it never appears in your shell history or the process list.

### Machines without a secret store

A headless Linux server or WSL often has no Secret Service. There, you can opt in to keeping secrets in a plain-text file:

```sh
mcp-sync secret store file
```

This saves `secret_store = "file"` to `config.toml` in the data folder, so the daemon uses it too. Secrets then go to `secrets.json` in the same folder, created with permissions that only let your account read it (mode `0600` on Linux and macOS, an owner-only ACL on Windows). For one run only, pass `--secret-store file` or set `MCP_SYNC_SECRET_STORE=file`.

This is the same trade-off `gh auth login --insecure-storage` and Docker's `config.json` make. The file is not encrypted. Any program running as you can read it, and so can anyone who gets your disk or an unencrypted backup. Use it only when there is no secret store, and prefer full-disk encryption on that machine.

Switching stores does not copy secrets across. Run `mcp-sync secret set <VAR>` again for each one, and restart the daemon. If the new store holds an older value for a secret than your clients do, the next sync reports a conflict for it instead of spreading the old value; run `secret set` for it, or `sync --prefer <client>` to keep the clients' value. `mcp-sync secret store os` switches back.

If you find a security problem, please follow [SECURITY.md](https://github.com/zeyadsobh/mcp-sync/blob/main/SECURITY.md).

## Development

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The tests run in temporary directories and use in-memory stand-ins for the secret store and the OS service manager, so they won't touch your real setup. [CONTRIBUTING.md](https://github.com/zeyadsobh/mcp-sync/blob/main/CONTRIBUTING.md) covers the workflow and [docs/architecture.md](https://github.com/zeyadsobh/mcp-sync/blob/main/docs/architecture.md) explains how the code fits together.

## License

[MIT](https://github.com/zeyadsobh/mcp-sync/blob/main/LICENSE)
