# Changelog

Notable changes to this project are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- The `secret set` prompt shows `*` for each character you type or paste.

## [0.1.0]

First release. Not yet tagged; it will be published to crates.io as `mcp-auto-sync` (`mcp-sync` was taken). The binaries are `mcp-sync` and `mcp-sync-daemon`.

### Added

- The `mcp-sync` CLI with `sync`, `diff`/`status`, `watch`, `daemon` and `secret` commands.
- `mcp-sync-daemon`, a background watcher that can start at login (no console window on Windows).
- Two-way sync between `manifest.toml` and OpenClaw, Hermes, GitHub Copilot CLI, Claude Code, Antigravity and Codex CLI. OpenClaw's `openclaw.json` is read as JSON5.
- Windows, macOS and Linux support, using each OS's default folders: the manifest is `~/.agents/manifest.toml`, each client's files are where that client keeps them (Hermes: `%LOCALAPPDATA%\hermes` on Windows, `~/.hermes` elsewhere), and the data folder is `%LOCALAPPDATA%\mcp-sync`, `~/Library/Application Support/mcp-sync` or `$XDG_DATA_HOME/mcp-sync`.
- Atomic writes, with owner-only permissions on every file that can contain a secret.
- Secrets are stored in the OS secret store: Windows Credential Manager, the macOS keychain, or the Secret Service on Linux. If the store can't be reached, mcp-sync stops with an error that explains how to fix it.
- `mcp-sync secret store [os|file]` and the global `--secret-store` flag (`MCP_SYNC_SECRET_STORE`). `file` is an opt-in, plain-text, owner-only `secrets.json` for machines without a secret store.
- `config.toml` in the data folder holds mcp-sync's own settings.
- `secret set` reads the value from a hidden prompt or stdin, never from the command line.
- The background watcher runs as a service of the OS service manager, registered per user with no admin rights: a Task Scheduler logon task on Windows, a systemd user unit on Linux, a LaunchAgent on macOS. The manager starts it at login, keeps one copy and restarts it after a crash; `daemon start`, `stop` and `status` ask it. A one-run `--secret-store` given to `daemon install` is passed on to the service. A stop always lets the watcher finish its sync (`SIGTERM` on Unix; on Windows `daemon stop` signals it before Task Scheduler ends the task). Ctrl+C in `mcp-sync watch` also stops cleanly.
- File events are debounced (`--debounce-ms`, default 500 ms).
- The watcher logs to a new file each day (`logs/mcp-sync.YYYY-MM-DD.log`, the newest three kept) and to stderr, so `journalctl` and the macOS log show it. `RUST_LOG` sets the level.
- Errors for a malformed TOML file (the manifest, Codex's `config.toml`, the settings file) give the line and column only, never the offending line, which could contain a token.

[Unreleased]: https://github.com/zeyadsobh/mcp-sync/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/zeyadsobh/mcp-sync/releases/tag/v0.1.0
