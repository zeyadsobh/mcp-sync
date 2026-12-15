# AGENTS.md

Notes for coding agents (and people) working on this repo. Read [docs/architecture.md](docs/architecture.md) before touching `src/reconcile/` or an adapter.

## What this is

The crate is published as `mcp-auto-sync` (`mcp-sync` was taken on crates.io). The binaries are still `mcp-sync` and `mcp-sync-daemon`, the library is `mcp_sync`, and the GitHub repo is `mcp-sync`.

mcp-sync is a Rust CLI and background daemon for Windows, macOS and Linux. It syncs MCP server definitions and their secrets between one `manifest.toml` and six AI clients (OpenClaw, Hermes, Copilot CLI, Claude Code, Antigravity, Codex CLI). Secrets live in the OS secret store (Credential Manager, Keychain, Secret Service), or in an opt-in owner-only file.

## Commands

```powershell
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo doc --no-deps                          # CI sets RUSTDOCFLAGS=-D warnings
cargo hack check --rust-version --all-targets --locked   # MSRV from Cargo.toml (needs cargo-hack)
cargo publish --dry-run --locked             # package builds as uploaded; never run plain `cargo publish`
```

All of these must pass before you commit. CI runs them on Windows, macOS and Linux. Without a Mac or Linux box, at least run `cargo clippy --target x86_64-unknown-linux-gnu --all-targets -- -D warnings` and the same for `aarch64-apple-darwin` (`rustup target add` them first).

## Where things are

- `src/reconcile/` is the sync engine. `mod.rs` runs one pass as a sequence of step functions over a `Snapshot` (what was read) and a `Resolution` (what was decided); `server.rs` (per-server three-way merge), `secret.rs` (per-secret merge and `.env` updates), `normalize.rs` (literal secrets back to `${VAR}`) and `ledger.rs` (next state entry) hold the pieces. Most bugs live in `server.rs`.
- `src/adapters/<client>.rs` holds one reader/writer per client. `src/adapters/mod.rs` registers them and holds what every adapter shares; `src/adapters/json.rs` holds the JSON parsing and writing shared by Copilot, Claude, Antigravity and OpenClaw. An adapter never imports from another adapter.
- `src/secrets.rs` decides what is a secret and handles `${VAR}` placeholders and `.env` editing.
- `src/platform/` is the only place that knows which OS it runs on: one file each for Windows, Unix, Linux and macOS. Add OS-specific code there, not in the engine or adapters.
- `src/platform/` holds all the `unsafe` code (DACLs, `MoveFileExW`, the stop pipe, signals). `src/fs_atomic.rs` is safe code that calls into it.
- `tests/` has integration tests grouped by area. `tests/example_manifest.rs` keeps `examples/manifest.toml` valid.

## Rules

- `MemoryVault` and `MemoryService` are `#[doc(hidden)]` test doubles. Never use them outside tests.
- Tests must never touch the real machine. Use `SyncPaths::in_root(tempdir)`, `MemoryVault` and `MemoryService`. Never read or write the home folder, the OS secret store, Task Scheduler, systemd or launchd from a test. The binaries always use the real folders, so tests never run them except for `--help`; drive commands through `cli::execute_command` instead.
- Never write a secret value anywhere except the vault, a placeholder client's `.env`, or a literal-secret client's config file. That rules out the manifest, the state ledger, logs, error messages and test assertion messages. Format `keyring_core::Error` with `Display` only: its `Debug` output can contain secret bytes.
- Any file that can hold a secret must go through `fs_atomic::atomic_write` with `owner_only_dacl = true`.
- Adapters only change the MCP part of a client's file. Every other key, comment and byte must survive a round trip, and there are tests that check this. Don't weaken them.
- A client whose directory doesn't exist is absent. Never create its directory or files.
- Fixtures use made-up data: `example.com`, `C:/Users/example/...`, `/home/example/...`, fake tokens. No real names, paths, servers or locales.
- Keep `unsafe` blocks small, give each a `// SAFETY:` comment, and keep them in `src/platform/` behind the right `cfg`.
- Use Conventional Commits. Put user-visible changes under `Unreleased` in `CHANGELOG.md`.
- `Cargo.toml` uses an `include` list. A new top-level file that must ship (rare) has to be added there; check with `cargo package --list`.
- Links in `README.md` must be absolute GitHub URLs: the README is also shown on crates.io, where relative links break.
- Don't add a dependency for something the standard library or an existing dependency already does.

## Docs

Write docs in plain, direct English: short sentences, no marketing words, sentence-case headings. If you change behavior, update the README and `docs/architecture.md` in the same commit. Check every claim against the code and `--help` output.
