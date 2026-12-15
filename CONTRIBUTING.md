# Contributing

Bug reports and pull requests are welcome. For anything bigger than a small fix, please open an issue first so we can agree on the approach.

## Setup

mcp-sync runs on Windows, macOS and Linux. You need Rust at or above the version in `Cargo.toml` (`rust-version`).

```sh
cargo build
cargo test
```

The tests don't touch your real setup. Each one runs in a temporary directory, with in-memory stand-ins for the secret store and the OS service manager. Please keep it that way: a test must never read or write your home folder, the OS secret store, Task Scheduler, systemd or launchd.

## Before you open a pull request

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo doc --no-deps
```

CI runs these on Windows, macOS and Linux, plus `cargo hack check --rust-version --all-targets --locked` (builds on the minimum supported Rust version from `Cargo.toml`; install [cargo-hack](https://github.com/taiki-e/cargo-hack) to run it locally) and `cargo publish --dry-run --locked`.

Some things to keep in mind:

- Keep each pull request to one change.
- If you change behavior, add a test. This matters most in `src/reconcile/` and the adapters, where most of the edge cases are.
- Use made-up values in fixtures: `example.com` URLs, `C:/Users/example` or `/home/example` paths, and tokens that are obviously fake.
- Put anything OS-specific in `src/platform/`. CI runs on all three OSes; if you only have one, cross-check the others with `cargo clippy --target <triple> --all-targets`.
- An adapter must leave alone every part of a client's file that isn't MCP configuration.
- Write commit messages in [Conventional Commits](https://www.conventionalcommits.org/) style (`fix: ...`, `feat: ...`).
- Add a line under `Unreleased` in `CHANGELOG.md` if users will notice the change.

## Releasing

The crate is published to crates.io as `mcp-auto-sync`. Only a maintainer publishes, from a clean checkout of `main`.

1. Pick the version. Until 1.0, a release with breaking CLI, file format or behavior changes bumps the minor version (`0.1.x` to `0.2.0`); anything else bumps the patch version.
2. Set `version` in `Cargo.toml` and run `cargo check` so `Cargo.lock` picks it up.
3. In `CHANGELOG.md`, rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`, add a new empty `## [Unreleased]` above it, and update the compare links at the bottom.
4. Open a pull request with just those changes (`chore: release X.Y.Z`) and merge it once CI is green.
5. On the merged commit: `git tag -a vX.Y.Z -m "X.Y.Z"` and `git push origin vX.Y.Z`.
6. `cargo package --list --locked` and check that only the files you expect will ship, then `cargo publish --dry-run --locked`, then `cargo publish --locked`.
7. Create a GitHub release for the tag and paste in the changelog section.

A published version can't be changed or deleted, only yanked (`cargo yank --version X.Y.Z`), so check the package file list and the dry run before publishing.

## Adding a client

1. Add it to `ClientId` in `src/model.rs`, including which shared fields it can store.
2. Add its paths to `src/paths.rs`.
3. Write `src/adapters/<client>.rs` implementing `ClientAdapter` and register it in `src/adapters/mod.rs`.
4. Add its files and directories to `WatchFilter` in `src/watch.rs`.
5. Add tests to `tests/adapters_integration.rs`, and the client to the malformed-file test in `tests/secrets_and_malformed.rs`.
6. Update the client tables in the README and `docs/architecture.md`.
