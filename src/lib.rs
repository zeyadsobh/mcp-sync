//! The library behind the `mcp-sync` and `mcp-sync-daemon` binaries.
//!
//! **This is not a stable API.** It exists so the two binaries and the integration
//! tests can share code. Anything here may change in any release, including patch
//! releases. If you want to drive mcp-sync from another program, run the CLI.
//!
//! The modules that are documented describe the data model and the sync engine. The
//! rest are hidden from these docs because they are plumbing.
//!
//! The in-memory test doubles (`vault::MemoryVault`, `platform::MemoryService`) are
//! hidden from these docs and are for tests only.

pub mod adapters;
#[doc(hidden)]
pub mod args;
#[doc(hidden)]
pub mod cli;
#[doc(hidden)]
pub mod daemon;
pub mod error;
#[doc(hidden)]
pub mod fs_atomic;
#[doc(hidden)]
pub mod logging;
pub mod manifest;
pub mod model;
pub mod paths;
#[doc(hidden)]
pub mod platform;
pub mod reconcile;
pub mod secrets;
#[doc(hidden)]
pub mod settings;
#[doc(hidden)]
pub mod state;
mod toml_util;
pub mod vault;
#[doc(hidden)]
pub mod watch;
