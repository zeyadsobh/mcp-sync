use clap::Parser;
use mcp_sync::cli::{Cli, run_cli};

fn main() {
    let cli = Cli::parse();
    std::process::exit(run_cli(cli));
}
