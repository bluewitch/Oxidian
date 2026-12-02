//! `oxidian` command line.
//!
//! `init` writes a starter file. Every other subcommand refuses an empty allowlist.

#![forbid(unsafe_code)]

mod discover;
mod gate;
mod init;
mod intel;
mod persist;
mod report;
mod scan;
mod scope_check;
mod serve;

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "oxidian", about = "Allowlist-only attack-surface mapper")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write a starter oxidian.toml. Refuses to overwrite an existing file.
    Init(init::InitArgs),
    /// Check a domain, IP address, or CIDR against the allowlist.
    ScopeCheck(scope_check::ScopeCheckArgs),
    /// Look up certificate-transparency names and allowlisted addresses.
    Discover(ConfigArgs),
    /// Probe allowlisted networks with naabu and nmap -sV.
    Scan(scan::ScanArgs),
    /// Download KEV and one page of EPSS into the local cache.
    Sync(ConfigArgs),
    /// Vulnerability intelligence feeds.
    Intel {
        #[command(subcommand)]
        command: IntelCommand,
    },
    /// Print findings from the inventory.
    Report(report::ReportArgs),
    /// Serve the inventory API.
    Serve(ConfigArgs),
}

#[derive(Subcommand)]
enum IntelCommand {
    /// Download KEV and one page of EPSS into the local cache.
    Sync(ConfigArgs),
}

#[derive(clap::Args, Debug)]
struct ConfigArgs {
    /// Path to the TOML configuration file.
    #[arg(long)]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("oxidian: {err}");
            ExitCode::from(1)
        }
    }
}

async fn dispatch(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Command::Init(args) => init::run(&args),
        Command::ScopeCheck(args) => scope_check::run(&args),
        Command::Discover(args) => {
            let (config, allow) = gate::load(&args.config)?;
            discover::run(&config, &allow).await
        }
        Command::Scan(args) => scan::run_cli(&args).await,
        Command::Sync(args) => sync(&args).await,
        Command::Intel {
            command: IntelCommand::Sync(args),
        } => sync(&args).await,
        Command::Report(args) => report::run(&args).await,
        Command::Serve(args) => {
            let (config, _allow) = gate::load(&args.config)?;
            serve::run(&config).await
        }
    }
}

async fn sync(args: &ConfigArgs) -> anyhow::Result<()> {
    let (config, _allow) = gate::load(&args.config)?;
    intel::sync(&config).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn help_lists_the_required_commands() {
        let mut command = Cli::command();
        let help = command.render_long_help().to_string();
        assert!(help.contains("init"));
        assert!(help.contains("scope-check"));
        assert!(help.contains("discover"));
        assert!(help.contains("scan"));
        assert!(help.contains("sync"));
        assert!(help.contains("intel"));
        assert!(help.contains("report"));
        assert!(help.contains("serve"));
    }

    #[test]
    fn intel_sync_parses() {
        let cli =
            Cli::try_parse_from(["oxidian", "intel", "sync", "--config", "oxidian.toml"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Intel {
                command: IntelCommand::Sync(_)
            }
        ));
    }

    #[test]
    fn sync_scope_scan_and_report_flags_parse() {
        let sync = Cli::try_parse_from(["oxidian", "sync", "--config", "oxidian.toml"]).unwrap();
        assert!(matches!(sync.command, Command::Sync(_)));

        let scope = Cli::try_parse_from([
            "oxidian",
            "scope-check",
            "--config",
            "oxidian.toml",
            "www.example.com",
        ])
        .unwrap();
        assert!(
            matches!(scope.command, Command::ScopeCheck(args) if args.target == "www.example.com")
        );

        let scan =
            Cli::try_parse_from(["oxidian", "scan", "--config", "oxidian.toml", "--dry-run"])
                .unwrap();
        assert!(matches!(scan.command, Command::Scan(args) if args.dry_run));

        let report = Cli::try_parse_from([
            "oxidian",
            "report",
            "--config",
            "oxidian.toml",
            "--diff",
            "--format",
            "text",
        ])
        .unwrap();
        assert!(matches!(
            report.command,
            Command::Report(args) if args.diff && args.format == report::ReportFormat::Text
        ));
    }
}
