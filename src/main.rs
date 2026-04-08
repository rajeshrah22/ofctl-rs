mod connection;
mod ofp;

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "ofctl-rs")]
#[command(about = "Minimal OpenFlow client for OVS bridges")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Dump OpenFlow flows from an OVS bridge.
    DumpFlows { bridge: String },
}

fn resolve_socket_path(bridge: &str) -> Result<PathBuf, String> {
    if let Some(path) = bridge.strip_prefix("unix:") {
        if path.is_empty() {
            return Err("empty unix socket path after `unix:`".to_string());
        }
        return Ok(PathBuf::from(path));
    }

    let primary = PathBuf::from(format!("/var/run/openvswitch/{bridge}.mgmt"));
    if primary.exists() {
        return Ok(primary);
    }

    let fallback = PathBuf::from(format!("/usr/local/var/run/openvswitch/{bridge}.mgmt"));
    if fallback.exists() {
        return Ok(fallback);
    }

    Err(format!(
        "failed to resolve bridge socket for `{bridge}`; tried `{}` and `{}`",
        primary.display(),
        fallback.display()
    ))
}

fn main() {
    let cli = Cli::parse();
    let result: Result<(), String> = match cli.command {
        Commands::DumpFlows { bridge } => (|| {
            let socket_path = resolve_socket_path(&bridge)?;
            let entries = connection::dump_flows(&socket_path)?;
            for entry in &entries {
                println!("{}", entry.display_line());
            }
            Ok(())
        })(),
    };

    if let Err(err) = result {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
