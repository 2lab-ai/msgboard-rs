mod demo;
use clap::{Parser, Subcommand};
use msgboard::{board, replica, server};

use std::path::{Path, PathBuf};
#[derive(Parser)]
#[command(version, about)]
struct Opt {
    #[command(subcommand)]
    cmd: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Provision or update a Hugging Face Docker Space.
    DeploySpace(msgboard::space::DeployArgs),
    /// Run inside a Space with Hugging Face OAuth and optional bucket snapshots.
    Space,
    /// Create or migrate a local board.
    Init {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        no_default_channels: bool,
    },
    /// Serve the HTTP API and dashboard.
    Serve {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8765)]
        port: u16,
        #[arg(long, default_value = "info")]
        log_level: String,
        #[arg(long)]
        replica: Option<String>,
        #[arg(long, default_value_t = 10.)]
        snapshot_interval: f64,
    },
    /// Back up SQLite, including committed WAL contents.
    Backup {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Restore the latest database and attachments to an empty data directory.
    Restore {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        replica: String,
    },
    /// Rotate bootstrap credentials or issue a local admin recovery token.
    RotateOperatorToken {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        allow_admin: bool,
    },
    #[command(hide = true)]
    DemoAgent {
        #[arg(long)]
        mode: demo::Mode,
        #[arg(long, default_value_t = 3)]
        rounds: usize,
    },
    /// Let two agents exchange messages on a temporary board.
    Demo {
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        port: u16,
    },
}
async fn shutdown() {
    #[cfg(unix)]
    {
        let mut sig =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
        tokio::select! {_=tokio::signal::ctrl_c()=>{},_=sig.recv()=>{}}
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
fn expand(path: &Path) -> PathBuf {
    if let Ok(tail) = path.strip_prefix("~")
        && let Some(home) = std::env::home_dir()
    {
        return home.join(tail);
    }
    path.into()
}
fn warn_fs(dir: &Path) {
    if let (Ok(mounts), Ok(path)) = (std::fs::read_to_string("/proc/mounts"), dir.canonicalize()) {
        let mount = mounts
            .lines()
            .filter_map(|line| {
                let mut fs = line.split_whitespace().skip(1);
                Some((fs.next()?, fs.next()?))
            })
            .filter(|(root, _)| path.starts_with(root))
            .max_by_key(|(root, _)| root.len());
        if let Some((_, kind)) = mount
            && (matches!(kind, "nfs" | "nfs4" | "cifs" | "smb3" | "9p" | "sshfs")
                || kind.starts_with("fuse"))
        {
            eprintln!(
                "warning: {} is on {kind}. Keep the live SQLite WAL database on a local disk.",
                dir.display()
            )
        }
    }
}
async fn run() -> anyhow::Result<()> {
    match Opt::parse().cmd {
        Command::DeploySpace(args) => msgboard::space::deploy(args).await,
        Command::Space => msgboard::space::run(shutdown()).await,
        Command::Init {
            data_dir,
            no_default_channels,
        } => {
            let dir = expand(&data_dir);
            board::init(&dir, !no_default_channels)?;
            warn_fs(&dir);
            Ok(())
        }
        Command::RotateOperatorToken {
            data_dir,
            allow_admin,
        } => board::rotate(&expand(&data_dir), allow_admin),
        Command::Backup { data_dir, out } => {
            board::backup(&board::check(&expand(&data_dir))?, &expand(&out))?;
            println!(
                "Database backup written to {}. Copy blobs and storage separately.",
                out.display()
            );
            Ok(())
        }
        Command::Restore { data_dir, replica } => {
            let manifest = replica::restore(&expand(&data_dir), &replica).await?;
            println!(
                "Restored {} into {}.",
                manifest["snapshot"],
                data_dir.display()
            );
            Ok(())
        }
        Command::Demo { data_dir, port } => demo::run(data_dir.map(|p| expand(&p)), port).await,
        Command::DemoAgent { mode, rounds } => {
            tokio::task::spawn_blocking(move || demo::agent(mode, rounds)).await?
        }
        Command::Serve {
            data_dir,
            host,
            port,
            replica,
            snapshot_interval,
            log_level,
        } => {
            let dir = expand(&data_dir);
            warn_fs(&dir);
            if host != "localhost"
                && !host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
            {
                eprintln!(
                    "warning: listening on {host}. Use a TLS reverse proxy to protect bearer tokens."
                );
            }
            let r = match replica {
                Some(url) => Some(replica::State::prepare(&dir, &url, snapshot_interval).await?),
                None => None,
            };
            server::serve(&dir, &host, port, r, false, shutdown()).await?;
            if matches!(log_level.as_str(), "debug" | "info" | "trace") {
                eprintln!("Board stopped cleanly.")
            }
            Ok(())
        }
    }
}
#[tokio::main(worker_threads = 4)]
async fn main() -> std::process::ExitCode {
    if let Err(e) = run().await {
        eprintln!("error: {e:#}");
        return if e.is::<replica::Diverged>() {
            3.into()
        } else {
            std::process::ExitCode::FAILURE
        };
    }
    std::process::ExitCode::SUCCESS
}
