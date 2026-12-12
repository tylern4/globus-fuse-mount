use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use globus_fuse_mount::config::{self, Config};
use globus_fuse_mount::fs;
use globus_fuse_mount::globus::auth;
use globus_fuse_mount::globus::client::GlobusClient;
use globus_fuse_mount::globus::{GlobusRemote, RemoteKind};

#[derive(Debug, Parser)]
#[command(
    name = "globus-fuse-mount",
    version,
    about = "Mount a Globus collection as a local filesystem (Linux and macOS)"
)]
struct Cli {
    /// Path to a TOML config file.
    #[arg(short, long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Increase log verbosity (may be repeated).
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Mount the configured collection at MOUNTPOINT.
    Mount {
        /// Override the mount point from the config file.
        mountpoint: Option<PathBuf>,
        /// Allow other users to access the mount (requires fusermount/macos setup).
        #[arg(long)]
        allow_other: bool,
    },
    /// List a directory in the collection.
    Ls {
        /// Absolute path inside the collection root, or "/" for the root.
        path: String,
    },
    /// Show metadata for a path in the collection.
    Stat { path: String },
    /// Validate configuration and check connectivity to the collection.
    Check,
    /// Run an interactive login and store a refresh token.
    Login {
        /// Print a URL and paste the authorization code (for SSH/headless use).
        #[arg(long)]
        no_local_server: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let filter = match cli.verbose {
        0 => EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        1 => EnvFilter::new("debug"),
        _ => EnvFilter::new("trace"),
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    let mut cfg = Config::load(cli.config.as_deref())
        .with_context(|| format!("failed to load configuration from {:?}", cli.config))?;

    match cli.command {
        Command::Login { no_local_server } => {
            let ssh_session = std::env::var_os("SSH_CONNECTION").is_some()
                || std::env::var_os("SSH_TTY").is_some();
            let headless = no_local_server || ssh_session;
            let refresh_token = auth::interactive_login(&cfg, headless)
                .context("interactive Globus login failed")?;
            let path = config::save_refresh_tokens(&refresh_token)
                .context("failed to persist refresh tokens")?;
            println!("Refresh token saved to {}", path.display());
            println!(
                "The default path above is used automatically. To use another location, set refresh_token in the config file (or GLOBUS_REFRESH_TOKEN) to that file's path."
            );
            Ok(())
        }
        Command::Check => {
            cfg.validate()?;
            let remote = GlobusClient::new(&cfg)?;
            check(&remote, &cfg)?;
            Ok(())
        }
        Command::Ls { path } => {
            cfg.validate()?;
            let remote = GlobusClient::new(&cfg)?;
            let entries = remote.ls(&normalize(&path))?;
            for entry in entries {
                let kind = match entry.kind {
                    RemoteKind::File => "file",
                    RemoteKind::Directory => "dir ",
                    RemoteKind::Symlink => "link",
                };
                println!(
                    "{kind} {:>12} {}  {}",
                    entry.size,
                    format_time(entry.mtime),
                    entry.name
                );
            }
            Ok(())
        }
        Command::Stat { path } => {
            cfg.validate()?;
            let remote = GlobusClient::new(&cfg)?;
            let meta = remote.stat(&normalize(&path))?;
            println!("path:   {}", meta.path);
            println!(
                "type:   {}",
                match meta.kind {
                    RemoteKind::File => "file",
                    RemoteKind::Directory => "directory",
                    RemoteKind::Symlink => "symlink",
                }
            );
            println!("size:   {}", meta.size);
            println!("mode:   {:o}", meta.mode);
            println!("mtime:  {}", format_time(meta.mtime));
            if let Some(target) = meta.link_target {
                println!("target: {target}");
            }
            Ok(())
        }
        Command::Mount {
            mountpoint,
            allow_other,
        } => {
            if let Some(mountpoint) = mountpoint {
                cfg.mount_point = mountpoint;
            }
            if allow_other {
                cfg.allow_other = true;
            }
            if cfg.mount_point.as_os_str().is_empty() {
                bail!("mount_point is required: pass MOUNTPOINT or set mount_point in the config");
            }
            cfg.validate()?;
            let remote = GlobusClient::new(&cfg)?;
            check(&remote, &cfg)?;
            fs::mount(Arc::new(remote), cfg)
        }
    }
}

fn check(remote: &dyn GlobusRemote, cfg: &Config) -> Result<()> {
    // The client joins remote_root onto FUSE-relative paths, so the mount
    // root is always "/". Passing remote_root here would double the prefix.
    let meta = remote
        .stat("/")
        .with_context(|| format!("cannot access collection root {:?}", cfg.remote_root))?;
    if meta.kind != RemoteKind::Directory {
        bail!("collection root {:?} is not a directory", cfg.remote_root);
    }
    println!(
        "OK: collection {} root {} is accessible",
        cfg.collection_id, cfg.remote_root
    );
    Ok(())
}

fn normalize(path: &str) -> String {
    let mut out = String::from("/");
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if let Some(pos) = out.rfind('/') {
                    if pos > 0 {
                        out.truncate(pos);
                    }
                }
            }
            _ => {
                if out.len() > 1 {
                    out.push('/');
                }
                out.push_str(part);
            }
        }
    }
    out
}

fn format_time(time: std::time::SystemTime) -> String {
    let duration = time
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = duration.as_secs();
    let days = total_secs / 86_400;
    let secs_of_day = total_secs % 86_400;
    let (year, month, day) = civil_from_days(days as i64);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60
    )
}

/// Howard Hinnant's civil_from_days algorithm (proleptic Gregorian calendar).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_paths() {
        assert_eq!(normalize("/a//b/../c"), "/a/c");
        assert_eq!(normalize("a/b/"), "/a/b");
        assert_eq!(normalize(""), "/");
        assert_eq!(normalize("/../x"), "/x");
    }

    #[test]
    fn converts_epoch_to_utc() {
        assert_eq!(format_time(std::time::UNIX_EPOCH), "1970-01-01T00:00:00Z");
    }
}
