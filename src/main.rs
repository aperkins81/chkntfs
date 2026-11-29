mod attr;
mod boot;
mod check;
mod disk;
mod error;
mod mft;
mod runlist;
mod volume;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use volume::{volume_metadata, NtfsVolume};

#[derive(Parser)]
#[command(
    name = "chkntfs",
    version,
    about = "Linux-native NTFS consistency checker and repair tool"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show volume geometry and metadata (read-only)
    Info { device: PathBuf },
    /// Run consistency checks (read-only)
    Check {
        device: PathBuf,
        /// Only report errors and warnings (suppress info/ok lines)
        #[arg(long)]
        quiet: bool,
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Repair problems found on the volume
    Fix {
        device: PathBuf,
        /// Show what would be fixed without writing
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        dry_run: bool,
        /// Actually write repairs (requires confirmation otherwise)
        #[arg(long)]
        yes: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Info { device } => cmd_info(&device),
        Cmd::Check { device, quiet, json } => cmd_check(&device, quiet, json),
        Cmd::Fix {
            device,
            dry_run,
            yes,
        } => cmd_fix(&device, dry_run, yes),
    }
}

fn cmd_info(path: &std::path::Path) -> Result<()> {
    let vol = NtfsVolume::open(path)?;
    let (label, info) = volume_metadata(&vol)?;
    let b = &vol.boot;
    let cluster = b.bytes_per_cluster();
    println!("device            : {}", vol.disk.path.display());
    println!("  type            : {}", if vol.disk.is_block_device() { "block device" } else { "image file" });
    println!("  volume size     : {} bytes ({} sectors x {} B)",
        b.total_sectors * u64::from(b.bytes_per_sector), b.total_sectors, b.bytes_per_sector);
    println!("  serial number   : {:016X}", b.serial);
    println!("  label            : {}", label);
    println!("  NTFS version     : {}.{}", info.major, info.minor);
    println!("cluster size      : {} bytes ({} sectors)", cluster, b.sectors_per_cluster);
    println!("  total clusters   : {}", b.total_clusters());
    println!("MFT");
    println!("  first LCN        : {} (byte offset {})", b.mft_lcn, b.mft_lcn * cluster);
    println!("  record size      : {} bytes", vol.mft_record_size());
    println!("  size             : {} bytes ({} records)", vol.mft_size_bytes(), vol.mft_record_count());
    println!("  mirror LCN       : {} (byte offset {})", b.mft_mirr_lcn, b.mft_mirr_lcn * cluster);
    println!("index record size : {} bytes", b.index_record_size());
    println!("backup boot sector : byte offset {}", b.backup_boot_offset());
    println!("volume flags      : {:04x} ({})", info.flags, if info.is_dirty() {
        "DIRTY - volume was not cleanly unmounted; chkdsk recommended"
    } else if info.chkdsk_mount_pending() {
        "chkdsk scheduled to run at next mount"
    } else {
        "clean"
    });
    Ok(())
}

fn cmd_check(path: &std::path::Path, quiet: bool, json: bool) -> Result<()> {
    let vol = NtfsVolume::open(path)?;
    let report = check::run_check(&vol)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for f in &report.findings {
            if quiet && f.severity < check::Severity::Warn {
                continue;
            }
            println!("[{:7}] {}: {}", f.severity.label(), f.code, f.message);
        }
    }
    let s = &report.stats;
    println!(
        "---\nMFT: {} records ({} in use, {} free) | {} files, {} directories",
        s.mft_records_total, s.mft_records_in_use, s.mft_records_free, s.files, s.directories
    );
    println!(
        "clusters: {} total, {} allocated per $Bitmap, {} referenced by files",
        s.clusters_total, s.clusters_used, s.clusters_referenced
    );
    if report.has_errors {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_fix(path: &std::path::Path, dry_run: bool, yes: bool) -> Result<()> {
    let _ = (path, dry_run, yes);
    anyhow::bail!("fix is not implemented yet (milestone M3)")
}
