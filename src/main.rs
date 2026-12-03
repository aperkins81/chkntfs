mod alloc;
mod attr;
mod attrdef;
mod attrlist;
mod badclus;
mod boot;
mod check;
mod compress;
mod crosslink;
mod disk;
mod error;
mod events;
mod filename;
mod fix;
mod hiber;
mod health;
mod index;
mod ioerr;
mod logfile;
mod mft;
mod mst;
mod recover;
mod rescue;
mod runlist;
mod sds;
mod stdinfo;
#[cfg(feature = "tui")]
mod tui;
mod upcase;
mod viewindex;
mod volume;
mod vhd;
mod winnames;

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
        /// Actually write repairs (without this, chkntfs only plans them)
        #[arg(long)]
        yes: bool,
        /// Include deep repairs: lost index-block reconstruction, interrupted
        /// rename completion, link-count repair
        #[arg(long)]
        deep: bool,
        /// With --deep: re-read clusters listed in $BadClus:$Bad and drop ones
        /// that now read clean (chkdsk /b analog after cloning to healthy media)
        #[arg(long, requires = "deep")]
        rescan_bad: bool,
        /// Apply repairs even if other structural errors remain (dangerous)
        #[arg(long)]
        force: bool,
        /// Do not write anything even if combined with --yes
        #[arg(long)]
        dry_run: bool,
    },
    /// Extract files from an unmountable NTFS volume (read-only on source)
    Recover {
        device: PathBuf,
        /// Directory to write recovered files and the JSONL manifest into
        #[arg(long)]
        output: PathBuf,
        /// Image mapfile: bad and nontried ranges are unreadable gaps, not image bytes
        #[arg(long)]
        map: Option<PathBuf>,
        /// On I/O errors, retry sector-by-sector and zero-fill bad sectors
        #[arg(long)]
        rescue: bool,
        /// With --rescue: per-read timeout in ms, 0 disables (default 5000)
        #[arg(long, requires = "rescue")]
        io_timeout_ms: Option<u64>,
        /// With --rescue: consecutive bad sectors before skipping ahead, 0 disables (default 4)
        #[arg(long, requires = "rescue")]
        skip_after: Option<u32>,
        /// With --rescue: bytes to skip once --skip-after trips (default 65536)
        #[arg(long, requires = "rescue")]
        skip_bytes: Option<u64>,
        /// Record SHA-256 of each recovered file in the manifest
        #[arg(long)]
        hash: bool,
        /// Only extract paths matching this glob (e.g. '*.jpg')
        #[arg(long)]
        include: Option<String>,
        /// Skip files larger than N bytes
        #[arg(long)]
        max_size: Option<u64>,
        /// Also attempt recovery of deleted (free) MFT records under deleted/
        #[arg(long)]
        deleted: bool,
        /// With --deleted: extract even when clusters were reused (status partial)
        #[arg(long)]
        deleted_partial: bool,
        /// Signature-carve free clusters into carved/ (JPEG/PNG/GIF/PDF/ZIP/ELF/PE/OLE/MP4/MP3/SQLite)
        #[arg(long)]
        carve: bool,
        /// With --carve: reassemble fragmented files via block-scoring ($Bitmap free clusters, or mft-unref / header-window when $Bitmap is missing)
        #[arg(long, requires = "carve")]
        fragmented: bool,
        /// With --fragmented: per-file cluster budget for reassembly (default 256)
        #[arg(long, requires = "fragmented")]
        fragmented_budget: Option<u64>,
        /// With --deleted: use $UsnJrnl/$LogFile name/parent hints for paths
        #[arg(long)]
        deleted_hints: bool,
        /// Rebuild the file tree by carving raw FILE records from the device
        /// (for volumes whose $MFT runlist itself is destroyed); status mft-carved
        #[arg(long)]
        mft_carve: bool,
        /// On MFT discovery failure, automatically fall back to MFT carving, then signature-carve free clusters
        #[arg(long)]
        auto_fallback: bool,
        /// Build the file list and write the manifest without extracting contents
        #[arg(long)]
        dry_run: bool,
        /// Ignore a prior session/manifest in --output and start over
        /// (default: resume — skip files already recovered; requires the same
        /// options and source as the original run)
        #[arg(long)]
        force_restart: bool,
        /// Scan a whole-disk image for NTFS volumes and recover each into output/vol-N/
        /// (also auto-runs when the device has no NTFS boot at LBA 0)
        #[arg(long)]
        partition_scan: bool,
        /// With --partition-scan: recover only volume index N (0-based)
        #[arg(long, requires = "partition_scan")]
        vol: Option<usize>,
    },
    /// ddrescue-style multi-pass imaging with a resumable mapfile (read-only on source)
    Image {
        source: PathBuf,
        dest: PathBuf,
        /// Mapfile tracking finished/nontried/bad ranges (reused to resume)
        #[arg(long)]
        map: PathBuf,
        #[arg(long, default_value_t = 512)]
        sector_size: u64,
        /// First-pass read block size in bytes
        #[arg(long, default_value_t = 65536)]
        block_size: u64,
        /// Per-read timeout in ms, 0 disables (default 5000)
        #[arg(long)]
        io_timeout_ms: Option<u64>,
        /// Consecutive bad sectors before skipping ahead, 0 disables (default 4)
        #[arg(long)]
        skip_after: Option<u32>,
        /// Bytes to skip once --skip-after trips (default 65536)
        #[arg(long)]
        skip_bytes: Option<u64>,
    },
    /// Probe → (optional) image → recover in one shot (read-only on source)
    Rescue {
        /// Device or image (omit to auto-pick when exactly one candidate exists)
        device: Option<PathBuf>,
        /// Directory for disk.img / disk.map / recovered files / session.json
        #[arg(long)]
        output: PathBuf,
    },
    /// Win98-style Disk Doctor TUI (cluster map + keyboard-first recovery)
    #[cfg(feature = "tui")]
    Tui {
        /// Devices to include (default: discover /dev/sd* / nvme* partitions)
        devices: Vec<PathBuf>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Info { device } => cmd_info(&device),
        Cmd::Check { device, quiet, json } => cmd_check(&device, quiet, json),
        Cmd::Fix {
            device,
            yes,
            deep,
            rescan_bad,
            force,
            dry_run,
        } => cmd_fix(&device, yes, deep, rescan_bad, force, dry_run),
        Cmd::Recover {
            device,
            output,
            map,
            rescue,
            io_timeout_ms,
            skip_after,
            skip_bytes,
            hash,
            include,
            max_size,
            deleted,
            deleted_partial,
            carve,
            fragmented,
            fragmented_budget,
            deleted_hints,
            mft_carve,
            auto_fallback,
            dry_run,
            force_restart,
            partition_scan,
            vol,
        } => cmd_recover(
            &device,
            output,
            map,
            rescue,
            recover::AdaptiveOptions::with_overrides(io_timeout_ms, skip_after, skip_bytes),
            hash,
            include,
            max_size,
            deleted,
            deleted_partial,
            carve,
            fragmented,
            fragmented_budget,
            deleted_hints,
            mft_carve,
            auto_fallback,
            dry_run,
            force_restart,
            partition_scan,
            vol,
        ),
        Cmd::Image {
            source,
            dest,
            map,
            sector_size,
            block_size,
            io_timeout_ms,
            skip_after,
            skip_bytes,
        } => cmd_image(
            source,
            dest,
            map,
            sector_size,
            block_size,
            recover::AdaptiveOptions::with_overrides(io_timeout_ms, skip_after, skip_bytes),
        ),
        Cmd::Rescue { device, output } => {
            rescue::run_rescue(device, output)?;
            Ok(())
        }
        #[cfg(feature = "tui")]
        Cmd::Tui { devices } => tui::run(devices),
    }
}

fn cmd_recover(
    path: &std::path::Path,
    output: PathBuf,
    map: Option<PathBuf>,
    rescue: bool,
    adaptive: recover::AdaptiveOptions,
    hash: bool,
    include: Option<String>,
    max_size: Option<u64>,
    deleted: bool,
    deleted_partial: bool,
    carve: bool,
    fragmented: bool,
    fragmented_budget: Option<u64>,
    deleted_hints: bool,
    mft_carve: bool,
    auto_fallback: bool,
    dry_run: bool,
    force_restart: bool,
    partition_scan: bool,
    vol: Option<usize>,
) -> Result<()> {
    crate::disk::print_vhd_note(path);
    let deleted = deleted || deleted_partial || deleted_hints;
    let make_opts = |output: PathBuf| recover::RecoverOptions {
        output,
        rescue,
        hash,
        include: include.clone(),
        max_size,
        deleted,
        deleted_partial,
        carve,
        fragmented,
        fragmented_budget,
        deleted_hints,
        mft_carve,
        auto_fallback,
        dry_run,
        adaptive: adaptive.clone(),
        resume: true,
        force_restart,
        map: map.clone(),
    };

    // Explicit --partition-scan only (do not auto-steal bootless recover paths
    // when LBA 0 is shredded — R2 bootless discovery must still run).
    if partition_scan {
        let disk = crate::disk::Disk::open_ro_payload(path)?;
        let cands: Vec<_> = recover::scan_ntfs_volumes(&disk)?
            .into_iter()
            .filter(|c| c.boot_score >= 2)
            .collect();
        if cands.is_empty() {
            anyhow::bail!("--partition-scan found no NTFS volumes on {}", path.display());
        }
        let indices: Vec<usize> = match vol {
            Some(n) => {
                if n >= cands.len() {
                    anyhow::bail!(
                        "--vol {n} out of range (found {} volume(s))",
                        cands.len()
                    );
                }
                vec![n]
            }
            None => (0..cands.len()).collect(),
        };
        println!(
            "partition-scan: {} volume(s) on {} — recovering {}",
            cands.len(),
            path.display(),
            if indices.len() == 1 {
                format!("vol-{}", indices[0])
            } else {
                format!("{} volumes into {}/vol-N/", indices.len(), output.display())
            }
        );
        for &i in &indices {
            let c = &cands[i];
            let out = output.join(format!("vol-{i}"));
            std::fs::create_dir_all(&out)?;
            let slice = out.join("volume.img");
            println!(
                "vol-{i}: extracting offset={} size={} → {}",
                c.offset,
                c.size,
                slice.display()
            );
            recover::partscan::extract_volume_slice(path, c.offset, c.size, &slice)?;
            let opts = make_opts(out);
            println!("vol-{i}: recovering {}", slice.display());
            recover::run_recover_disk(&slice, &opts)?;
        }
        return Ok(());
    }

    let opts = make_opts(output);
    let mut extras = Vec::new();
    if rescue {
        extras.push("rescue");
    }
    if mft_carve {
        extras.push("mft-carve");
    }
    if deleted {
        extras.push(if deleted_partial {
            "deleted+partial"
        } else if deleted_hints {
            "deleted+hints"
        } else {
            "deleted"
        });
    }
    if carve {
        extras.push(if fragmented {
            "carve+fragmented"
        } else {
            "carve"
        });
    }
    let suffix = if extras.is_empty() {
        String::new()
    } else {
        format!(" ({})", extras.join(", "))
    };
    println!(
        "recovering from {} → {}{}",
        path.display(),
        opts.output.display(),
        suffix
    );
    recover::run_recover_disk(path, &opts)?;
    Ok(())
}

fn cmd_image(
    source: PathBuf,
    dest: PathBuf,
    map: PathBuf,
    sector_size: u64,
    block_size: u64,
    adaptive: recover::AdaptiveOptions,
) -> Result<()> {
    let opts = recover::ImageOptions {
        source,
        dest,
        map,
        sector_size,
        block_size,
        adaptive,
    };
    println!("imaging {} → {}", opts.source.display(), opts.dest.display());
    let st = recover::run_image(&opts)?;
    println!(
        "copied {} of {} bytes | bad {} | nontried {} | map {}",
        st.finished,
        st.size,
        st.bad,
        st.nontried,
        opts.map.display()
    );
    if st.bad > 0 {
        println!("re-run the same command to retry bad ranges");
    }
    if st.stopped {
        println!("stopped early; re-run to resume");
    }
    Ok(())
}

/// One `info` row. Every label is padded to the same width so the colons
/// share one column. 19 fits the longest label ("backup boot sector") plus
/// one space.
fn info_field(label: &str, value: impl std::fmt::Display) {
    println!("{label:<19}: {value}");
}

fn cmd_info(path: &std::path::Path) -> Result<()> {
    crate::disk::print_vhd_note(path);
    let vol = match NtfsVolume::open_payload(path) {
        Ok(v) => v,
        Err(e) => {
            // Whole-disk image with no NTFS at LBA 0: list candidate volumes.
            // Require boot_score >= 2 (primary+backup agree) so random OEM
            // strings inside file data are not treated as real volumes —
            // that would make shredded-boot fixtures look "openable".
            let disk = crate::disk::Disk::open_ro_payload(path)?;
            let cands: Vec<_> = recover::scan_ntfs_volumes(&disk)?
                .into_iter()
                .filter(|c| c.boot_score >= 2)
                .collect();
            if cands.is_empty() {
                return Err(e.into());
            }
            println!(
                "device {} has no NTFS boot at LBA 0 ({e}); found {} candidate volume(s):",
                path.display(),
                cands.len()
            );
            for (i, c) in cands.iter().enumerate() {
                println!(
                    "  vol-{i}: offset={} size={} serial={:016X} score={}",
                    c.offset, c.size, c.serial, c.boot_score
                );
            }
            return Ok(());
        }
    };
    let (label, info) = volume_metadata(&vol)?;
    let b = &vol.boot;
    let cluster = b.bytes_per_cluster();
    info_field("device", vol.disk.path.display());
    info_field(
        "  type",
        if vol.disk.is_block_device() {
            "block device"
        } else {
            "image file"
        },
    );
    info_field(
        "  volume size",
        format!(
            "{} bytes ({} sectors x {} B)",
            b.total_sectors * u64::from(b.bytes_per_sector),
            b.total_sectors,
            b.bytes_per_sector
        ),
    );
    info_field("  serial number", format!("{:016X}", b.serial));
    if let Some(h) = crate::health::probe(path) {
        println!("SMART");
        if let Some(m) = &h.model {
            info_field("  model", m);
        }
        info_field("  overall", h.overall.as_str());
        if let Some(r) = h.reallocated {
            info_field("  reallocated", r);
        }
        if let Some(pnd) = h.pending {
            info_field("  pending", pnd);
        }
        if let Some(temp) = h.temperature_c {
            info_field("  temperature", format!("{temp} C"));
        }
    }
    info_field("  OEM", b.oem());
    info_field("  label", &label);
    info_field("  NTFS version", format!("{}.{}", info.major, info.minor));
    info_field(
        "cluster size",
        format!("{cluster} bytes ({} sectors)", b.sectors_per_cluster),
    );
    info_field("  total clusters", b.total_clusters());
    println!("MFT");
    info_field(
        "  first LCN",
        format!("{} (byte offset {})", b.mft_lcn, b.mft_lcn * cluster),
    );
    info_field("  record size", format!("{} bytes", vol.mft_record_size()));
    info_field(
        "  size",
        format!(
            "{} bytes ({} records)",
            vol.mft_size_bytes(),
            vol.mft_record_count()
        ),
    );
    info_field(
        "  mirror LCN",
        format!(
            "{} (byte offset {})",
            b.mft_mirr_lcn,
            b.mft_mirr_lcn * cluster
        ),
    );
    info_field(
        "index record size",
        format!("{} bytes", b.index_record_size()),
    );
    info_field(
        "backup boot sector",
        format!("byte offset {}", b.backup_boot_offset()),
    );
    let flags = if info.is_dirty() {
        "DIRTY - volume was not cleanly unmounted; chkdsk recommended"
    } else if info.chkdsk_mount_pending() {
        "chkdsk scheduled to run at next mount"
    } else {
        "clean"
    };
    info_field("volume flags", format!("{:04x} ({flags})", info.flags));
    Ok(())
}

fn cmd_check(path: &std::path::Path, quiet: bool, json: bool) -> Result<()> {
    let vol = NtfsVolume::open(path)?;
    let report = check::run_check(&vol)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let shown: Vec<_> = report
            .findings
            .iter()
            .filter(|f| !(quiet && f.severity > check::Severity::Warn))
            .collect();
        let width = shown.iter().map(|f| f.code.len()).max().unwrap_or(0) + 1;
        for f in shown {
            println!(
                "[{:7}] {:<width$}: {}",
                f.severity.label(),
                f.code,
                f.message
            );
        }
    }
    let s = &report.stats;
    println!("---");
    println!(
        "{:<9}: {} records ({} in use, {} free) | {} files, {} directories",
        "MFT", s.mft_records_total, s.mft_records_in_use, s.mft_records_free, s.files, s.directories
    );
    println!(
        "{:<9}: {} total, {} allocated per $Bitmap, {} referenced by files",
        "clusters", s.clusters_total, s.clusters_used, s.clusters_referenced
    );
    if report.has_errors {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_fix(
    path: &std::path::Path,
    yes: bool,
    deep: bool,
    rescan_bad: bool,
    force: bool,
    dry_run: bool,
) -> Result<()> {
    let vol = match NtfsVolume::open(path) {
        Ok(v) => v,
        Err(crate::error::NtfsError::BadOem { .. } | crate::error::NtfsError::BadBootSig { .. }) => {
            println!("primary boot sector is not a valid NTFS boot sector; attempting backup recovery");
            fix::repair_boot_from_backup(path, !yes)?;
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };

    let mut plan = fix::plan_fixes(&vol, /* clear_dirty: */ true, /* force: */ force)?;
    if deep {
        fix::plan_deep_fixes(&vol, &mut plan, rescan_bad)?;
    }

    // Pre-fix check: never clear the dirty flag over other real errors.
    // Structural fixes that are unconditionally safe (boot restore,
    // $MFTMirr re-sync) may still proceed.
    let report = check::run_check(&vol)?;
    let other_errors: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.severity == check::Severity::Error && f.code != "volume.dirty")
        .collect();
    let plans_clear_dirty = plan.actions.iter().any(|a| a.code == "clear-dirty");
    if !other_errors.is_empty() && plans_clear_dirty && !force {
        println!("refusing to clear the dirty flag: the volume has structural errors a dirty-flag clear cannot repair:");
        for e in &other_errors {
            println!("  [{}] {}", e.code, e.message);
        }
        println!(
            "\nThese require Windows chkdsk (or attach the disk to a Windows machine).\n\
             Structural fixes (boot sector, $MFTMirr) can still be applied with --force."
        );
        std::process::exit(2);
    }
    if !other_errors.is_empty() && !plans_clear_dirty {
        println!(
            "note: the volume has {} structural error(s) beyond what chkntfs repairs; \
             applying only the safe structural fixes",
            other_errors.len()
        );
    }

    fix::print_plan(&plan, true);
    if plan.is_empty() {
        return Ok(());
    }
    let apply = yes && !dry_run;
    if !apply {
        println!("\ndry-run: nothing written (pass --yes to apply)");
        return Ok(());
    }

    println!(
        "\nwarning: filesystem repair can destroy data; you use chkntfs at your own risk \
         (author not responsible for data loss)"
    );

    // Confirm interactively if attached to a terminal.
    if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        use std::io::Write;
        print!("apply these repairs to {}? [y/N] ", vol.disk.path.display());
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        if !line.trim().eq_ignore_ascii_case("y") {
            println!("aborted");
            return Ok(());
        }
    }

    let vol_rw = NtfsVolume::open_rw(path)?;
    let written = fix::apply_plan(&vol_rw, &plan)?;
    println!("wrote {} bytes", written);
    let vol = NtfsVolume::open(path)?;
    fix::verify(&vol)?;
    if !report_verify_clean(&vol)? {
        std::process::exit(1);
    }
    Ok(())
}

fn report_verify_clean(vol: &NtfsVolume) -> Result<bool> {
    let rep = check::run_check(vol)?;
    Ok(!rep.has_errors)
}
