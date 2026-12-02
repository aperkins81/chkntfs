//! File extraction from a (possibly damaged) NTFS volume.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use sha2::{Digest, Sha256};

use crate::attr::{types, AttrData, Attribute};
use crate::compress::{self, decompress_unit};
use crate::error::{NtfsError, Result};
use crate::events::{ClusterState, NullSink, ProgressEvent, ProgressSink};
use crate::filename::{FileNameAttr, NAME_DOS};
use crate::mft::MftRecord;
use crate::runlist::{self, Run};
use crate::volume::{MFT_BITMAP, MFT_ROOT};

use super::discovery::DiscoveredLayout;
use super::manifest::{
    ManifestEntry, ManifestWriter, RecoverStatus, UnreadableRangeSer,
};
use super::image::{apply_gap_map, MapFile};
use super::reader::{AdaptiveOptions, AdaptiveReader, SectorReader, UnreadableRange};

/// Volume view used only for recovery — always read-only via `SectorReader`.
pub struct RecoverVolume<R: SectorReader> {
    pub reader: R,
    pub bytes_per_sector: u16,
    pub bytes_per_cluster: u64,
    pub mft_record_size: u64,
    pub mft_runs: Vec<Run>,
    /// When Some, reads go through rescue semantics tracked here.
    rescue: bool,
}

impl RecoverVolume<crate::disk::Disk> {
    pub fn from_disk_boot(disk: crate::disk::Disk) -> Result<Self> {
        let size = disk.size();
        let mut boot_raw = vec![0u8; 512];
        disk.read_exact_at(&mut boot_raw, 0)?;
        let boot = match crate::boot::BootSector::parse(boot_raw.clone()) {
            Ok(b) => b,
            Err(_) => {
                // Probe the last few 512-byte sectors for a backup boot copy.
                // Official location is (total_sectors-1)*bps, but without a
                // primary we don't know that — scan the tail instead.
                let mut found = None;
                let mut off = size.saturating_sub(512);
                for _ in 0..8 {
                    if disk.read_exact_at(&mut boot_raw, off).is_err() {
                        break;
                    }
                    if let Ok(b) = crate::boot::BootSector::parse(boot_raw.clone()) {
                        // Reject nonsense MFT LCNs that can't exist on this disk.
                        let mft_off = b.mft_lcn.saturating_mul(b.bytes_per_cluster());
                        if mft_off + 1024 < size {
                            found = Some(b);
                            break;
                        }
                    }
                    if off < 512 {
                        break;
                    }
                    off -= 512;
                }
                found.ok_or(NtfsError::Parse(
                    "primary and backup boot sectors unreadable".into(),
                ))?
            }
        };

        let mut vol = RecoverVolume {
            reader: disk,
            bytes_per_sector: boot.bytes_per_sector,
            bytes_per_cluster: boot.bytes_per_cluster(),
            mft_record_size: boot.mft_record_size(),
            mft_runs: Vec::new(),
            rescue: false,
        };
        // Bootstrap: temporary contiguous assumption until $MFT runlist is known.
        let mft_lcn = boot.mft_lcn;
        let cluster = vol.bytes_per_cluster;
        let rec_size = vol.mft_record_size;
        vol.mft_runs = vec![Run {
            vcn: 0,
            lcn: Some(mft_lcn),
            length: ((16 * rec_size) / cluster).max(1),
        }];
        let rec0 = vol.read_record(0)?;
        let data = rec0
            .find_attr(types::DATA)?
            .ok_or(NtfsError::AttrNotFound {
                attr: types::DATA,
                wanted: "$MFT $DATA",
                record: 0,
            })?;
        match &data.data {
            AttrData::NonResident { runlist, .. } => vol.mft_runs = runlist.clone(),
            AttrData::Resident(_) => {
                return Err(NtfsError::Parse("$MFT $DATA resident".into()));
            }
        }
        Ok(vol)
    }
}

impl<R: SectorReader> RecoverVolume<R> {
    pub fn from_discovered(reader: R, layout: DiscoveredLayout) -> Self {
        Self {
            reader,
            bytes_per_sector: layout.bytes_per_sector,
            bytes_per_cluster: layout.bytes_per_cluster,
            mft_record_size: layout.mft_record_size,
            mft_runs: layout.mft_runs,
            rescue: false,
        }
    }

    /// Volume view with no MFT runlist (mft-carve mode): runlist-based
    /// `read_record` is unavailable, but the attribute read paths
    /// (`read_clustered` / `read_compressed` / `read_attr_bytes`) work off
    /// recovered geometry alone.
    pub fn from_parts(
        reader: R,
        bytes_per_sector: u16,
        bytes_per_cluster: u64,
        mft_record_size: u64,
    ) -> Self {
        Self {
            reader,
            bytes_per_sector,
            bytes_per_cluster,
            mft_record_size,
            mft_runs: Vec::new(),
            rescue: false,
        }
    }

    pub fn with_rescue(mut self, on: bool) -> Self {
        self.rescue = on;
        self
    }

    pub fn mft_record_count(&self) -> u64 {
        let clusters = runlist::total_vcn_length(&self.mft_runs);
        (clusters * self.bytes_per_cluster) / self.mft_record_size.max(1)
    }

    pub fn record_offset(&self, n: u64) -> Result<u64> {
        let cluster_size = self.bytes_per_cluster;
        let rec_size = self.mft_record_size;
        let byte_off = n * rec_size;
        let vcn = byte_off / cluster_size;
        let within = byte_off % cluster_size;
        let (lcn, run_off) = runlist::vcn_to_lcn(&self.mft_runs, vcn).ok_or(
            NtfsError::RecordOutOfRange {
                record: n,
                mft_size: clusters_to_bytes(self),
            },
        )?;
        match lcn {
            Some(lcn) => Ok(lcn * cluster_size + run_off * cluster_size + within),
            None => Err(NtfsError::Parse(format!(
                "record {n} falls in a sparse MFT region"
            ))),
        }
    }

    pub fn read_record(&self, n: u64) -> Result<MftRecord> {
        let off = self.record_offset(n)?;
        let mut buf = vec![0u8; self.mft_record_size as usize];
        self.reader.read_exact_at(&mut buf, off)?;
        MftRecord::parse(buf, self.bytes_per_sector, n)
    }

    fn read_clustered(
        &self,
        runlist: &[Run],
        size: u64,
        initialized: u64,
    ) -> Result<(Vec<u8>, Vec<UnreadableRange>)> {
        let want = size;
        let mut out = vec![0u8; want as usize];
        let cluster_size = self.bytes_per_cluster as usize;
        let mut unreadable = Vec::new();
        let mut vcn: u64 = 0;
        for run in runlist {
            let run_end_vcn = run.vcn + run.length;
            while vcn < run_end_vcn {
                if vcn * cluster_size as u64 >= want {
                    break;
                }
                if let Some(lcn) = run.lcn {
                    let src = (lcn + (vcn - run.vcn)) * cluster_size as u64;
                    let dst = vcn as usize * cluster_size;
                    let n = cluster_size.min(out.len().saturating_sub(dst));
                    if dst < out.len() && n > 0 {
                        match self.reader.read_exact_at(&mut out[dst..dst + n], src) {
                            Ok(()) => {}
                            Err(e) => {
                                if self.rescue {
                                    // Should not happen if reader is AdaptiveReader;
                                    // treat as zero-fill + partial.
                                    out[dst..dst + n].fill(0);
                                    unreadable.push(UnreadableRange {
                                        offset: src,
                                        len: n as u64,
                                    });
                                } else {
                                    return Err(e);
                                }
                            }
                        }
                    }
                }
                vcn += 1;
            }
            if vcn * cluster_size as u64 >= want {
                break;
            }
        }
        let _ = initialized;
        Ok((out, unreadable))
    }

    fn read_compressed(
        &self,
        runlist: &[Run],
        size: u64,
        initialized: u64,
        compression_unit: u16,
    ) -> Result<(Vec<u8>, Vec<UnreadableRange>, bool)> {
        let unit_bytes =
            compress::unit_size_bytes(self.bytes_per_cluster, compression_unit) as usize;
        if unit_bytes == 0 {
            return Err(NtfsError::Parse("invalid compression_unit".into()));
        }
        let unit_clusters = (unit_bytes as u64 / self.bytes_per_cluster).max(1);
        let mut out = vec![0u8; size as usize];
        let mut all_unreadable = Vec::new();
        let mut partial = false;
        let mut unit_vcn = 0u64;
        let init_bytes = initialized.min(size);
        while unit_vcn * self.bytes_per_cluster < init_bytes {
            let out_start = (unit_vcn * self.bytes_per_cluster) as usize;
            let expected = unit_bytes.min(size as usize - out_start.min(size as usize));
            if out_start >= out.len() {
                break;
            }
            let (raw, allocated, ur) =
                self.read_unit_raw_rescue(runlist, unit_vcn, unit_clusters)?;
            all_unreadable.extend(ur);
            if allocated == 0 {
                // sparse unit — already zeros
            } else if allocated == unit_clusters {
                // stored uncompressed
                let n = expected.min(raw.len()).min(out.len() - out_start);
                out[out_start..out_start + n].copy_from_slice(&raw[..n]);
            } else if raw.is_empty() {
                partial = true;
            } else {
                let mut unit_out = vec![0u8; unit_bytes];
                match decompress_unit(&mut unit_out, &raw) {
                    Ok(()) => {
                        let n = expected.min(unit_out.len()).min(out.len() - out_start);
                        out[out_start..out_start + n].copy_from_slice(&unit_out[..n]);
                    }
                    Err(_) => {
                        partial = true;
                        let n = expected.min(raw.len()).min(out.len() - out_start);
                        out[out_start..out_start + n].copy_from_slice(&raw[..n]);
                    }
                }
            }
            if !all_unreadable.is_empty() {
                partial = true;
            }
            unit_vcn += unit_clusters;
        }
        Ok((out, all_unreadable, partial))
    }

    fn read_unit_raw_rescue(
        &self,
        runlist: &[Run],
        unit_vcn: u64,
        unit_clusters: u64,
    ) -> Result<(Vec<u8>, u64, Vec<UnreadableRange>)> {
        let cluster = self.bytes_per_cluster;
        let mut buf = Vec::new();
        let mut allocated = 0u64;
        let mut unreadable = Vec::new();
        for run in runlist {
            if run.vcn + run.length <= unit_vcn || run.vcn >= unit_vcn + unit_clusters {
                continue;
            }
            let overlap_start = unit_vcn.max(run.vcn);
            let overlap_end = (unit_vcn + unit_clusters).min(run.vcn + run.length);
            if let Some(lcn) = run.lcn {
                let src = lcn * cluster + (overlap_start - run.vcn) * cluster;
                let n = ((overlap_end - overlap_start) * cluster) as usize;
                let mut chunk = vec![0u8; n];
                match self.reader.read_exact_at(&mut chunk, src) {
                    Ok(()) => {}
                    Err(e) => {
                        if self.rescue {
                            chunk.fill(0);
                            unreadable.push(UnreadableRange {
                                offset: src,
                                len: n as u64,
                            });
                        } else {
                            return Err(e);
                        }
                    }
                }
                buf.extend_from_slice(&chunk);
                allocated += overlap_end - overlap_start;
            }
        }
        Ok((buf, allocated, unreadable))
    }
}

fn clusters_to_bytes<R: SectorReader>(vol: &RecoverVolume<R>) -> u64 {
    runlist::total_vcn_length(&vol.mft_runs) * vol.bytes_per_cluster
}

#[derive(Debug, Clone)]
pub struct NameInfo {
    pub parent: u64,
    pub name: String,
}

/// Options for a recovery run.
#[derive(Debug, Clone)]
pub struct RecoverOptions {
    pub output: PathBuf,
    pub rescue: bool,
    pub hash: bool,
    pub include: Option<String>,
    pub max_size: Option<u64>,
    /// Attempt recovery of free (deleted) MFT records under `deleted/`.
    pub deleted: bool,
    /// With `deleted`: extract even when `$Bitmap` shows reused clusters.
    pub deleted_partial: bool,
    /// Signature-carve free clusters into `carved/` after the MFT pass.
    pub carve: bool,
    /// With `carve`: attempt fragmented (block-scoring) reassembly (v0.8.0).
    pub fragmented: bool,
    /// With `fragmented`: per-file cluster budget override (default 256).
    pub fragmented_budget: Option<u64>,
    /// Merge `$UsnJrnl` / `$LogFile` name/parent hints into `--deleted` recovery.
    pub deleted_hints: bool,
    /// Rebuild the file tree by carving raw FILE records from the device
    /// (R5): no usable `$MFT` needed; manifest status `mft-carved`.
    pub mft_carve: bool,
    /// On MFT discovery failure, automatically fall back to MFT carving,
    /// then signature-carve free clusters after the tree pass (v0.13).
    pub auto_fallback: bool,
    pub dry_run: bool,
    /// Adaptive rescue tunables; used only when `rescue` is true.
    pub adaptive: AdaptiveOptions,
    /// Resume a prior session in `output` (keep the manifest, skip files it
    /// already recovered). A no-op when there is no prior session.
    pub resume: bool,
    /// Discard prior session/manifest progress and start over.
    pub force_restart: bool,
    /// Image mapfile. `bad` and `nontried` ranges are unreadable gaps.
    /// `None` reads the source as-is and does not look for a sibling map.
    pub map: Option<PathBuf>,
}

/// Volume `$Bitmap` (MFT record 6) used to decide if deleted-file clusters are free.
struct VolumeBitmap {
    bits: Vec<u8>,
}

impl VolumeBitmap {
    fn load<R: SectorReader>(vol: &RecoverVolume<R>) -> Result<Self> {
        let rec = vol.read_record(MFT_BITMAP)?;
        let attr = rec
            .find_attr(types::DATA)?
            .ok_or(NtfsError::AttrNotFound {
                attr: types::DATA,
                wanted: "$Bitmap $DATA",
                record: MFT_BITMAP,
            })?;
        let (bits, _) = read_attr_bytes(vol, &attr)?;
        Ok(Self { bits })
    }

    fn is_allocated(&self, lcn: u64) -> bool {
        let byte = (lcn / 8) as usize;
        let bit = (lcn % 8) as u8;
        byte < self.bits.len() && self.bits[byte] & (1 << bit) != 0
    }

    /// True if any non-sparse cluster in `runlist` is still marked allocated.
    fn any_cluster_reused(&self, runlist: &[Run]) -> bool {
        for run in runlist {
            let Some(base) = run.lcn else {
                continue; // sparse — no physical clusters
            };
            for i in 0..run.length {
                if self.is_allocated(base + i) {
                    return true;
                }
            }
        }
        false
    }
}

fn owned_clusters_reused(bitmap: &VolumeBitmap, owned: &OwnedAttr) -> bool {
    match &owned.data {
        OwnedAttrData::Resident(_) => false,
        OwnedAttrData::NonResident { runlist, .. } => bitmap.any_cluster_reused(runlist),
    }
}

/// Adjust a successful extract entry for deleted-file recovery.
fn finalize_deleted_entry(mut entry: ManifestEntry, reused: bool) -> ManifestEntry {
    match entry.status {
        RecoverStatus::Ok => {
            if reused {
                entry.status = RecoverStatus::Partial;
                entry.reason = Some(
                    "clusters reused (extracted with --deleted-partial)".into(),
                );
            } else {
                entry.status = RecoverStatus::Deleted;
            }
        }
        RecoverStatus::Partial => {
            if reused {
                entry.reason = Some(
                    "clusters reused and/or unreadable sectors (extracted with --deleted-partial)"
                        .into(),
                );
            }
        }
        _ => {}
    }
    entry
}

pub fn run_recover_disk(path: &Path, opts: &RecoverOptions) -> anyhow::Result<super::manifest::RecoverStats> {
    run_recover_disk_with(path, opts, &NullSink)
}

pub fn run_recover_disk_with(
    path: &Path,
    opts: &RecoverOptions,
    sink: &dyn ProgressSink,
) -> anyhow::Result<super::manifest::RecoverStats> {
    run_recover_disk_stopped(path, opts, sink, None)
}

/// Expand `--auto-fallback` into the effective options for a run: the
/// contiguous signature carve always runs after the tree pass (normal or
/// mft-carved), even without an explicit `--carve`. The auto-added carve
/// is contiguous-only — a stray `fragmented` without `carve` never
/// upgrades it (pass `--carve --fragmented` for reassembly). When
/// `--carve` already ran, nothing is added.
fn with_auto_carve(opts: &RecoverOptions) -> RecoverOptions {
    let mut eff = opts.clone();
    if eff.auto_fallback && !eff.carve {
        eff.carve = true;
        eff.fragmented = false;
    }
    eff
}

/// Load `--map` when set. A missing or unreadable map is an error.
/// `None` does not look for a sibling mapfile.
fn load_gap_map(opts: &RecoverOptions) -> anyhow::Result<Option<MapFile>> {
    let Some(path) = &opts.map else {
        return Ok(None);
    };
    match MapFile::load(path)? {
        Some(map) => Ok(Some(map)),
        None => anyhow::bail!("mapfile {} not found", path.display()),
    }
}

/// As [`run_recover_disk_with`], checking `stop` between MFT records / carve
/// windows so the TUI `S` key can interrupt without discarding the manifest.
pub fn run_recover_disk_stopped(
    path: &Path,
    opts: &RecoverOptions,
    sink: &dyn ProgressSink,
    stop: Option<&AtomicBool>,
) -> anyhow::Result<super::manifest::RecoverStats> {
    let gap_map = load_gap_map(opts)?;
    // Resumable session: validate/refresh session.json before the manifest
    // is opened (errors on option/source mismatch unless --force-restart).
    if super::session::begin(path, opts)? == super::session::SessionStart::Resumed {
        eprintln!(
            "resuming session in {} (files already in the manifest will be skipped; \
             --force-restart to start over)",
            opts.output.display()
        );
    }
    // auto_fallback expands to the effective carve mode up front so every
    // tree pass below (standalone mft-carve included) gets the trailing
    // signature carve without duplicating the call sites.
    let opts = &with_auto_carve(opts);
    // R5: MFT carving is a standalone mode — the whole-device FILE-record
    // scan replaces every MFT-based path below.
    if opts.mft_carve {
        let disk = crate::disk::Disk::open_ro_payload(path)?;
        if opts.rescue {
            // Sector size is unknown until records validate; rescue at the
            // universal 512-byte granularity (never larger than the truth).
            let rescue = AdaptiveReader::new(disk, 512, opts.adaptive.clone());
            let rescue = apply_gap_map(rescue, gap_map.as_ref());
            return super::mftcarve::carve_mft_with_stop(rescue, opts, sink, stop);
        }
        let disk = apply_gap_map(disk, gap_map.as_ref());
        return super::mftcarve::carve_mft_with_stop(disk, opts, sink, stop);
    }
    let disk = crate::disk::Disk::open_ro_payload(path)?;
    // Try boot-based open first.
    let boot_result = (|| {
        let d = crate::disk::Disk::open_ro_payload(path)?;
        RecoverVolume::from_disk_boot(d)
    })();

    match boot_result {
        Ok(vol) => {
            if opts.rescue {
                let sector = vol.bytes_per_sector;
                let layout_runs = vol.mft_runs.clone();
                let bps = vol.bytes_per_sector;
                let bpc = vol.bytes_per_cluster;
                let mrs = vol.mft_record_size;
                let disk = crate::disk::Disk::open_ro_payload(path)?;
                let rescue =
                    AdaptiveReader::new(disk, u64::from(sector), opts.adaptive.clone());
                let rescue = apply_gap_map(rescue, gap_map.as_ref());
                let mut rvol = RecoverVolume {
                    reader: rescue,
                    bytes_per_sector: bps,
                    bytes_per_cluster: bpc,
                    mft_record_size: mrs,
                    mft_runs: layout_runs,
                    rescue: true,
                };
                let _ = &mut rvol;
                extract_all(&rvol, opts, sink, stop)
            } else {
                let RecoverVolume {
                    reader,
                    bytes_per_sector,
                    bytes_per_cluster,
                    mft_record_size,
                    mft_runs,
                    rescue,
                } = vol;
                let vol = RecoverVolume {
                    reader: apply_gap_map(reader, gap_map.as_ref()),
                    bytes_per_sector,
                    bytes_per_cluster,
                    mft_record_size,
                    mft_runs,
                    rescue,
                };
                extract_all(&vol, opts, sink, stop)
            }
        }
        Err(_) => {
            // Bootless discovery.
            let layout = match super::discovery::discover_mft(&disk) {
                Ok(l) => l,
                Err(e) => {
                    // v0.13 auto rescue: the MFT-walk cannot even discover a
                    // usable $MFT — instead of stopping at the hint, re-run
                    // as mft-carve (the same code path as `--mft-carve`,
                    // which then performs the effective carve pass above).
                    if opts.auto_fallback {
                        eprintln!("MFT unusable — falling back to MFT carving");
                        if opts.rescue {
                            // Sector size is unknown until records validate;
                            // rescue at the universal 512-byte granularity.
                            let rescue = AdaptiveReader::new(disk, 512, opts.adaptive.clone());
                            let rescue = apply_gap_map(rescue, gap_map.as_ref());
                            return super::mftcarve::carve_mft_with_stop(
                                rescue, opts, sink, stop,
                            );
                        }
                        let disk = apply_gap_map(disk, gap_map.as_ref());
                        return super::mftcarve::carve_mft_with_stop(disk, opts, sink, stop);
                    }
                    return Err(anyhow::anyhow!(
                        "{e}\nhint: no usable $MFT was found. Try `chkntfs recover \
                         <dev> --mft-carve` to rebuild the file tree from raw FILE \
                         records, or `chkntfs recover <dev> --carve` for signature-only \
                         recovery"
                    ));
                }
            };
            eprintln!(
                "boot sectors unreadable; discovered MFT at byte {} (cluster {}, record {})",
                layout.mft_byte_offset, layout.bytes_per_cluster, layout.mft_record_size
            );
            if opts.rescue {
                let rescue = AdaptiveReader::new(
                    disk,
                    u64::from(layout.bytes_per_sector),
                    opts.adaptive.clone(),
                );
                let rescue = apply_gap_map(rescue, gap_map.as_ref());
                let vol = RecoverVolume::from_discovered(rescue, layout).with_rescue(true);
                extract_all(&vol, opts, sink, stop)
            } else {
                let disk = apply_gap_map(disk, gap_map.as_ref());
                let vol = RecoverVolume::from_discovered(disk, layout);
                extract_all(&vol, opts, sink, stop)
            }
        }
    }
}

fn stop_requested(stop: Option<&AtomicBool>) -> bool {
    stop.is_some_and(|s| s.load(Ordering::Relaxed))
}

fn extract_all<R: SectorReader>(
    vol: &RecoverVolume<R>,
    opts: &RecoverOptions,
    sink: &dyn ProgressSink,
    stop: Option<&AtomicBool>,
) -> anyhow::Result<super::manifest::RecoverStats> {
    sink.emit(ProgressEvent::PhaseStart { name: "extract" });
    super::session::record_phase(opts, "extract");
    if !opts.dry_run {
        fs::create_dir_all(&opts.output)?;
        fs::create_dir_all(opts.output.join("lost+found"))?;
        if opts.deleted {
            fs::create_dir_all(opts.output.join("deleted"))?;
            fs::create_dir_all(opts.output.join("deleted/lost+found"))?;
        }
        if opts.carve {
            fs::create_dir_all(opts.output.join("carved"))?;
        }
    } else {
        fs::create_dir_all(&opts.output)?;
    }

    let mut manifest = ManifestWriter::for_run(&opts.output, u64::from(vol.bytes_per_sector), opts)?;
    let count = vol.mft_record_count();

    let bitmap = if opts.deleted {
        match VolumeBitmap::load(vol) {
            Ok(b) => Some(b),
            Err(e) => {
                eprintln!(
                    "warning: could not load $Bitmap for deleted-file cluster checks: {e}; \
                     treating non-resident deleted streams as reused"
                );
                None
            }
        }
    } else {
        None
    };

    // Pass 1: collect names for path reconstruction.
    // With --deleted, also index free records so deleted parent dirs still resolve.
    let mut names: HashMap<u64, NameInfo> = HashMap::new();
    let mut is_dir: HashSet<u64> = HashSet::new();
    for n in 0..count {
        if n.is_multiple_of(1024) && stop_requested(stop) {
            eprintln!("recover stopped during name scan (manifest kept; re-run to resume)");
            let (path, stats) = manifest.finish()?;
            super::session::record_phase(opts, "stopped");
            super::manifest::print_summary(&stats, &path);
            return Ok(stats);
        }
        let rec = match vol.read_record(n) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if rec.is_baad {
            continue;
        }
        if !rec.is_in_use() && !opts.deleted {
            continue;
        }
        if rec.base_record_number() != 0 && rec.base_record_number() != n {
            continue; // extension record
        }
        if rec.is_directory() {
            is_dir.insert(n);
        }
        if let Some(info) = best_file_name(&rec) {
            names.insert(n, info);
        }
    }

    let hints = if opts.deleted && opts.deleted_hints {
        let h = super::hints::collect_deleted_hints(vol, count);
        super::hints::apply_hints_to_names(&mut names, &h);
        h
    } else {
        std::collections::HashMap::new()
    };

    // Pass 2: extract live files (and deleted when requested).
    for n in 0..count {
        if stop_requested(stop) {
            eprintln!("recover stopped (manifest kept; re-run to resume)");
            let (path, stats) = manifest.finish()?;
            super::session::record_phase(opts, "stopped");
            super::manifest::print_summary(&stats, &path);
            return Ok(stats);
        }
        if n.is_multiple_of(256) {
            sink.emit(ProgressEvent::ClusterRange {
                start: n,
                count: 256.min(count.saturating_sub(n)),
                state: ClusterState::Reading,
            });
        }
        let rec = match vol.read_record(n) {
            Ok(r) => r,
            Err(e) => {
                let _ = e;
                continue;
            }
        };
        if rec.is_baad {
            continue;
        }
        let is_deleted = !rec.is_in_use();
        if is_deleted && !opts.deleted {
            continue;
        }
        if rec.base_record_number() != 0 && rec.base_record_number() != n {
            continue;
        }
        if rec.is_directory() {
            continue;
        }
        // Skip system metafiles (records 0..15) and $-prefixed names.
        if n < 16 {
            continue;
        }
        if let Some(ni) = names.get(&n) {
            if ni.name.starts_with('$') {
                continue;
            }
        }

        let base_path = reconstruct_path(n, &names, &is_dir);
        let rel_path = if is_deleted {
            format!("deleted/{base_path}")
        } else {
            base_path
        };
        if let Some(pat) = &opts.include {
            if !glob_match(pat, &rel_path)
                && !(is_deleted
                    && glob_match(pat, rel_path.strip_prefix("deleted/").unwrap_or(&rel_path)))
            {
                continue;
            }
        }

        // Reparse note (do not follow); still extract any $DATA below.
        if let Some(tag_note) = reparse_note(vol, &rec) {
            let entry = ManifestEntry {
                path: rel_path.clone(),
                mft_record: n,
                size: 0,
                status: RecoverStatus::Skipped,
                stream: None,
                sha256: None,
                unreadable: vec![],
                reason: Some(tag_note),
            };
            manifest.write_entry(&entry)?;
        }

        let streams = find_all_data_streams(vol, &rec)?;
        if streams.is_empty() {
            continue;
        }
        for (stream_name, owned) in streams {
            let out_path = match &stream_name {
                None => rel_path.clone(),
                Some(s) => format!("{}:{}", rel_path, sanitize_stream_name(s)),
            };
            if let Some(pat) = &opts.include {
                if !glob_match(pat, &out_path) && !glob_match(pat, &rel_path) {
                    continue;
                }
            }

            if manifest.already_done(&out_path, stream_name.as_deref(), n) {
                sink.emit(ProgressEvent::Stats {
                    label: "resumed-skipped",
                    value: manifest.stats.resumed_skipped,
                });
                continue;
            }

            if is_deleted {
                let reused = match &bitmap {
                    Some(bm) => owned_clusters_reused(bm, &owned),
                    // No bitmap → non-resident streams treated as reused (safe default).
                    None => matches!(owned.data, OwnedAttrData::NonResident { .. }),
                };
                if reused && !opts.deleted_partial {
                    let size = match &owned.data {
                        OwnedAttrData::Resident(d) => d.len() as u64,
                        OwnedAttrData::NonResident { size, .. } => *size,
                    };
                    let entry = ManifestEntry {
                        path: out_path,
                        mft_record: n,
                        size,
                        status: RecoverStatus::Skipped,
                        stream: stream_name,
                        sha256: None,
                        unreadable: vec![],
                        reason: Some("clusters reused".into()),
                    };
                    manifest.write_entry(&entry)?;
                    continue;
                }
                vol.reader.clear_unreadable();
                let entry = extract_owned(vol, n, &out_path, stream_name, owned, opts, false)?;
                let mut entry = finalize_deleted_entry(entry, reused);
                if let Some(hr) = super::hints::hint_reason_for(n, &hints) {
                    entry.reason = Some(match entry.reason {
                        Some(r) => format!("{r}; {hr}"),
                        None => hr,
                    });
                }
                for u in &entry.unreadable {
                    sink.emit(ProgressEvent::Bad {
                        offset: u.offset,
                        len: u.len,
                    });
                }
                sink.emit(ProgressEvent::Recovered {
                    path: entry.path.clone(),
                    bytes: entry.size,
                });
                manifest.write_entry(&entry)?;
            } else {
                vol.reader.clear_unreadable();
                let entry = extract_owned(vol, n, &out_path, stream_name, owned, opts, false)?;
                for u in &entry.unreadable {
                    sink.emit(ProgressEvent::Bad {
                        offset: u.offset,
                        len: u.len,
                    });
                }
                sink.emit(ProgressEvent::Recovered {
                    path: entry.path.clone(),
                    bytes: entry.size,
                });
                manifest.write_entry(&entry)?;
            }
        }
    }

    if opts.carve && !stop_requested(stop) {
        let (lcn, counters) = super::session::load_carve_cursor(opts);
        let resume = super::carve::CarveResume { lcn, counters };
        let _ = super::carve::carve_free_clusters_with(
            vol,
            opts,
            &mut manifest,
            sink,
            stop,
            &resume,
        )?;
    }

    let (path, stats) = manifest.finish()?;
    super::session::record_phase(
        opts,
        if stop_requested(stop) {
            "stopped"
        } else {
            "complete"
        },
    );
    super::manifest::print_summary(&stats, &path);
    Ok(stats)
}

fn extension_record_numbers<R: SectorReader>(
    vol: &RecoverVolume<R>,
    base: &MftRecord,
) -> Vec<u64> {
    let mut records = vec![base.number];
    if let Ok(Some(alist)) = base.find_attr(types::ATTRIBUTE_LIST) {
        if let Ok((blob, _)) = read_attr_bytes(vol, &alist) {
            let mut pos = 0usize;
            while pos + 24 <= blob.len() {
                let len = u16::from_le_bytes(blob[pos + 4..pos + 6].try_into().unwrap()) as usize;
                if len < 24 || pos + len > blob.len() {
                    break;
                }
                let mref = u64::from_le_bytes(blob[pos + 16..pos + 24].try_into().unwrap());
                let recn = mref & 0x0000_FFFF_FFFF_FFFF;
                if !records.contains(&recn) {
                    records.push(recn);
                }
                pos += len;
            }
        }
    }
    records
}

/// All `$DATA` streams on a base record (unnamed + named ADS).
fn find_all_data_streams<R: SectorReader>(
    vol: &RecoverVolume<R>,
    base: &MftRecord,
) -> Result<Vec<(Option<String>, OwnedAttr)>> {
    let mut out = Vec::new();
    for recn in extension_record_numbers(vol, base) {
        let rec = if recn == base.number {
            base.clone()
        } else {
            match vol.read_record(recn) {
                Ok(r) => r,
                Err(_) => continue,
            }
        };
        for attr in rec.attributes() {
            let Ok(a) = attr else { continue };
            if a.type_id != types::DATA {
                continue;
            }
            let name = if a.name.is_empty() {
                None
            } else {
                Some(a.name.clone())
            };
            out.push((name, OwnedAttr::from_attribute(&a)?));
        }
    }
    Ok(out)
}

fn reparse_note<R: SectorReader>(vol: &RecoverVolume<R>, base: &MftRecord) -> Option<String> {
    for recn in extension_record_numbers(vol, base) {
        let rec = if recn == base.number {
            base.clone()
        } else {
            vol.read_record(recn).ok()?
        };
        for attr in rec.attributes() {
            let Ok(a) = attr else { continue };
            if a.type_id != types::REPARSE_POINT {
                continue;
            }
            let data = match &a.data {
                AttrData::Resident(d) => d.to_vec(),
                AttrData::NonResident { .. } => {
                    read_attr_bytes(vol, &a).map(|(d, _)| d).unwrap_or_default()
                }
            };
            if data.len() < 8 {
                return Some("reparse point (truncated)".into());
            }
            let tag = u32::from_le_bytes(data[0..4].try_into().unwrap());
            let label = match tag {
                0xA000_000C => "symlink",
                0xA000_0003 => "mount point",
                0xA000_001D => "lx symlink",
                0x8000_0017 => "WOF",
                _ => "unknown",
            };
            return Some(format!("reparse tag=0x{tag:08X} ({label})"));
        }
    }
    None
}

pub(crate) fn sanitize_stream_name(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '/' | '\\' | '\0' | ':' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect()
}

/// Owned copy of the fields we need from an Attribute.
#[derive(Clone)]
pub(crate) struct OwnedAttr {
    pub(crate) encrypted: bool,
    pub(crate) compressed: bool,
    pub(crate) compression_unit: u16,
    pub(crate) data: OwnedAttrData,
}

#[derive(Clone)]
pub(crate) enum OwnedAttrData {
    Resident(Vec<u8>),
    NonResident {
        runlist: Vec<Run>,
        size: u64,
        initialized: u64,
    },
}

impl OwnedAttr {
    pub(crate) fn from_attribute(a: &Attribute<'_>) -> Result<Self> {
        let data = match &a.data {
            AttrData::Resident(d) => OwnedAttrData::Resident(d.to_vec()),
            AttrData::NonResident {
                runlist,
                size,
                initialized,
                compression_unit,
                ..
            } => {
                return Ok(Self {
                    encrypted: a.is_encrypted(),
                    compressed: a.is_compressed() || *compression_unit > 0,
                    compression_unit: *compression_unit,
                    data: OwnedAttrData::NonResident {
                        runlist: runlist.clone(),
                        size: *size,
                        initialized: *initialized,
                    },
                });
            }
        };
        Ok(Self {
            encrypted: a.is_encrypted(),
            compressed: false,
            compression_unit: 0,
            data,
        })
    }
}

pub(crate) fn read_attr_bytes<R: SectorReader>(
    vol: &RecoverVolume<R>,
    attr: &Attribute<'_>,
) -> Result<(Vec<u8>, Vec<UnreadableRange>)> {
    match &attr.data {
        AttrData::Resident(d) => Ok((d.to_vec(), vec![])),
        AttrData::NonResident {
            runlist,
            size,
            initialized,
            compression_unit,
            ..
        } => {
            if attr.is_encrypted() {
                return Err(NtfsError::Parse("encrypted".into()));
            }
            if attr.is_compressed() || *compression_unit > 0 {
                let (data, ur, _) =
                    vol.read_compressed(runlist, *size, *initialized, *compression_unit)?;
                Ok((data, ur))
            } else {
                vol.read_clustered(runlist, *size, *initialized)
            }
        }
    }
}

pub(crate) fn extract_owned<R: SectorReader>(
    vol: &RecoverVolume<R>,
    n: u64,
    rel_path: &str,
    stream_name: Option<String>,
    owned: OwnedAttr,
    opts: &RecoverOptions,
    carved: bool,
) -> anyhow::Result<ManifestEntry> {
    let stream = stream_name.clone();
    if owned.encrypted {
        return Ok(ManifestEntry {
            path: rel_path.into(),
            mft_record: n,
            size: 0,
            status: RecoverStatus::Encrypted,
            stream,
            sha256: None,
            unreadable: vec![],
            reason: Some("encrypted stream (not extracted)".into()),
        });
    }

    let size = match &owned.data {
        OwnedAttrData::Resident(d) => d.len() as u64,
        OwnedAttrData::NonResident { size, .. } => *size,
    };
    if let Some(max) = opts.max_size {
        if size > max {
            return Ok(ManifestEntry {
                path: rel_path.into(),
                mft_record: n,
                size,
                status: RecoverStatus::Skipped,
                stream,
                sha256: None,
                unreadable: vec![],
                reason: Some(format!("exceeds --max-size {max}")),
            });
        }
    }

    if opts.dry_run {
        return Ok(ManifestEntry {
            path: rel_path.into(),
            mft_record: n,
            size,
            status: if carved {
                RecoverStatus::MftCarved
            } else {
                RecoverStatus::Ok
            },
            stream,
            sha256: None,
            unreadable: vec![],
            reason: Some("dry-run (not extracted)".into()),
        });
    }

    let data_result = match &owned.data {
        OwnedAttrData::Resident(d) => Ok((d.clone(), vec![], false)),
        OwnedAttrData::NonResident {
            runlist,
            size,
            initialized,
        } => {
            if owned.compressed {
                vol.read_compressed(runlist, *size, *initialized, owned.compression_unit)
            } else {
                vol.read_clustered(runlist, *size, *initialized)
                    .map(|(d, u)| {
                        let partial = !u.is_empty();
                        (d, u, partial)
                    })
            }
        }
    };

    let (data, mut unreadable, mut partial) = match data_result {
        Ok(t) => t,
        Err(e) => {
            return Ok(ManifestEntry {
                path: rel_path.into(),
                mft_record: n,
                size,
                status: RecoverStatus::Failed,
                stream,
                sha256: None,
                unreadable: vec![],
                reason: Some(e.to_string()),
            });
        }
    };
    unreadable.extend(vol.reader.take_unreadable());
    if !unreadable.is_empty() {
        partial = true;
    }

    let mut data = data;
    if data.len() as u64 > size {
        data.truncate(size as usize);
    } else if (data.len() as u64) < size {
        data.resize(size as usize, 0);
    }

    let sha = if opts.hash {
        let mut h = Sha256::new();
        h.update(&data);
        Some(format!("{:x}", h.finalize()))
    } else {
        None
    };

    let dest = unique_path(&opts.output, rel_path);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    write_file_sparse(&dest, &data, &owned)?;

    let status = if partial {
        RecoverStatus::Partial
    } else if carved {
        RecoverStatus::MftCarved
    } else {
        RecoverStatus::Ok
    };

    Ok(ManifestEntry {
        path: rel_path.into(),
        mft_record: n,
        size,
        status,
        stream,
        sha256: sha,
        unreadable: unreadable.iter().map(UnreadableRangeSer::from).collect(),
        reason: if partial {
            Some("one or more sectors unreadable (zero-filled)".into())
        } else if carved {
            Some(
                "mft-carved: tree rebuilt from raw FILE records; \
                 numbering/content may be stale"
                    .into(),
            )
        } else {
            None
        },
    })
}

fn write_file_sparse(path: &Path, data: &[u8], owned: &OwnedAttr) -> io::Result<()> {
    // For sparse attributes, punch holes where runs of zeros span a full cluster —
    // simpler approach: write the full buffer (correct content). Sparse hole
    // preservation is best-effort via seeking over zero runs ≥ 4KiB.
    if !matches!(owned.data, OwnedAttrData::NonResident { .. }) {
        return fs::write(path, data);
    }
    let mut f = File::create(path)?;
    let mut i = 0usize;
    const HOLE: usize = 4096;
    while i < data.len() {
        if data[i] == 0 {
            let mut j = i;
            while j < data.len() && data[j] == 0 {
                j += 1;
            }
            if j - i >= HOLE {
                f.set_len((j) as u64)?;
                use std::io::Seek;
                f.seek(std::io::SeekFrom::Start(j as u64))?;
                i = j;
                continue;
            }
        }
        // Write a contiguous non-hole (or short zero) stretch.
        let mut j = i;
        while j < data.len() {
            if data[j] == 0 {
                let mut k = j;
                while k < data.len() && data[k] == 0 {
                    k += 1;
                }
                if k - j >= HOLE {
                    break;
                }
                j = k;
            } else {
                j += 1;
            }
        }
        f.write_all(&data[i..j])?;
        i = j;
    }
    Ok(())
}

fn best_file_name(rec: &MftRecord) -> Option<NameInfo> {
    let mut best: Option<(u8, NameInfo)> = None; // prefer non-DOS
    for attr in rec.attributes() {
        let Ok(a) = attr else { continue };
        if a.type_id != types::FILE_NAME {
            continue;
        }
        let AttrData::Resident(d) = &a.data else {
            continue;
        };
        let Ok(fnm) = FileNameAttr::parse(d) else {
            continue;
        };
        if fnm.name.is_empty() {
            continue;
        }
        let rank = if fnm.name_type == NAME_DOS { 0 } else { 1 };
        let info = NameInfo {
            parent: fnm.parent_record,
            name: fnm.name,
        };
        match &best {
            None => best = Some((rank, info)),
            Some((r, _)) if rank > *r => best = Some((rank, info)),
            _ => {}
        }
    }
    best.map(|(_, i)| i)
}

fn reconstruct_path(
    n: u64,
    names: &HashMap<u64, NameInfo>,
    is_dir: &HashSet<u64>,
) -> String {
    let Some(info) = names.get(&n) else {
        return format!("lost+found/record_{n}");
    };

    let mut chain = Vec::new();
    let mut cur = n;
    let mut seen = HashSet::new();
    while let Some(ni) = names.get(&cur) {
        if !seen.insert(cur) {
            return format!(
                "lost+found/record_{n}.{}",
                extension_hint(&info.name)
            );
        }
        chain.push(sanitize_name(&ni.name));
        if ni.parent == MFT_ROOT {
            break;
        }
        if ni.parent == cur || !names.contains_key(&ni.parent) {
            return format!("lost+found/{}", sanitize_name(&info.name));
        }
        if !is_dir.contains(&ni.parent) && ni.parent != MFT_ROOT {
            return format!("lost+found/{}", sanitize_name(&info.name));
        }
        cur = ni.parent;
    }
    chain.reverse();
    if chain.is_empty() {
        return format!("lost+found/record_{n}");
    }
    chain.join("/")
}

fn extension_hint(name: &str) -> &str {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("bin")
}

pub(crate) fn sanitize_name(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | '\0' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    if s.is_empty() || s == "." || s == ".." {
        s = format!("unnamed_{}", s.len());
    }
    s
}

fn unique_path(root: &Path, rel: &str) -> PathBuf {
    let dest = root.join(rel);
    if !dest.exists() {
        return dest;
    }
    let parent = dest.parent().unwrap_or(root);
    let stem = dest
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let ext = dest
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{e}"))
        .unwrap_or_default();
    for i in 1..10000 {
        let candidate = parent.join(format!("{stem}.{i}{ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    dest
}

/// Minimal glob: `*` and `?`, matched against full relative path.
pub(crate) fn glob_match(pat: &str, path: &str) -> bool {
    fn rec(p: &[u8], s: &[u8]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(b'*'), _) => {
                for i in 0..=s.len() {
                    if rec(&p[1..], &s[i..]) {
                        return true;
                    }
                }
                false
            }
            (Some(b'?'), Some(_)) => rec(&p[1..], &s[1..]),
            (Some(a), Some(b)) if a == b => rec(&p[1..], &s[1..]),
            _ => false,
        }
    }
    rec(pat.as_bytes(), path.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recover::reader::{FaultReader, RescueReader, SectorReader};

    #[test]
    fn sanitize_strips_slashes() {
        assert_eq!(sanitize_name("a/b\nc"), "a_b_c");
    }

    #[test]
    fn glob_basic() {
        assert!(glob_match("*.txt", "foo.txt"));
        assert!(glob_match("dir/*", "dir/a"));
        assert!(!glob_match("*.txt", "foo.bin"));
    }

    #[test]
    fn stream_name_sanitizes() {
        assert_eq!(sanitize_stream_name("a:b/c"), "a_b_c");
    }

    #[test]
    fn bitmap_detects_free_and_reused() {
        // Cluster 0 free, 1 allocated, 8 allocated.
        let bm = VolumeBitmap {
            bits: vec![0b0000_0010, 0b0000_0001],
        };
        assert!(!bm.is_allocated(0));
        assert!(bm.is_allocated(1));
        assert!(!bm.is_allocated(2));
        assert!(bm.is_allocated(8));

        let free_run = [Run {
            vcn: 0,
            lcn: Some(0),
            length: 1,
        }];
        let reused_run = [Run {
            vcn: 0,
            lcn: Some(1),
            length: 1,
        }];
        let sparse_run = [Run {
            vcn: 0,
            lcn: None,
            length: 4,
        }];
        assert!(!bm.any_cluster_reused(&free_run));
        assert!(bm.any_cluster_reused(&reused_run));
        assert!(!bm.any_cluster_reused(&sparse_run));
    }

    #[test]
    fn reconstruct_deleted_falls_back_to_lost_found() {
        let names = HashMap::new();
        let is_dir = HashSet::new();
        assert_eq!(
            reconstruct_path(42, &names, &is_dir),
            "lost+found/record_42"
        );
    }

    #[test]
    fn finalize_deleted_status() {
        let ok = ManifestEntry {
            path: "deleted/a.txt".into(),
            mft_record: 1,
            size: 3,
            status: RecoverStatus::Ok,
            stream: None,
            sha256: None,
            unreadable: vec![],
            reason: None,
        };
        let d = finalize_deleted_entry(ok.clone(), false);
        assert_eq!(d.status, RecoverStatus::Deleted);
        let p = finalize_deleted_entry(ok, true);
        assert_eq!(p.status, RecoverStatus::Partial);
        assert!(p.reason.unwrap().contains("reused"));
    }

    fn find_unnamed_data_test<R: SectorReader>(
        vol: &RecoverVolume<R>,
        base: &MftRecord,
    ) -> Result<Option<OwnedAttr>> {
        for (name, attr) in find_all_data_streams(vol, base)? {
            if name.is_none() {
                return Ok(Some(attr));
            }
        }
        Ok(None)
    }

    #[test]
    fn rescue_marks_partial_when_data_cluster_faults() {
        let path = Path::new("tests/fixtures/pop.img");
        if !path.exists() {
            eprintln!("skip: pop.img not built");
            return;
        }
        let disk = crate::disk::Disk::open_ro_payload(path).unwrap();
        let vol = RecoverVolume::from_disk_boot(
            crate::disk::Disk::open_ro_payload(path).unwrap(),
        )
        .unwrap();
        // Find first user file with non-resident data and fault its first cluster.
        let mut fault_off = None;
        let count = vol.mft_record_count();
        for n in 16..count.min(256) {
            let Ok(rec) = vol.read_record(n) else { continue };
            if !rec.is_in_use() || rec.is_directory() || rec.is_baad {
                continue;
            }
            let Ok(Some(attr)) = find_unnamed_data_test(&vol, &rec) else {
                continue;
            };
            let OwnedAttrData::NonResident { runlist, size, .. } = attr.data else {
                continue;
            };
            if size < vol.bytes_per_cluster || runlist.is_empty() {
                continue;
            }
            if let Some(lcn) = runlist[0].lcn {
                fault_off = Some(lcn * vol.bytes_per_cluster);
                break;
            }
        }
        let fault_off = fault_off.expect("need a non-resident file in pop.img");
        let bps = vol.bytes_per_sector;
        let bpc = vol.bytes_per_cluster;
        let mrs = vol.mft_record_size;
        let runs = vol.mft_runs.clone();
        let fault = FaultReader::new(disk, vec![(fault_off, fault_off + 512)]);
        let rescue = RescueReader::new(fault, u64::from(bps));
        let rvol = RecoverVolume {
            reader: rescue,
            bytes_per_sector: bps,
            bytes_per_cluster: bpc,
            mft_record_size: mrs,
            mft_runs: runs,
            rescue: true,
        };
        let out = std::env::temp_dir().join("chkntfs_rescue_test");
        let _ = fs::remove_dir_all(&out);
        let opts = RecoverOptions {
            output: out.clone(),
            rescue: true,
            hash: false,
            include: None,
            max_size: None,
            deleted: false,
            deleted_partial: false,
            carve: false,
            fragmented: false,
            fragmented_budget: None,
            deleted_hints: false,
            mft_carve: false,
            auto_fallback: false,
            dry_run: false,
            adaptive: Default::default(),
            resume: false,
            force_restart: false,
            map: None,
        };
        let stats = extract_all(&rvol, &opts, &NullSink, None).unwrap();
        assert!(
            stats.partial > 0,
            "expected at least one partial file, got stats extracted={} partial={}",
            stats.extracted,
            stats.partial
        );
        // Manifest should mention unreadable ranges.
        let man = fs::read_to_string(out.join("recover-manifest.jsonl")).unwrap();
        assert!(man.contains("unreadable") || man.contains("partial"));
        let _ = fs::remove_dir_all(&out);
    }

    // ---- --auto-fallback (v0.13 auto rescue) ----

    fn disk_opts(out: &Path, mft_carve: bool, auto_fallback: bool) -> RecoverOptions {
        RecoverOptions {
            output: out.to_path_buf(),
            rescue: false,
            hash: false,
            include: None,
            max_size: None,
            deleted: false,
            deleted_partial: false,
            carve: false,
            fragmented: false,
            fragmented_budget: None,
            deleted_hints: false,
            mft_carve,
            auto_fallback,
            dry_run: false,
            adaptive: Default::default(),
            resume: true,
            force_restart: false,
            map: None,
        }
    }

    /// R3a/R5-style damaged copy of pop.img built in memory: the `$MFT` head
    /// (record 0 with its `$DATA` runlist plus the other system records) and
    /// a mid-range window of user records are zeroed, so both the boot-based
    /// open and bootless discovery fail — the exact condition
    /// `--auto-fallback` exists for. The source fixture itself is only read.
    fn mft_shredded_image(src: &Path) -> Vec<u8> {
        let mut img = fs::read(src).unwrap();
        let bps = u64::from(u16::from_le_bytes(img[0x0B..0x0D].try_into().unwrap()));
        let spc = img[0x0D] as u64;
        let mft_lcn = u64::from_le_bytes(img[0x30..0x38].try_into().unwrap());
        let mft_off = (mft_lcn * bps * spc) as usize;
        let shred = |img: &mut [u8], from: usize, len: usize| {
            let end = (from + len).min(img.len());
            if from < end {
                img[from..end].fill(0);
            }
        };
        // Head shred: records 0..~15 — kills the $MFT runlist itself (R5).
        shred(&mut img, mft_off, 16 * 1024);
        // Mid-range shred (R3a-style): a handful of user records.
        shred(&mut img, mft_off + 64 * 1024, 4 * 1024);
        img
    }

    /// Sorted `(path, status)` pairs for manifest entries outside `carved/`
    /// (the auto-fallback run adds signature-carve entries on top of the
    /// tree, which have no equivalent in an explicit `--mft-carve` run).
    fn manifest_tree_entries(out: &Path) -> Vec<(String, String)> {
        let text = fs::read_to_string(out.join("recover-manifest.jsonl")).unwrap();
        let mut v: Vec<(String, String)> = text
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter_map(|e| {
                let path = e["path"].as_str()?;
                if path.starts_with("carved/") {
                    return None;
                }
                Some((path.to_string(), e["status"].as_str()?.to_string()))
            })
            .collect();
        v.sort();
        v
    }

    #[test]
    fn auto_fallback_matches_explicit_mft_carve_on_shredded_fixture() {
        let src = Path::new("tests/fixtures/pop.img");
        if !src.exists() {
            eprintln!("skip: pop.img not built");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("chkntfs_auto_fb_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let damaged = dir.join("mftshred.img");
        fs::write(&damaged, mft_shredded_image(src)).unwrap();

        // Reference run: explicit --mft-carve.
        let out_a = dir.join("explicit");
        let stats_a = run_recover_disk(&damaged, &disk_opts(&out_a, true, false)).unwrap();
        // Auto run: --auto-fallback only (discovery fails → mft-carve, then
        // the contiguous signature carve runs as the expanded mode).
        let out_b = dir.join("auto");
        let stats_b = run_recover_disk(&damaged, &disk_opts(&out_b, false, true)).unwrap();

        assert!(stats_a.mft_carved > 0, "fixture must yield carved tree entries");
        assert_eq!(stats_a.mft_carved, stats_b.mft_carved);
        assert_eq!(stats_a.mft_ref_matched, stats_b.mft_ref_matched);
        assert_eq!(stats_a.mft_synthetic, stats_b.mft_synthetic);
        // Identical tree (paths + statuses); carved/ entries from the auto
        // run's post-tree carve pass are excluded by the helper above.
        assert_eq!(
            manifest_tree_entries(&out_a),
            manifest_tree_entries(&out_b),
            "auto-fallback must reproduce the explicit --mft-carve tree"
        );

        // Resume stability: re-running the same --auto-fallback command is
        // accepted against its own session (fingerprint = mode union) and
        // skips the files the first run already recovered.
        let stats_b2 = run_recover_disk(&damaged, &disk_opts(&out_b, false, true)).unwrap();
        assert!(stats_b2.resumed_skipped >= stats_b.mft_carved);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_fallback_off_keeps_recovery_hint() {
        let src = Path::new("tests/fixtures/pop.img");
        if !src.exists() {
            eprintln!("skip: pop.img not built");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("chkntfs_auto_hint_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let damaged = dir.join("mftshred.img");
        fs::write(&damaged, mft_shredded_image(src)).unwrap();

        let out = dir.join("out");
        let err = run_recover_disk(&damaged, &disk_opts(&out, false, false))
            .unwrap_err()
            .to_string();
        assert!(err.contains("hint: no usable $MFT was found"), "{err}");
        assert!(err.contains("--mft-carve"), "{err}");
        assert!(!out.join("recover-manifest.jsonl").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_fallback_runs_carve_after_normal_tree_pass() {
        let src = Path::new("tests/fixtures/pop.img");
        if !src.exists() {
            eprintln!("skip: pop.img not built");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("chkntfs_auto_carve_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let out = dir.join("out");

        let stats = run_recover_disk(src, &disk_opts(&out, false, true)).unwrap();
        assert!(
            stats.extracted > 0,
            "tree pass must recover the healthy fixture"
        );
        assert!(
            out.join("carved").is_dir(),
            "auto-fallback must run the carve pass after the tree pass"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recover_without_map_ignores_a_sibling_mapfile() {
        let dir = std::env::temp_dir().join(format!(
            "chkntfs_recover_no_map_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("disk.img");
        fs::write(&src, vec![0u8; 4096]).unwrap();
        fs::write(dir.join("disk.map"), b"garbage\n").unwrap();
        let err = run_recover_disk(&src, &disk_opts(&dir.join("out"), false, false))
            .unwrap_err()
            .to_string();
        assert!(
            !err.contains("mapfile"),
            "recover without --map must not read a sibling map: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recover_map_missing_or_unreadable_is_an_error() {
        let dir = std::env::temp_dir().join(format!(
            "chkntfs_recover_bad_map_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("disk.img");
        fs::write(&src, vec![0u8; 4096]).unwrap();

        let mut opts = disk_opts(&dir.join("out"), false, false);
        opts.map = Some(dir.join("missing.map"));
        let missing = run_recover_disk(&src, &opts).unwrap_err().to_string();
        assert!(
            missing.contains("not found"),
            "missing map must fail: {missing}"
        );

        let bad = dir.join("bad.map");
        fs::write(&bad, b"garbage\n").unwrap();
        opts.map = Some(bad);
        let unread = run_recover_disk(&src, &opts).unwrap_err().to_string();
        assert!(
            unread.contains("mapfile"),
            "unreadable map must fail: {unread}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
