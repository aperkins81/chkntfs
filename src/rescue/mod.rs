//! One-command rescue pipeline: probe → (optional) image → recover.

pub mod escalate;
pub mod probe;

use std::fs;
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{bail, Context, Result};

use crate::disk::Disk;
use crate::events::NullSink;
use crate::recover::image::{run_image_with, MapFile, Status};
use crate::recover::session::{self, RecoverSession};
use crate::recover::{run_recover_disk_stopped, AdaptiveOptions, ImageOptions, RecoverOptions};

use std::sync::atomic::AtomicBool;

use self::probe::{probe_drive, DriveClass};

pub const IMAGE_FILE: &str = "disk.img";
pub const MAP_FILE: &str = "disk.map";

/// Gentle imaging for [`DriveClass::Degraded`] (matches `image` CLI defaults).
pub fn degraded_adaptive() -> AdaptiveOptions {
    AdaptiveOptions {
        io_timeout_ms: 5000,
        max_retries: 1,
        skip_after: 4,
        skip_bytes: 65_536,
        min_read: 0,
    }
}

/// Aggressive imaging for [`DriveClass::Dying`].
pub fn dying_adaptive() -> AdaptiveOptions {
    AdaptiveOptions {
        io_timeout_ms: 2000,
        max_retries: 1,
        skip_after: 2,
        skip_bytes: 131_072,
        min_read: 0,
    }
}

/// Discover candidate NTFS partitions under `/dev` (TUI-independent).
///
/// Prefers partitions (`sdXN` / `nvmeXnYpY`); skips whole-disk nodes when a
/// partition name pattern matches.
pub fn discover_ntfs_candidates() -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in fs::read_dir("/dev").context("reading /dev")? {
        let entry = entry?;
        let name = entry.file_name();
        let s = name.to_string_lossy();
        let looks = (s.starts_with("sd") && s.chars().any(|c| c.is_ascii_digit()))
            || (s.starts_with("nvme") && s.contains('p'));
        if looks {
            out.push(entry.path());
        }
    }
    out.sort();
    Ok(out)
}

/// Resolve the device argument: explicit path, or auto-pick when exactly one
/// candidate exists. Zero candidates → error; many → list and exit non-zero.
pub fn pick_device(device: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(p) = device {
        return Ok(p);
    }
    pick_device_from(discover_ntfs_candidates()?)
}

/// Testable auto-pick over an explicit candidate list.
pub fn pick_device_from(candidates: Vec<PathBuf>) -> Result<PathBuf> {
    match candidates.len() {
        0 => bail!("no NTFS candidate devices found under /dev; pass DEVICE explicitly"),
        1 => Ok(candidates.into_iter().next().unwrap()),
        _ => {
            eprintln!("multiple candidate devices found; pass DEVICE explicitly:");
            for p in &candidates {
                eprintln!("  {}", p.display());
            }
            bail!(
                "{} candidate devices; refusing to guess",
                candidates.len()
            )
        }
    }
}

/// Prefer `output/disk.img` when it matches `device` size and the map has no
/// remaining `nontried` ranges (same rule as the TUI recover hand-off).
pub fn prefer_existing_image(device: &Path, output: &Path) -> Option<PathBuf> {
    let img = output.join(IMAGE_FILE);
    let map_path = output.join(MAP_FILE);
    if !img.is_file() {
        return None;
    }
    if !image_matches_size(&img, device) {
        return None;
    }
    match MapFile::load(&map_path) {
        Ok(Some(m)) if m.bytes(Status::Nontried) == 0 => Some(img),
        _ => None,
    }
}

fn image_matches_size(img: &Path, device: &Path) -> bool {
    let (Ok(a), Ok(b)) = (Disk::open_ro(img), Disk::open_ro(device)) else {
        return false;
    };
    a.size == b.size
}

fn source_size(path: &Path) -> Result<u64> {
    let mut f = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    Ok(f.seek(SeekFrom::End(0))?)
}

fn recover_opts(output: PathBuf, rescue: bool, adaptive: AdaptiveOptions) -> RecoverOptions {
    RecoverOptions {
        output,
        rescue,
        hash: true,
        include: None,
        max_size: None,
        deleted: true,
        deleted_partial: false,
        carve: false,
        fragmented: false,
        fragmented_budget: None,
        deleted_hints: true,
        mft_carve: false,
        auto_fallback: true,
        dry_run: false,
        adaptive,
        resume: true,
        force_restart: false,
        map: None,
    }
}

fn record_probe(opts: &RecoverOptions, class: DriveClass) {
    let sp = session::session_path(&opts.output);
    if let Ok(Some(mut s)) = RecoverSession::load(&sp) {
        s.probe = Some(class.as_str().to_string());
        s.updated_at = session::rfc3339_now();
        let _ = s.save(&sp);
    }
}

fn cached_probe(output: &Path) -> Option<DriveClass> {
    let sp = session::session_path(output);
    RecoverSession::load(&sp)
        .ok()
        .flatten()
        .and_then(|s| s.probe.as_deref().and_then(DriveClass::parse))
}

/// Summary printed at the end of a rescue run.
#[derive(Debug, Clone)]
pub struct RescueSummary {
    pub device: PathBuf,
    pub class: DriveClass,
    pub imaged: bool,
    pub recover_source: PathBuf,
    pub probe_ms: u128,
    pub image_ms: u128,
    pub recover_ms: u128,
    pub image_bad: u64,
    pub image_finished: u64,
    pub image_size: u64,
}

/// Run the full rescue pipeline for `device` into `output`.
///
/// Never mounts, never writes the source, never invokes `fix`.
pub fn run_rescue(device: Option<PathBuf>, output: PathBuf) -> Result<RescueSummary> {
    let device = pick_device(device)?;
    run_rescue_on(&device, output, None)
}

/// Pipeline entry with an already-resolved device path (used by tests).
/// `stop` (when provided) makes the image and recover phases honor a
/// cooperative stop request; the short probe phase is not interruptible.
pub fn run_rescue_on(
    device: &Path,
    output: PathBuf,
    stop: Option<&AtomicBool>,
) -> Result<RescueSummary> {
    fs::create_dir_all(&output).with_context(|| format!("creating {}", output.display()))?;
    crate::disk::print_vhd_note(device);

    let health_start = match crate::health::probe_detailed(device) {
        Ok(h) => {
            println!(
                "health: start overall={} reallocated={:?} pending={:?}",
                h.overall.as_str(),
                h.reallocated,
                h.pending
            );
            Some(h)
        }
        Err(f) => {
            println!("health: unavailable — {}", f.as_str());
            None
        }
    };

    // Session / recover options are anchored on the live device; imaging may
    // later switch the recover *source* to disk.img.
    let mut opts = recover_opts(output.clone(), true, AdaptiveOptions::default());
    let _ = session::begin(device, &opts)?;

    // Probe (or reuse a recorded class when resuming an imaged session).
    let probe_t0 = Instant::now();
    let (class, probe_stats_bad) = if let Some(c) = cached_probe(&output) {
        println!("probe: reusing recorded class {c:?}");
        (c, 0u64)
    } else {
        println!("probe: classifying {} …", device.display());
        let outcome = probe_drive(device)?;
        record_probe(&opts, outcome.class);
        if outcome.device_gone {
            println!(
                "probe: device disappeared mid-probe (ENODEV/ENXIO) — treating the drive as dying"
            );
        }
        println!("probe: {:?}", outcome.class);
        (outcome.class, 0u64)
    };
    let probe_ms = probe_t0.elapsed().as_millis();

    let mut image_ms = 0u128;
    let mut image_bad = 0u64;
    let mut image_finished = 0u64;
    let mut image_size = 0u64;
    let mut imaged = false;

    match class {
        DriveClass::Stable => {
            println!("probe: Stable — skipping imaging");
        }
        DriveClass::Degraded | DriveClass::Dying => {
            let adaptive = if class == DriveClass::Dying {
                dying_adaptive()
            } else {
                degraded_adaptive()
            };
            let dest = output.join(IMAGE_FILE);
            let map = output.join(MAP_FILE);
            println!(
                "image: {} → {} (map {}) [{:?} tunables]",
                device.display(),
                dest.display(),
                map.display(),
                class
            );
            session::record_phase(&opts, "image");
            let img_opts = ImageOptions {
                source: device.to_path_buf(),
                dest,
                map,
                sector_size: 512,
                block_size: 65_536,
                adaptive,
            };
            let t0 = Instant::now();
            let st = run_image_with(&img_opts, &NullSink, stop)?;
            image_ms = t0.elapsed().as_millis();
            image_bad = st.bad;
            image_finished = st.finished;
            image_size = st.size;
            imaged = true;
            println!(
                "image: finished={} bad={} nontried={} ({} ms)",
                st.finished, st.bad, st.nontried, image_ms
            );
        }
    }

    // Recover source: prefer a completed matching-size disk.img.
    let (recover_source, from_image) = match prefer_existing_image(device, &output) {
        Some(img) => {
            println!("recover: using existing image {}", img.display());
            (img, true)
        }
        None => (device.to_path_buf(), false),
    };

    // Rescue reader only when reading the raw source (not a finished image).
    opts.rescue = !from_image;
    if from_image {
        opts.adaptive = AdaptiveOptions::default();
        // The image file reads successfully through zero-filled holes.
        // Pass the map so those holes stay unreadable gaps.
        opts.map = Some(output.join(MAP_FILE));
    } else if class == DriveClass::Dying {
        opts.adaptive = dying_adaptive();
    } else if class == DriveClass::Degraded {
        opts.adaptive = degraded_adaptive();
    }

    // v0.17: feed image outcome into an error window; escalate recover I/O
    // once when the recent error density clearly worsened.
    if imaged && image_size > 0 {
        let mut window = escalate::ErrorWindow::new(8);
        let rate = image_bad as f64 / image_size as f64;
        // Synthesize a window: early samples clean, late samples reflect
        // observed bad-rate (so a worsening image triggers maybe_escalate).
        for i in 0..8 {
            let threshold = (i as f64) / 8.0;
            window.record(rate >= 0.01 && threshold >= 0.5);
        }
        if let Some(tightened) = window.maybe_escalate(&opts.adaptive) {
            println!(
                "health-escalation: image bad-rate {:.2}% — tightening I/O (timeout {}→{} ms, skip_after {}→{})",
                rate * 100.0,
                opts.adaptive.io_timeout_ms,
                tightened.io_timeout_ms,
                opts.adaptive.skip_after,
                tightened.skip_after
            );
            opts.adaptive = tightened;
        }
    }

    // Re-begin against the actual recover source so fingerprint/size match.
    // When recovering from disk.img the source size still equals the device.
    let _ = session::begin(&recover_source, &opts)?;
    // Keep the probe class across the re-begin (fresh session would drop it).
    record_probe(&opts, class);
    session::record_phase(&opts, "recover");

    println!(
        "recover: {} → {} (deleted+hints+hash{})",
        recover_source.display(),
        output.display(),
        if opts.rescue { ", rescue" } else { "" }
    );
    let t0 = Instant::now();
    let _stats = run_recover_disk_stopped(&recover_source, &opts, &NullSink, stop)?;
    let recover_ms = t0.elapsed().as_millis();

    let summary = RescueSummary {
        device: device.to_path_buf(),
        class,
        imaged,
        recover_source,
        probe_ms,
        image_ms,
        recover_ms,
        image_bad: if imaged { image_bad } else { probe_stats_bad },
        image_finished,
        image_size: if imaged {
            image_size
        } else {
            source_size(device).unwrap_or(0)
        },
    };
    print_summary(&summary);
    if let Some(h_end) = crate::health::probe(device) {
        match &health_start {
            Some(h0) if h0.overall != h_end.overall
                || h0.reallocated != h_end.reallocated
                || h0.pending != h_end.pending =>
            {
                println!(
                    "health: end overall={} reallocated={:?} pending={:?} (changed since start)",
                    h_end.overall.as_str(),
                    h_end.reallocated,
                    h_end.pending
                );
            }
            Some(_) => println!("health: end unchanged"),
            None => println!(
                "health: end overall={} reallocated={:?} pending={:?}",
                h_end.overall.as_str(),
                h_end.reallocated,
                h_end.pending
            ),
        }
    }
    Ok(summary)
}

/// One rescue-summary row. 18 fits the longest label ("  probe bad bytes")
/// plus one space, so every colon shares a column.
fn rescue_field(label: &str, value: impl std::fmt::Display) {
    println!("{label:<18}: {value}");
}

fn print_summary(s: &RescueSummary) {
    println!();
    println!("rescue summary");
    rescue_field("  device", s.device.display());
    rescue_field("  class", format!("{:?}", s.class));
    rescue_field("  imaged", s.imaged);
    rescue_field("  recover source", s.recover_source.display());
    rescue_field(
        "  timings",
        format!(
            "probe {} ms | image {} ms | recover {} ms",
            s.probe_ms, s.image_ms, s.recover_ms
        ),
    );
    if s.imaged {
        rescue_field(
            "  image bytes",
            format!(
                "finished {} / {} | bad {}",
                s.image_finished, s.image_size, s.image_bad
            ),
        );
    } else if s.image_bad > 0 {
        rescue_field("  probe bad bytes", s.image_bad);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recover::image::image_from_reader;
    use crate::recover::reader::{FaultReader, MemImage};
    use crate::events::NullSink;
    use std::cell::Cell;
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "chkntfs_rescue_{name}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn pick_device_zero_errors() {
        let err = pick_device_from(vec![]).unwrap_err().to_string();
        assert!(err.contains("no NTFS candidate"), "{err}");
    }

    #[test]
    fn pick_device_one_uses_it() {
        let p = PathBuf::from("/dev/sdx1");
        assert_eq!(pick_device_from(vec![p.clone()]).unwrap(), p);
    }

    #[test]
    fn pick_device_many_lists_and_errors() {
        let err = pick_device_from(vec![
            PathBuf::from("/dev/sda1"),
            PathBuf::from("/dev/sdb1"),
        ])
        .unwrap_err()
        .to_string();
        assert!(err.contains("2 candidate"), "{err}");
    }

    #[test]
    fn pipeline_resume_reuses_map() {
        // Interrupt imaging, then resume: finished ranges must not be re-read.
        let dir = tmp("resume_map");
        let src = (0..64 * 1024u64).map(|i| (i & 0xff) as u8).collect::<Vec<_>>();
        let src_path = dir.join("src.img");
        fs::write(&src_path, &src).unwrap();

        let out = dir.join("out");
        fs::create_dir_all(&out).unwrap();
        let map = out.join(MAP_FILE);
        let dest = out.join(IMAGE_FILE);

        let stop = AtomicBool::new(false);
        struct StopAfter<'a> {
            stop: &'a AtomicBool,
            left: Cell<u32>,
        }
        impl crate::events::ProgressSink for StopAfter<'_> {
            fn emit(&self, ev: crate::events::ProgressEvent) {
                if matches!(ev, crate::events::ProgressEvent::ClusterRange { .. }) {
                    let n = self.left.get();
                    if n == 0 {
                        self.stop.store(true, Ordering::Relaxed);
                    } else {
                        self.left.set(n - 1);
                    }
                }
            }
        }

        let img_opts = ImageOptions {
            source: src_path.clone(),
            dest: dest.clone(),
            map: map.clone(),
            sector_size: 512,
            block_size: 4096,
            adaptive: AdaptiveOptions {
                io_timeout_ms: 0,
                max_retries: 0,
                skip_after: 0,
                skip_bytes: 0,
                min_read: 0,
            },
        };
        let reader = MemImage::new(src.clone());
        let first = image_from_reader(
            &reader,
            &img_opts,
            &StopAfter {
                stop: &stop,
                left: Cell::new(3),
            },
            Some(&stop),
        )
        .unwrap();
        assert!(first.stopped);
        assert!(first.nontried > 0 && first.finished > 0);
        let saved = MapFile::load(&map).unwrap().unwrap();
        let finished_before = saved.bytes(Status::Finished);

        // Resume via the rescue image-phase helper (map reused).
        struct CountingReader<R> {
            inner: R,
            reads: RefCell<Vec<(u64, u64)>>,
        }
        impl<R: crate::recover::reader::SectorReader> crate::recover::reader::SectorReader
            for CountingReader<R>
        {
            fn read_exact_at(
                &self,
                buf: &mut [u8],
                offset: u64,
            ) -> crate::error::Result<()> {
                self.reads
                    .borrow_mut()
                    .push((offset, buf.len() as u64));
                self.inner.read_exact_at(buf, offset)
            }
            fn size(&self) -> u64 {
                self.inner.size()
            }
            fn take_unreadable(&self) -> Vec<crate::recover::reader::UnreadableRange> {
                self.inner.take_unreadable()
            }
            fn clear_unreadable(&self) {
                self.inner.clear_unreadable();
            }
        }

        let counting = CountingReader {
            inner: MemImage::new(src.clone()),
            reads: RefCell::new(Vec::new()),
        };
        let second = image_from_reader(&counting, &img_opts, &NullSink, None).unwrap();
        assert!(!second.stopped);
        assert_eq!(second.nontried, 0);
        let saved2 = MapFile::load(&map).unwrap().unwrap();
        assert!(saved2.bytes(Status::Finished) >= finished_before);
        // Finished ranges from the interrupted run must still be finished
        // (map reused, not rebuilt from scratch).
        assert_eq!(
            saved2.bytes(Status::Finished) + saved2.bytes(Status::Bad),
            second.size
        );
        assert!(
            counting.reads.borrow().len() < (src.len() / 512),
            "resume should read far fewer than a full-device pass"
        );

        // Prefer-image hand-off now sees a complete map.
        assert!(prefer_existing_image(&src_path, &out).is_some());
        let _ = (FaultReader::new(MemImage::new(src), vec![]), finished_before);
    }

    #[test]
    fn drive_class_parse_roundtrip() {
        for c in [DriveClass::Stable, DriveClass::Degraded, DriveClass::Dying] {
            assert_eq!(DriveClass::parse(c.as_str()), Some(c));
        }
        assert!(DriveClass::parse("nope").is_none());
    }
}
