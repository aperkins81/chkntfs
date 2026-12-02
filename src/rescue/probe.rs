//! Drive health probing for the auto-rescue pipeline (v0.13).
//!
//! [`probe_reader_outcome`] samples a source through a short-timeout
//! [`AdaptiveReader`] — boot sector, first `$MFT` sectors, 8 scattered sample
//! sectors, and a 1 MiB sequential tail — and classifies the drive:
//!
//! * [`DriveClass::Stable`]   — 0 errors, no timeout trips
//! * [`DriveClass::Degraded`] — a sector recovered after a retry, or a read
//!   that stalled past the timeout but answered
//! * [`DriveClass::Dying`]    — any hard (unrecovered) error, or more than 2
//!   timeout trips
//!
//! A read failing with ENODEV (19) / ENXIO (6) means the *device vanished*
//! mid-probe (unplug / USB yank): the outcome reports [`DriveClass::Dying`]
//! with `device_gone: true` — a distinct device-disappeared reason, never
//! counted as a stall or an ordinary EIO hard error.

use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::boot::BootSector;
use crate::disk::Disk;
use crate::error::Result;
use crate::recover::reader::{AdaptiveOptions, AdaptiveReader, SectorReader, UnreadableRange};

/// Wall-clock budget per probe read (short: a healthy drive answers fast).
pub const PROBE_TIMEOUT_MS: u64 = 1500;
/// Sequential tail the probe reads (1 MiB, or the whole source if smaller).
const TAIL_BYTES: u64 = 1024 * 1024;
/// The tail is read in 64 KiB chunks so a fault demotes to sector retries.
const TAIL_CHUNK: u64 = 64 * 1024;
/// How many bytes of `$MFT` the probe reads when the boot sector parses.
const MFT_PROBE_BYTES: u64 = 4096;
const SECTOR: u64 = 512;
/// More than this many timeout trips means a dying drive.
const TRIPS_DYING: u32 = 2;

/// Probe classification used by the rescue pipeline to pick imaging
/// parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DriveClass {
    /// 0 errors, no timeout trips — read the source directly.
    Stable,
    /// At least one sector needed a retry (or stalled past the timeout) —
    /// image with gentle adaptive rescue parameters.
    Degraded,
    /// Hard errors or repeated stalls — image with aggressive parameters.
    Dying,
}

impl DriveClass {
    pub fn as_str(self) -> &'static str {
        match self {
            DriveClass::Stable => "stable",
            DriveClass::Degraded => "degraded",
            DriveClass::Dying => "dying",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "stable" | "Stable" => Some(DriveClass::Stable),
            "degraded" | "Degraded" => Some(DriveClass::Degraded),
            "dying" | "Dying" => Some(DriveClass::Dying),
            _ => None,
        }
    }
}

impl std::fmt::Display for DriveClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Probe classification plus the distinct device-disappeared reason.
/// ENODEV (19) / ENXIO (6) reads mean the drive vanished mid-probe —
/// classified [`DriveClass::Dying`] with `device_gone: true`, unlike EIO
/// hard errors or timeout stalls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub class: DriveClass,
    /// True when a read failed with ENODEV/ENXIO: the device disappeared.
    pub device_gone: bool,
}

/// ENODEV (19) / ENXIO (6): the device disappeared mid-probe (unplug /
/// USB yank) — a distinct device-gone reason, not a stall and not an
/// ordinary EIO hard error. Classification is shared with the rest of the
/// crate via `crate::ioerr::IoClass::DeviceGone`.
fn is_device_gone(e: &crate::error::NtfsError) -> bool {
    matches!(
        e,
        crate::error::NtfsError::Io { source, .. }
            if crate::ioerr::classify_io_error(source) == crate::ioerr::IoClass::DeviceGone
    )
}

/// Probe a block device or image file with the standard short timeout.
/// The outcome distinguishes a vanished device (ENODEV/ENXIO) from
/// ordinary EIO errors and timeout stalls.
pub fn probe_drive(path: &Path) -> anyhow::Result<ProbeOutcome> {
    let disk = Disk::open_ro_payload(path)?;
    Ok(probe_reader_outcome(disk, PROBE_TIMEOUT_MS))
}

/// Classification rule (matrix unit-tested on its own): a vanished device,
/// any hard error, or more than [`TRIPS_DYING`] timeout trips is
/// [`DriveClass::Dying`]; anything that needed a retry or stalled once is
/// [`DriveClass::Degraded`]; only a flawless probe is
/// [`DriveClass::Stable`].
pub(crate) fn classify(
    hard_error: bool,
    recovered_after_retry: bool,
    trips: u32,
    device_gone: bool,
) -> DriveClass {
    if device_gone || hard_error || trips > TRIPS_DYING {
        DriveClass::Dying
    } else if recovered_after_retry || trips > 0 {
        DriveClass::Degraded
    } else {
        DriveClass::Stable
    }
}

/// The 8 scattered sample-sector offsets: `size*i/9` aligned down to a
/// sector, de-duplicated, stopping once a sample would read past the end.
pub(crate) fn sample_offsets(size: u64) -> Vec<u64> {
    let mut out = Vec::new();
    for i in 1..=8u64 {
        let off = (size * i / 9) & !(SECTOR - 1);
        if off + SECTOR > size {
            break;
        }
        if out.last() == Some(&off) {
            continue;
        }
        out.push(off);
    }
    out
}

/// Probe a source through a short-timeout adaptive reader and classify it.
pub fn probe_reader_outcome<R: SectorReader + Send + Sync + 'static>(
    reader: R,
    timeout_ms: u64,
) -> ProbeOutcome {
    let size = reader.size();
    let (instrument, stats) = ProbeReader::new(reader, timeout_ms);
    let opts = AdaptiveOptions {
        io_timeout_ms: timeout_ms,
        max_retries: 2,
        // No skip-ahead: the probe must not pre-judge regions as dead.
        skip_after: 0,
        skip_bytes: 0,
        min_read: 0,
    };
    let adaptive = AdaptiveReader::new(instrument, SECTOR, opts);
    let mut bad: Vec<UnreadableRange> = Vec::new();
    let vanished = ProbeOutcome {
        class: DriveClass::Dying,
        device_gone: true,
    };

    // Boot sector (kept around to locate $MFT). A vanished device aborts
    // the probe immediately: no stall counting, no further reads.
    let mut boot = vec![0u8; SECTOR.min(size) as usize];
    if let Err(e) = adaptive.read_exact_at(&mut boot, 0) {
        if is_device_gone(&e) {
            return vanished;
        }
    }
    bad.extend(adaptive.take_unreadable());
    if let Ok(b) = BootSector::parse(boot) {
        let mft_off = b.mft_lcn.saturating_mul(b.bytes_per_cluster());
        if mft_off < size
            && probe_read(
                &adaptive,
                &mut bad,
                mft_off,
                MFT_PROBE_BYTES.min(size - mft_off),
            )
        {
            return vanished;
        }
    }
    for off in sample_offsets(size) {
        if probe_read(&adaptive, &mut bad, off, SECTOR) {
            return vanished;
        }
    }
    // 1 MiB sequential tail.
    let start = size - TAIL_BYTES.min(size);
    let mut pos = start;
    while pos < size {
        let len = TAIL_CHUNK.min(size - pos);
        if probe_read(&adaptive, &mut bad, pos, len) {
            return vanished;
        }
        pos += len;
    }

    let hard_error = !bad.is_empty();
    let failures = stats.failures();
    let trips = stats.trips();
    // A failing read whose range is not (fully) unreadable in the end was
    // recovered by the sector-by-sector retry ladder.
    let recovered = failures
        .iter()
        .any(|&(off, len)| overlap(&bad, off, len) < len);
    ProbeOutcome {
        class: classify(hard_error, recovered, trips, false),
        device_gone: false,
    }
}

/// One probe read: records unreadable ranges and returns `true` when the
/// device vanished (ENODEV/ENXIO) mid-probe.
fn probe_read<R: SectorReader + Send + Sync + 'static>(
    reader: &AdaptiveReader<ProbeReader<R>>,
    bad: &mut Vec<UnreadableRange>,
    offset: u64,
    len: u64,
) -> bool {
    if len == 0 {
        return false;
    }
    let mut buf = vec![0u8; len as usize];
    let gone = match reader.read_exact_at(&mut buf, offset) {
        Err(e) => is_device_gone(&e),
        Ok(()) => false,
    };
    bad.extend(reader.take_unreadable());
    gone
}

/// Bytes of `[off, off+len)` covered by an unreadable range.
fn overlap(bad: &[UnreadableRange], off: u64, len: u64) -> u64 {
    let end = off + len;
    bad.iter()
        .map(|r| {
            let s = r.offset.max(off);
            let e = (r.offset + r.len).min(end);
            e.saturating_sub(s)
        })
        .sum()
}

/// Counters shared between the probe and the reader wrapped inside the
/// adaptive stack (worker threads hold the inner reader via `Arc`).
#[derive(Default)]
struct ProbeStats {
    timeout: Duration,
    failures: Mutex<Vec<(u64, u64)>>,
    trips: AtomicU32,
}

impl ProbeStats {
    fn failures(&self) -> Vec<(u64, u64)> {
        self.failures.lock().unwrap().clone()
    }

    fn trips(&self) -> u32 {
        self.trips.load(Ordering::Relaxed)
    }
}

/// Instruments the source: records failed reads (for recovered-after-retry
/// detection) and reads that stalled past the timeout budget.
struct ProbeReader<R> {
    inner: R,
    stats: Arc<ProbeStats>,
}

impl<R: SectorReader> ProbeReader<R> {
    fn new(inner: R, timeout_ms: u64) -> (Self, Arc<ProbeStats>) {
        let stats = Arc::new(ProbeStats {
            timeout: Duration::from_millis(timeout_ms),
            failures: Mutex::new(Vec::new()),
            trips: AtomicU32::new(0),
        });
        (
            Self {
                inner,
                stats: Arc::clone(&stats),
            },
            stats,
        )
    }
}

impl<R: SectorReader> SectorReader for ProbeReader<R> {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
        let start = Instant::now();
        let r = self.inner.read_exact_at(buf, offset);
        let timed_out = matches!(
            &r,
            Err(crate::error::NtfsError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::TimedOut
        );
        if timed_out
            || (self.stats.timeout > Duration::ZERO && start.elapsed() >= self.stats.timeout)
        {
            self.stats.trips.fetch_add(1, Ordering::Relaxed);
        }
        if r.is_err() {
            self.stats
                .failures
                .lock()
                .unwrap()
                .push((offset, buf.len() as u64));
        }
        r
    }

    fn size(&self) -> u64 {
        self.inner.size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::NtfsError;
    use crate::recover::reader::{FaultReader, MemImage};
    use std::collections::HashSet;

    /// Generous for in-memory reads (no false trips under test load) yet far
    /// below the synthetic 400 ms stalls.
    const TIMEOUT: u64 = 100;
    const SIZE: u64 = 2 * 1024 * 1024;

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8 ^ (i / 512) as u8).collect()
    }

    #[test]
    fn classify_matrix() {
        use DriveClass::{Degraded, Dying, Stable};
        // Stable: nothing happened at all.
        assert_eq!(classify(false, false, 0, false), Stable);
        // Degraded: recovered after retry, or a single stall.
        assert_eq!(classify(false, true, 0, false), Degraded);
        assert_eq!(classify(false, false, 1, false), Degraded);
        assert_eq!(classify(false, false, TRIPS_DYING, false), Degraded);
        // Dying: hard error wins, and more than TRIPS_DYING trips.
        assert_eq!(classify(false, false, TRIPS_DYING + 1, false), Dying);
        assert_eq!(classify(true, false, 0, false), Dying);
        assert_eq!(classify(true, true, TRIPS_DYING + 3, false), Dying);
        // A vanished device is Dying even with a flawless-looking probe —
        // distinct from a stall-only Degraded and from an EIO hard error.
        assert_eq!(classify(false, false, 0, true), Dying);
        assert_eq!(classify(false, true, 0, true), Dying);
    }

    #[test]
    fn sample_offsets_are_scattered_and_in_bounds() {
        let offs = sample_offsets(SIZE);
        assert_eq!(offs.len(), 8);
        assert!(offs.windows(2).all(|w| w[0] < w[1]));
        assert!(offs.iter().all(|&o| o + SECTOR <= SIZE));
        // Tiny sources shrink (and de-duplicate) the sample set.
        assert_eq!(sample_offsets(600), vec![0]);
        assert!(sample_offsets(300).is_empty());
    }

    #[test]
    fn healthy_reader_is_stable() {
        let r = MemImage::new(pattern(SIZE as usize));
        assert_eq!(probe_reader_outcome(r, TIMEOUT).class, DriveClass::Stable);
    }

    /// Fails the first read overlapping `off` with EIO, then succeeds.
    struct FlakyReader {
        inner: MemImage,
        off: u64,
        fails: AtomicU32,
    }

    impl SectorReader for FlakyReader {
        fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
            let end = offset + buf.len() as u64;
            if offset < self.off + SECTOR && end > self.off && self.fails.load(Ordering::SeqCst) > 0
            {
                self.fails.fetch_sub(1, Ordering::SeqCst);
                return Err(NtfsError::Io {
                    offset,
                    source: std::io::Error::from_raw_os_error(5), // EIO
                });
            }
            self.inner.read_exact_at(buf, offset)
        }

        fn size(&self) -> u64 {
            self.inner.size()
        }
    }

    #[test]
    fn flaky_sector_is_degraded() {
        let off = sample_offsets(SIZE)[0];
        let r = FlakyReader {
            inner: MemImage::new(pattern(SIZE as usize)),
            off,
            fails: AtomicU32::new(1),
        };
        assert_eq!(probe_reader_outcome(r, TIMEOUT).class, DriveClass::Degraded);
    }

    #[test]
    fn hard_error_is_dying() {
        let off = sample_offsets(SIZE)[0];
        let r = FaultReader::new(
            MemImage::new(pattern(SIZE as usize)),
            vec![(off, off + SECTOR)],
        );
        assert_eq!(probe_reader_outcome(r, TIMEOUT).class, DriveClass::Dying);
    }

    /// Returns TimedOut once per distinct overlapping offset, then succeeds.
    /// Deterministic stand-in for a drive that stalls past the probe budget
    /// (avoids racing AdaptiveReader orphan threads with real sleeps).
    struct TimeoutOnceReader {
        inner: MemImage,
        offs: Vec<u64>,
        hit: Mutex<HashSet<u64>>,
    }

    impl SectorReader for TimeoutOnceReader {
        fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
            let end = offset + buf.len() as u64;
            if self.offs.iter().any(|&o| offset < o + SECTOR && end > o)
                && self.hit.lock().unwrap().insert(offset)
            {
                return Err(NtfsError::Io {
                    offset,
                    source: std::io::Error::new(std::io::ErrorKind::TimedOut, "stall"),
                });
            }
            self.inner.read_exact_at(buf, offset)
        }

        fn size(&self) -> u64 {
            self.inner.size()
        }
    }

    #[test]
    fn single_stall_is_degraded() {
        let offs = sample_offsets(SIZE);
        let r = TimeoutOnceReader {
            inner: MemImage::new(pattern(SIZE as usize)),
            offs: offs[..1].to_vec(),
            hit: Mutex::new(HashSet::new()),
        };
        assert_eq!(probe_reader_outcome(r, TIMEOUT).class, DriveClass::Degraded);
    }

    #[test]
    fn repeated_stalls_are_dying() {
        let offs = sample_offsets(SIZE);
        let r = TimeoutOnceReader {
            inner: MemImage::new(pattern(SIZE as usize)),
            offs: offs[..3].to_vec(), // 3 timeout trips → Dying
            hit: Mutex::new(HashSet::new()),
        };
        assert_eq!(probe_reader_outcome(r, TIMEOUT).class, DriveClass::Dying);
    }

    #[test]
    fn probe_reads_first_mft_sectors_when_boot_parses() {
        let mut data = pattern(SIZE as usize);
        data[3..11].copy_from_slice(b"NTFS    ");
        data[11..13].copy_from_slice(&512u16.to_le_bytes());
        data[13] = 1; // sectors per cluster
        data[48..56].copy_from_slice(&10u64.to_le_bytes()); // $MFT LCN
        data[510..512].copy_from_slice(&0xAA55u16.to_le_bytes());
        let mft_off = 10 * 512;
        // A flaky $MFT sector only shows up as degraded if the probe read it.
        let r = FlakyReader {
            inner: MemImage::new(data),
            off: mft_off,
            fails: AtomicU32::new(1),
        };
        assert_eq!(probe_reader_outcome(r, TIMEOUT).class, DriveClass::Degraded);
    }

    /// Fails every read with the given errno (ENODEV 19 / ENXIO 6): the
    /// device vanished before the probe could sample anything.
    struct GoneReader {
        errno: i32,
    }

    impl SectorReader for GoneReader {
        fn read_exact_at(&self, _buf: &mut [u8], offset: u64) -> Result<()> {
            Err(NtfsError::Io {
                offset,
                source: std::io::Error::from_raw_os_error(self.errno),
            })
        }

        fn size(&self) -> u64 {
            SIZE
        }
    }

    #[test]
    fn vanished_device_is_dying_with_device_gone_reason() {
        for errno in [19, 6] {
            let o = probe_reader_outcome(GoneReader { errno }, TIMEOUT);
            assert_eq!(o.class, DriveClass::Dying, "errno {errno}");
            assert!(o.device_gone, "errno {errno} must be classified device-gone");
        }
    }

    #[test]
    fn device_gone_is_distinct_from_eio_and_from_a_stall() {
        let off = sample_offsets(SIZE)[0];
        // EIO hard error: dying, but NOT device-gone.
        let eio = probe_reader_outcome(
            FaultReader::new(
                MemImage::new(pattern(SIZE as usize)),
                vec![(off, off + SECTOR)],
            ),
            TIMEOUT,
        );
        assert_eq!(eio.class, DriveClass::Dying);
        assert!(!eio.device_gone);
        // A single timeout stall: degraded, not device-gone and not dying.
        let stall = probe_reader_outcome(
            TimeoutOnceReader {
                inner: MemImage::new(pattern(SIZE as usize)),
                offs: sample_offsets(SIZE)[..1].to_vec(),
                hit: Mutex::new(HashSet::new()),
            },
            TIMEOUT,
        );
        assert_eq!(stall.class, DriveClass::Degraded);
        assert!(!stall.device_gone);
    }

    #[test]
    fn probe_drive_on_a_plain_file_is_stable() {
        let dir = std::env::temp_dir().join(format!("chkntfs_probe_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("src.img");
        std::fs::write(&p, pattern(1024 * 1024)).unwrap();
        assert_eq!(probe_drive(&p).unwrap().class, DriveClass::Stable);
        assert!(probe_drive(&dir.join("missing")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
