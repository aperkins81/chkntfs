//! Positioned sector readers for recovery: plain, rescue (per-sector
//! fallback with zero-fill), adaptive rescue (timeouts, retries,
//! skip-ahead), and fault injection for tests.

use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::Duration;

use crate::disk::Disk;
use crate::error::{NtfsError, Result};

/// A contiguous byte range that could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadableRange {
    pub offset: u64,
    pub len: u64,
}

/// Positioned read interface used by the recovery engine.
pub trait SectorReader {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<()>;
    fn size(&self) -> u64;
    /// Drain any unreadable ranges accumulated by rescue-style readers.
    fn take_unreadable(&self) -> Vec<UnreadableRange> {
        Vec::new()
    }
    fn clear_unreadable(&self) {}
}

impl SectorReader for Disk {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
        Disk::read_exact_at(self, buf, offset)
    }
    fn size(&self) -> u64 {
        self.size
    }
}

/// ENODEV (19) / ENXIO (6): the source device disappeared (unplug, USB
/// yank, driver teardown). Retrying, demoting to sector reads, or skipping
/// ahead can never succeed, so every reader layer propagates these
/// immediately instead of treating them like ordinary bad sectors.
fn is_device_gone(e: &NtfsError) -> bool {
    matches!(
        e,
        NtfsError::Io { source, .. }
            if crate::ioerr::classify_io_error(source) == crate::ioerr::IoClass::DeviceGone
    )
}

/// Wraps a reader and, on I/O error for a multi-sector request, retries
/// sector-by-sector. Failed sectors are zero-filled and recorded — mirrors
/// ntfsclone's `rescue_sector` / `read_rescue` behaviour.
///
/// The recover pipeline uses [`AdaptiveReader`]; this type remains as the
/// minimal no-timeout rescue layer exercised by unit tests.
#[allow(dead_code)] // constructed only by unit tests; AdaptiveReader is the pipeline path
pub struct RescueReader<R: SectorReader> {
    inner: R,
    sector_size: u64,
    unreadable: RefCell<Vec<UnreadableRange>>,
}

#[allow(dead_code)] // constructors/accessors only reached from unit tests
impl<R: SectorReader> RescueReader<R> {
    pub fn new(inner: R, sector_size: u64) -> Self {
        Self {
            inner,
            sector_size: sector_size.max(512),
            unreadable: RefCell::new(Vec::new()),
        }
    }

    pub fn take_unreadable(&self) -> Vec<UnreadableRange> {
        std::mem::take(&mut *self.unreadable.borrow_mut())
    }

    pub fn clear_unreadable(&self) {
        self.unreadable.borrow_mut().clear();
    }

    fn record_unreadable(&self, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        let mut log = self.unreadable.borrow_mut();
        if let Some(last) = log.last_mut() {
            if last.offset + last.len == offset {
                last.len += len;
                return;
            }
        }
        log.push(UnreadableRange { offset, len });
    }
}

impl<R: SectorReader> SectorReader for RescueReader<R> {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
        match self.inner.read_exact_at(buf, offset) {
            Ok(()) => Ok(()),
            // Vanished device: never fall back to sector rescue reads.
            Err(e) if is_device_gone(&e) => Err(e),
            Err(NtfsError::Io { .. }) => self.rescue_read(buf, offset),
            Err(e) => Err(e),
        }
    }

    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn take_unreadable(&self) -> Vec<UnreadableRange> {
        RescueReader::take_unreadable(self)
    }

    fn clear_unreadable(&self) {
        RescueReader::clear_unreadable(self);
    }
}

#[allow(dead_code)] // only reached via SectorReader when tests construct RescueReader
impl<R: SectorReader> RescueReader<R> {
    fn rescue_read(&self, buf: &mut [u8], offset: u64) -> Result<()> {
        let sector = self.sector_size;
        let mut done = 0usize;
        while done < buf.len() {
            let abs = offset + done as u64;
            let within = (abs % sector) as usize;
            let chunk = ((sector as usize) - within).min(buf.len() - done);
            match self.inner.read_exact_at(&mut buf[done..done + chunk], abs) {
                Ok(()) => {}
                // Vanished device: stop instead of zero-filling the rest.
                Err(e) if is_device_gone(&e) => return Err(e),
                Err(_) => {
                    buf[done..done + chunk].fill(0);
                    self.record_unreadable(abs, chunk as u64);
                }
            }
            done += chunk;
        }
        Ok(())
    }
}

/// Tunables for [`AdaptiveReader`] (dying-drive rescue).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdaptiveOptions {
    /// Per-read wall-clock timeout in ms; 0 disables (plain blocking reads).
    pub io_timeout_ms: u64,
    /// Extra attempts per sector before it is marked bad.
    pub max_retries: u32,
    /// Consecutive bad sectors before skipping ahead; 0 disables skipping.
    pub skip_after: u32,
    /// Bytes marked unreadable (without reading) once `skip_after` trips.
    pub skip_bytes: u64,
    /// Floor read size in bytes when demoted; 0 (or below the sector size)
    /// means one sector.
    pub min_read: u64,
}

impl Default for AdaptiveOptions {
    fn default() -> Self {
        Self {
            io_timeout_ms: 5000,
            max_retries: 1,
            skip_after: 4,
            skip_bytes: 64 * 1024,
            min_read: 0,
        }
    }
}

impl AdaptiveOptions {
    /// Defaults with optional CLI overrides applied.
    pub fn with_overrides(
        io_timeout_ms: Option<u64>,
        skip_after: Option<u32>,
        skip_bytes: Option<u64>,
    ) -> Self {
        let d = Self::default();
        Self {
            io_timeout_ms: io_timeout_ms.unwrap_or(d.io_timeout_ms),
            skip_after: skip_after.unwrap_or(d.skip_after),
            skip_bytes: skip_bytes.unwrap_or(d.skip_bytes),
            ..d
        }
    }
}

struct ReadReq {
    offset: u64,
    len: usize,
    reply: Sender<Result<Vec<u8>>>,
}

#[derive(Default)]
struct AdaptiveState {
    /// Consecutive bad sectors ending at `last_bad_end`.
    consecutive: u32,
    last_bad_end: u64,
    /// Half-open byte range that is skipped without reading.
    skip: (u64, u64),
}

/// Adaptive rescue reader: tries the full read, then demotes to
/// sector-sized reads with retries, zero-filling and recording bad sectors
/// (like [`RescueReader`]). After `skip_after` consecutive bad sectors the
/// next `skip_bytes` are zero-filled and recorded without being read, which
/// avoids retry storms on dead regions.
///
/// With `io_timeout_ms > 0`, reads run on a helper thread and are abandoned
/// after the timeout (treated as an I/O failure). A blocking `pread` cannot
/// be cancelled, so the kernel call may remain stuck in the background
/// until the device answers; the stuck thread is detached and a fresh one is
/// used for later reads.
pub struct AdaptiveReader<R: SectorReader + Send + Sync + 'static> {
    inner: Arc<R>,
    opts: AdaptiveOptions,
    sector_size: u64,
    unit: u64,
    unreadable: RefCell<Vec<UnreadableRange>>,
    state: Cell<AdaptiveState>,
    worker: RefCell<Option<Sender<ReadReq>>>,
    /// Count of timed-out helper threads still likely blocked in kernel I/O.
    /// When this climbs, further reads fall back to sync to avoid spawning more.
    orphans: Arc<AtomicUsize>,
}

impl<R: SectorReader + Send + Sync + 'static> AdaptiveReader<R> {
    pub fn new(inner: R, sector_size: u64, opts: AdaptiveOptions) -> Self {
        let sector_size = sector_size.max(512);
        let unit = opts.min_read.max(sector_size).div_ceil(sector_size) * sector_size;
        Self {
            inner: Arc::new(inner),
            opts,
            sector_size,
            unit,
            unreadable: RefCell::new(Vec::new()),
            state: Cell::new(AdaptiveState::default()),
            worker: RefCell::new(None),
            orphans: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn update_state(&self, f: impl FnOnce(&mut AdaptiveState)) {
        let mut st = self.state.take();
        f(&mut st);
        self.state.set(st);
    }

    fn skip_range(&self) -> (u64, u64) {
        let st = self.state.take();
        let r = st.skip;
        self.state.set(st);
        r
    }

    fn consecutive(&self) -> u32 {
        let st = self.state.take();
        let c = st.consecutive;
        self.state.set(st);
        c
    }

    fn record_unreadable(&self, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        let mut log = self.unreadable.borrow_mut();
        if let Some(last) = log.last_mut() {
            if last.offset + last.len == offset {
                last.len += len;
                return;
            }
        }
        log.push(UnreadableRange { offset, len });
    }

    fn spawn_worker(&self) -> Sender<ReadReq> {
        let (tx, rx) = mpsc::channel::<ReadReq>();
        let inner = Arc::clone(&self.inner);
        std::thread::spawn(move || {
            while let Ok(req) = rx.recv() {
                let mut v = vec![0u8; req.len];
                let r = inner.read_exact_at(&mut v, req.offset).map(|()| v);
                let _ = req.reply.send(r);
            }
        });
        tx
    }

    fn io_err(offset: u64, kind: std::io::ErrorKind, msg: &str) -> NtfsError {
        NtfsError::Io {
            offset,
            source: std::io::Error::new(kind, msg.to_string()),
        }
    }

    fn timed_read(&self, buf: &mut [u8], offset: u64) -> Result<()> {
        let timeout = Duration::from_millis(self.opts.io_timeout_ms);
        let (reply, rx) = mpsc::channel();
        let mut req = ReadReq {
            offset,
            len: buf.len(),
            reply,
        };
        let mut worker = self.worker.borrow_mut();
        // A dead worker (send failure) is replaced once.
        for _ in 0..2 {
            let tx = worker.get_or_insert_with(|| self.spawn_worker());
            match tx.send(req) {
                Ok(()) => break,
                Err(mpsc::SendError(r)) => {
                    req = r;
                    *worker = None;
                }
            }
        }
        match rx.recv_timeout(timeout) {
            Ok(Ok(v)) => {
                buf.copy_from_slice(&v);
                Ok(())
            }
            Ok(Err(e)) => Err(e),
            Err(RecvTimeoutError::Timeout) => {
                *worker = None; // detach the (possibly stuck) thread
                Err(Self::io_err(offset, std::io::ErrorKind::TimedOut, "read timed out"))
            }
            Err(RecvTimeoutError::Disconnected) => {
                *worker = None;
                Err(Self::io_err(offset, std::io::ErrorKind::BrokenPipe, "read worker died"))
            }
        }
    }

    fn raw_read(&self, buf: &mut [u8], offset: u64) -> Result<()> {
        if self.opts.io_timeout_ms == 0 || self.orphans.load(AtomicOrdering::Relaxed) >= 4 {
            // Sync path: no timeout helper, or too many already-orphaned workers.
            return self.inner.read_exact_at(buf, offset);
        }
        match self.timed_read(buf, offset) {
            Err(NtfsError::Io {
                source,
                offset: off,
            }) if source.kind() == std::io::ErrorKind::TimedOut => {
                self.orphans.fetch_add(1, AtomicOrdering::Relaxed);
                Err(NtfsError::Io {
                    offset: off,
                    source,
                })
            }
            other => other,
        }
    }

    fn note_bad(&self, abs: u64, chunk: u64) {
        let sector = self.sector_size;
        let (skip_after, skip_bytes) = (self.opts.skip_after, self.opts.skip_bytes);
        let size = self.inner.size();
        self.update_state(|st| {
            if st.last_bad_end != abs {
                st.consecutive = 0;
            }
            st.consecutive = st.consecutive.saturating_add(chunk.div_ceil(sector) as u32);
            st.last_bad_end = abs + chunk;
            if skip_after > 0 && skip_bytes > 0 && st.consecutive >= skip_after {
                let start = st.last_bad_end.div_ceil(sector) * sector;
                let end = (start + skip_bytes.div_ceil(sector) * sector).min(size);
                if end > start {
                    st.skip = (start, end);
                }
                st.consecutive = 0;
            }
        });
    }

    fn demoted_read(&self, buf: &mut [u8], offset: u64) -> Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let abs = offset + done as u64;
            let remaining = (buf.len() - done) as u64;
            let (skip_start, skip_end) = self.skip_range();
            if abs >= skip_start && abs < skip_end {
                let chunk = (skip_end - abs).min(remaining);
                buf[done..done + chunk as usize].fill(0);
                self.record_unreadable(abs, chunk);
                done += chunk as usize;
                continue;
            }
            let mut chunk = (self.unit - abs % self.unit).min(remaining);
            if abs < skip_start {
                chunk = chunk.min(skip_start - abs);
            }
            let slice = &mut buf[done..done + chunk as usize];
            let mut ok = false;
            for _ in 0..=self.opts.max_retries {
                match self.raw_read(slice, abs) {
                    Ok(()) => {
                        ok = true;
                        break;
                    }
                    // Vanished device: stop immediately, never retry.
                    Err(e) if is_device_gone(&e) => return Err(e),
                    Err(_) => {}
                }
            }
            if ok {
                self.update_state(|st| st.consecutive = 0);
            } else {
                slice.fill(0);
                self.record_unreadable(abs, chunk);
                self.note_bad(abs, chunk);
            }
            done += chunk as usize;
        }
        Ok(())
    }
}

impl<R: SectorReader + Send + Sync + 'static> SectorReader for AdaptiveReader<R> {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
        let end = offset.saturating_add(buf.len() as u64);
        let (skip_start, skip_end) = self.skip_range();
        let in_skip = offset < skip_end && end > skip_start;
        // In a bad region (or a skipped one) go straight to small reads;
        // a bulk attempt would only burn another timeout.
        if !in_skip && self.consecutive() == 0 {
            match self.raw_read(buf, offset) {
                Ok(()) => return Ok(()),
                // Vanished device: propagate instead of demoting to a
                // sector-retry pass that can never succeed.
                Err(e) if is_device_gone(&e) => return Err(e),
                Err(NtfsError::Io { .. }) => {}
                Err(e) => return Err(e),
            }
        }
        self.demoted_read(buf, offset)
    }

    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn take_unreadable(&self) -> Vec<UnreadableRange> {
        std::mem::take(&mut *self.unreadable.borrow_mut())
    }

    fn clear_unreadable(&self) {
        self.unreadable.borrow_mut().clear();
    }
}

/// Test double: wraps a reader and injects EIO for any read overlapping the
/// configured absolute byte ranges.
#[cfg(test)]
pub struct FaultReader<R: SectorReader> {
    inner: R,
    /// Inclusive-start, exclusive-end absolute byte ranges that fail.
    faults: Vec<(u64, u64)>,
}

#[cfg(test)]
impl<R: SectorReader> FaultReader<R> {
    pub fn new(inner: R, faults: Vec<(u64, u64)>) -> Self {
        Self { inner, faults }
    }

    fn hits_fault(&self, offset: u64, len: u64) -> bool {
        let end = offset.saturating_add(len);
        self.faults
            .iter()
            .any(|&(a, b)| offset < b && end > a)
    }
}

#[cfg(test)]
impl<R: SectorReader> SectorReader for FaultReader<R> {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
        if self.hits_fault(offset, buf.len() as u64) {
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

    fn take_unreadable(&self) -> Vec<UnreadableRange> {
        self.inner.take_unreadable()
    }

    fn clear_unreadable(&self) {
        self.inner.clear_unreadable();
    }
}

/// In-memory image for unit tests.
#[cfg(test)]
pub struct MemImage {
    pub data: Mutex<Vec<u8>>,
}

#[cfg(test)]
impl MemImage {
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data: Mutex::new(data),
        }
    }
}

#[cfg(test)]
impl SectorReader for MemImage {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
        let data = self.data.lock().unwrap();
        let end = offset as usize + buf.len();
        if end > data.len() {
            return Err(NtfsError::Io {
                offset,
                source: std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "past end"),
            });
        }
        buf.copy_from_slice(&data[offset as usize..end]);
        Ok(())
    }

    fn size(&self) -> u64 {
        self.data.lock().unwrap().len() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fault_reader_injects_eio() {
        let img = MemImage::new(vec![0xABu8; 4096]);
        let fault = FaultReader::new(img, vec![(512, 1024)]);
        let mut buf = [0u8; 256];
        assert!(fault.read_exact_at(&mut buf, 0).is_ok());
        assert!(fault.read_exact_at(&mut buf, 600).is_err());
    }

    #[test]
    fn rescue_zero_fills_bad_sectors() {
        let img = MemImage::new({
            let mut v = vec![0xAAu8; 2048];
            v[512..1024].fill(0xBB);
            v
        });
        let fault = FaultReader::new(img, vec![(512, 1024)]);
        let rescue = RescueReader::new(fault, 512);
        let mut buf = [0u8; 1536];
        rescue.read_exact_at(&mut buf, 0).unwrap();
        assert_eq!(&buf[0..512], &[0xAAu8; 512]);
        assert_eq!(&buf[512..1024], &[0u8; 512]); // zero-filled
        assert_eq!(&buf[1024..1536], &[0xAAu8; 512]);
        let ur = rescue.take_unreadable();
        assert_eq!(ur.len(), 1);
        assert_eq!(ur[0].offset, 512);
        assert_eq!(ur[0].len, 512);
    }

    /// Counts inner reads.
    struct CountingReader<R: SectorReader> {
        inner: R,
        reads: std::sync::atomic::AtomicUsize,
    }

    impl<R: SectorReader> SectorReader for CountingReader<R> {
        fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.read_exact_at(buf, offset)
        }
        fn size(&self) -> u64 {
            self.inner.size()
        }
    }

    /// Sleeps on reads overlapping `slow`, simulating a hung drive.
    struct SlowReader {
        inner: MemImage,
        slow: (u64, u64),
        sleep: Duration,
    }

    impl SectorReader for SlowReader {
        fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
            let end = offset + buf.len() as u64;
            if offset < self.slow.1 && end > self.slow.0 {
                std::thread::sleep(self.sleep);
            }
            self.inner.read_exact_at(buf, offset)
        }
        fn size(&self) -> u64 {
            self.inner.size()
        }
    }

    fn no_timeout(skip_after: u32, skip_bytes: u64) -> AdaptiveOptions {
        AdaptiveOptions {
            io_timeout_ms: 0,
            max_retries: 0,
            skip_after,
            skip_bytes,
            min_read: 0,
        }
    }

    #[test]
    fn adaptive_skips_ahead_after_consecutive_bad_sectors() {
        let img = MemImage::new(vec![0xAAu8; 64 * 512]);
        // Sectors 2..40 are bad.
        let fault = FaultReader::new(img, vec![(2 * 512, 40 * 512)]);
        let counted = CountingReader {
            inner: fault,
            reads: std::sync::atomic::AtomicUsize::new(0),
        };
        let rd = AdaptiveReader::new(counted, 512, no_timeout(4, 8 * 512));
        let mut buf = vec![0xFFu8; 64 * 512];
        rd.read_exact_at(&mut buf, 0).unwrap();
        assert_eq!(&buf[..2 * 512], &vec![0xAAu8; 2 * 512][..]);
        assert_eq!(&buf[2 * 512..40 * 512], &vec![0u8; 38 * 512][..]);
        assert_eq!(&buf[40 * 512..], &vec![0xAAu8; 24 * 512][..]);
        // Skipped regions coalesce with the bad sectors into one range.
        let ur = rd.take_unreadable();
        assert_eq!(ur, vec![UnreadableRange { offset: 2 * 512, len: 38 * 512 }]);
        // bulk(1) + good(2) + bad(4+4+4+2) + good(24); sector-by-sector
        // without skipping would need 1 + 64.
        assert_eq!(rd.inner.reads.load(std::sync::atomic::Ordering::SeqCst), 41);
    }

    #[test]
    fn adaptive_success_resets_consecutive_counter() {
        let img = MemImage::new(vec![0xAAu8; 16 * 512]);
        // Bad sectors 1,2,3 and 5,6,7: never 4 in a row.
        let fault = FaultReader::new(img, vec![(512, 4 * 512), (5 * 512, 8 * 512)]);
        let rd = AdaptiveReader::new(fault, 512, no_timeout(4, 8 * 512));
        let mut buf = vec![0xFFu8; 16 * 512];
        rd.read_exact_at(&mut buf, 0).unwrap();
        assert_eq!(&buf[4 * 512..5 * 512], &[0xAAu8; 512]);
        assert_eq!(&buf[8 * 512..], &vec![0xAAu8; 8 * 512][..]);
        let ur = rd.take_unreadable();
        assert_eq!(ur.len(), 2);
        assert_eq!(ur[0], UnreadableRange { offset: 512, len: 3 * 512 });
        assert_eq!(ur[1], UnreadableRange { offset: 5 * 512, len: 3 * 512 });
    }

    #[test]
    fn adaptive_timeout_zero_fills_slow_sector() {
        let img = MemImage::new(vec![0xAAu8; 8 * 512]);
        let slow = SlowReader {
            inner: img,
            slow: (3 * 512, 4 * 512),
            sleep: Duration::from_millis(400),
        };
        let opts = AdaptiveOptions {
            io_timeout_ms: 50,
            max_retries: 0,
            skip_after: 0,
            skip_bytes: 0,
            min_read: 0,
        };
        let rd = AdaptiveReader::new(slow, 512, opts);
        let mut buf = vec![0xFFu8; 8 * 512];
        rd.read_exact_at(&mut buf, 0).unwrap();
        assert_eq!(&buf[..3 * 512], &vec![0xAAu8; 3 * 512][..]);
        assert_eq!(&buf[3 * 512..4 * 512], &[0u8; 512]);
        assert_eq!(&buf[4 * 512..], &vec![0xAAu8; 4 * 512][..]);
        let ur = rd.take_unreadable();
        assert_eq!(ur, vec![UnreadableRange { offset: 3 * 512, len: 512 }]);
    }

    /// Fails every read with the given errno (ENODEV 19 / ENXIO 6): the
    /// device vanished.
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
            16 * 512
        }
    }

    /// Wraps [`GoneReader`] and counts reads through a shared counter (the
    /// reader is moved into AdaptiveReader's Arc).
    struct CountingGoneReader {
        inner: GoneReader,
        reads: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl SectorReader for CountingGoneReader {
        fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.read_exact_at(buf, offset)
        }

        fn size(&self) -> u64 {
            self.inner.size()
        }
    }

    #[test]
    fn adaptive_propagates_device_gone_without_retry_storm() {
        for errno in [19, 6] {
            // The counter is shared (Arc) because the reader is moved into
            // AdaptiveReader's worker Arc.
            let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counted = CountingGoneReader {
                inner: GoneReader { errno },
                reads: Arc::clone(&reads),
            };
            let rd = AdaptiveReader::new(
                counted,
                512,
                AdaptiveOptions {
                    io_timeout_ms: 0,
                    max_retries: 3,
                    skip_after: 4,
                    skip_bytes: 8 * 512,
                    min_read: 0,
                },
            );
            let mut buf = [0u8; 512];
            let err = rd.read_exact_at(&mut buf, 0).unwrap_err();
            match err {
                NtfsError::Io { source, .. } => {
                    assert_eq!(source.raw_os_error(), Some(errno));
                }
                other => panic!("errno {errno}: expected Io, got {other:?}"),
            }
            // One attempt only: a vanished device must not burn the retry
            // ladder (an EIO fault here would cost 1 + max_retries reads).
            assert_eq!(
                reads.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "errno {errno}"
            );
        }
    }

    #[test]
    fn rescue_propagates_device_gone_instead_of_zero_filling() {
        for errno in [19, 6] {
            let rescue = RescueReader::new(GoneReader { errno }, 512);
            let mut buf = [0u8; 512];
            rescue.read_exact_at(&mut buf, 0).unwrap_err();
            // Nothing was silently zero-filled and recorded as unreadable.
            assert!(rescue.take_unreadable().is_empty(), "errno {errno}");
        }
    }
}
