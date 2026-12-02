//! ddrescue-style multi-pass imaging with a resumable mapfile.
//!
//! The source is only ever read. Destination bytes are written (positioned,
//! sparse-friendly) only for ranges that were read successfully; ranges that
//! stay `bad` are left as zeros (the destination is pre-sized, so they are
//! holes on filesystems that support it) and are retried on later runs.
//!
//! Pass schedule:
//! 1. `image-skim`    — forward, large blocks; after a failure, skip ahead
//!    (growing) and leave the skipped span `nontried`.
//! 2. `image-forward` — forward over remaining `nontried`; a failure abandons
//!    the rest of that span for the reverse pass.
//! 3. `image-reverse` — backward over what is still `nontried`.
//! 4. `image-retry`   — sector-by-sector over everything not `finished`.

use std::cell::RefCell;
use std::fs::OpenOptions;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{bail, Context, Result};

use super::reader::{AdaptiveOptions, AdaptiveReader, SectorReader, UnreadableRange};
use crate::events::{ClusterState, NullSink, ProgressEvent, ProgressSink};

const MAP_MAGIC: &str = "# chkntfs-map 1";
/// Persist the mapfile after this many bytes of progress.
const SAVE_EVERY: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ImageOptions {
    pub source: PathBuf,
    pub dest: PathBuf,
    pub map: PathBuf,
    pub sector_size: u64,
    /// Read block size for the first pass.
    pub block_size: u64,
    /// Adaptive rescue tunables (timeout / skip-ahead) around source reads.
    pub adaptive: AdaptiveOptions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageStats {
    pub size: u64,
    pub finished: u64,
    pub bad: u64,
    pub nontried: u64,
    /// True when a cooperative stop interrupted the run (map is saved).
    pub stopped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Finished,
    Nontried,
    Bad,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Status::Finished => "finished",
            Status::Nontried => "nontried",
            Status::Bad => "bad",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "finished" => Some(Status::Finished),
            "nontried" => Some(Status::Nontried),
            "bad" => Some(Status::Bad),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapRange {
    pub offset: u64,
    pub len: u64,
    pub status: Status,
}

impl MapRange {
    fn end(&self) -> u64 {
        self.offset + self.len
    }
}

/// Status of every byte of the source, as sorted, contiguous, coalesced
/// ranges covering `[0, size)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapFile {
    pub size: u64,
    pub sector: u64,
    ranges: Vec<MapRange>,
}

impl MapFile {
    pub fn new(size: u64, sector: u64) -> Self {
        let ranges = if size == 0 {
            Vec::new()
        } else {
            vec![MapRange {
                offset: 0,
                len: size,
                status: Status::Nontried,
            }]
        };
        Self {
            size,
            sector,
            ranges,
        }
    }

    // Consumed by the TUI map overlay and by these unit tests; the CLI
    // reads/writes the mapfile directly instead.
    #[cfg(any(feature = "tui", test))]
    pub fn ranges(&self) -> &[MapRange] {
        &self.ranges
    }

    /// Status of the byte at `offset`. A byte past `size` is [`Status::Nontried`].
    pub fn status_at(&self, offset: u64) -> Status {
        self.extent_at(offset).0
    }

    /// Status run covering `offset`, as `(status, exclusive end)`.
    /// Past `size`, the run is `Nontried` through `u64::MAX`.
    fn extent_at(&self, offset: u64) -> (Status, u64) {
        if offset >= self.size {
            return (Status::Nontried, u64::MAX);
        }
        let i = self.ranges.partition_point(|r| r.end() <= offset);
        match self.ranges.get(i) {
            Some(r) if r.offset <= offset => (r.status, r.end()),
            _ => (Status::Nontried, self.size),
        }
    }

    /// After the destination was deleted, keep `bad` marks but re-copy
    /// everything previously finished (dest is empty/sparse zeros).
    pub fn reopen_finished_as_nontried(&mut self) {
        let finished: Vec<(u64, u64)> = self
            .ranges
            .iter()
            .filter(|r| r.status == Status::Finished)
            .map(|r| (r.offset, r.len))
            .collect();
        for (off, len) in finished {
            self.set(off, len, Status::Nontried);
        }
    }

    /// Total bytes with the given status.
    pub fn bytes(&self, status: Status) -> u64 {
        self.bytes_in(0, self.size, status)
    }

    /// Bytes with `status` inside `[offset, offset + len)`.
    fn bytes_in(&self, offset: u64, len: u64, status: Status) -> u64 {
        let end = offset + len;
        let first = self.ranges.partition_point(|r| r.end() <= offset);
        self.ranges[first..]
            .iter()
            .take_while(|r| r.offset < end)
            .filter(|r| r.status == status)
            .map(|r| r.end().min(end) - r.offset.max(offset))
            .sum()
    }

    /// Mark `[offset, offset + len)` with `status`, splitting and coalescing.
    pub fn set(&mut self, offset: u64, len: u64, status: Status) {
        let end = (offset + len).min(self.size);
        if offset >= end {
            return;
        }
        let first = self.ranges.partition_point(|r| r.end() <= offset);
        let last = self.ranges.partition_point(|r| r.offset < end);
        let mut repl = Vec::with_capacity(3);
        let left = &self.ranges[first];
        if left.offset < offset {
            repl.push(MapRange {
                offset: left.offset,
                len: offset - left.offset,
                status: left.status,
            });
        }
        repl.push(MapRange {
            offset,
            len: end - offset,
            status,
        });
        let right = &self.ranges[last - 1];
        if right.end() > end {
            repl.push(MapRange {
                offset: end,
                len: right.end() - end,
                status: right.status,
            });
        }
        let mid = first + usize::from(left.offset < offset);
        self.ranges.splice(first..last, repl);
        if mid + 1 < self.ranges.len() && self.ranges[mid + 1].status == self.ranges[mid].status {
            self.ranges[mid].len += self.ranges[mid + 1].len;
            self.ranges.remove(mid + 1);
        }
        if mid > 0 && self.ranges[mid - 1].status == self.ranges[mid].status {
            self.ranges[mid - 1].len += self.ranges[mid].len;
            self.ranges.remove(mid);
        }
    }

    /// First range at or after `from` whose status matches, clipped to
    /// start at `from`. Returns `(start, end)`.
    fn next_range(&self, from: u64, pred: impl Fn(Status) -> bool) -> Option<(u64, u64)> {
        let first = self.ranges.partition_point(|r| r.end() <= from);
        self.ranges[first..]
            .iter()
            .find(|r| pred(r.status))
            .map(|r| (r.offset.max(from), r.end()))
    }

    /// Last range ending at or before `before` whose status matches, clipped
    /// to end at `before`. Returns `(start, end)`.
    fn prev_range(&self, before: u64, pred: impl Fn(Status) -> bool) -> Option<(u64, u64)> {
        let upto = self.ranges.partition_point(|r| r.offset < before);
        self.ranges[..upto]
            .iter()
            .rev()
            .find(|r| pred(r.status))
            .map(|r| (r.offset, r.end().min(before)))
    }

    pub fn render(&self) -> String {
        let mut out = format!("{MAP_MAGIC}\n# size={} sector={}\n", self.size, self.sector);
        for r in &self.ranges {
            out.push_str(&format!("{} {} {}\n", r.offset, r.len, r.status.as_str()));
        }
        out
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut lines = text.lines();
        if lines.next().map(str::trim) != Some(MAP_MAGIC) {
            bail!("not a chkntfs mapfile (missing '{MAP_MAGIC}' header)");
        }
        let meta = lines.next().unwrap_or("").trim_start_matches('#').trim();
        let (mut size, mut sector) = (None, None);
        for kv in meta.split_whitespace() {
            match kv.split_once('=') {
                Some(("size", v)) => size = v.parse::<u64>().ok(),
                Some(("sector", v)) => sector = v.parse::<u64>().ok(),
                _ => {}
            }
        }
        let (Some(size), Some(sector)) = (size, sector) else {
            bail!("mapfile header is missing size= / sector=");
        };
        let mut ranges: Vec<MapRange> = Vec::new();
        for (n, line) in lines.enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut it = line.split_whitespace();
            let (Some(o), Some(l), Some(s), None) = (it.next(), it.next(), it.next(), it.next())
            else {
                bail!("mapfile line {}: expected '<offset> <len> <status>'", n + 3);
            };
            let (Ok(offset), Ok(len), Some(status)) =
                (o.parse::<u64>(), l.parse::<u64>(), Status::parse(s))
            else {
                bail!("mapfile line {}: invalid field in '{line}'", n + 3);
            };
            if len == 0 {
                continue;
            }
            ranges.push(MapRange {
                offset,
                len,
                status,
            });
        }
        ranges.sort_by_key(|r| r.offset);
        let mut merged: Vec<MapRange> = Vec::with_capacity(ranges.len());
        let mut pos = 0u64;
        for r in ranges {
            if r.offset != pos {
                bail!("mapfile ranges are not contiguous at offset {pos}");
            }
            pos = r.end();
            match merged.last_mut() {
                Some(last) if last.status == r.status => last.len += r.len,
                _ => merged.push(r),
            }
        }
        if pos != size {
            bail!("mapfile ranges cover {pos} bytes but header says size={size}");
        }
        Ok(Self {
            size,
            sector,
            ranges: merged,
        })
    }

    /// Load a mapfile; `Ok(None)` when it does not exist.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text)
                .with_context(|| format!("reading mapfile {}", path.display()))
                .map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading mapfile {}", path.display())),
        }
    }

    /// Write via temp file + rename so a crash never leaves a torn map.
    pub fn save(&self, path: &Path) -> Result<()> {
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)
                .with_context(|| format!("writing mapfile {}", tmp.display()))?;
            f.write_all(self.render().as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)
            .with_context(|| format!("replacing mapfile {}", path.display()))
    }
}

/// Turns mapfile holes into the same gaps a rescue read records.
///
/// `Finished` bytes are read from `inner`. `Bad` and `Nontried` bytes are
/// zero-filled and recorded as one unreadable range per overlapping extent.
/// Errors from finished reads, including a vanished device, propagate.
pub struct MapGapReader<R> {
    inner: R,
    map: MapFile,
    unreadable: RefCell<Vec<UnreadableRange>>,
}

impl<R> MapGapReader<R> {
    pub fn new(inner: R, map: MapFile) -> Self {
        Self {
            inner,
            map,
            unreadable: RefCell::new(Vec::new()),
        }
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

impl<R: SectorReader> SectorReader for MapGapReader<R> {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> crate::error::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset.saturating_add(buf.len() as u64);
        let mut pos = offset;
        while pos < end {
            let status = self.map.status_at(pos);
            let (_, extent_end) = self.map.extent_at(pos);
            let chunk_end = extent_end.min(end);
            if chunk_end <= pos {
                return Err(crate::error::NtfsError::Parse(
                    "mapfile status run did not advance".into(),
                ));
            }
            let start = (pos - offset) as usize;
            let n = (chunk_end - pos) as usize;
            if status == Status::Finished {
                self.inner.read_exact_at(&mut buf[start..start + n], pos)?;
            } else {
                buf[start..start + n].fill(0);
                self.record_unreadable(pos, chunk_end - pos);
            }
            pos = chunk_end;
        }
        Ok(())
    }

    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn take_unreadable(&self) -> Vec<UnreadableRange> {
        let mut ranges = self.inner.take_unreadable();
        ranges.append(&mut self.unreadable.borrow_mut());
        ranges
    }

    fn clear_unreadable(&self) {
        self.inner.clear_unreadable();
        self.unreadable.borrow_mut().clear();
    }
}

/// Plain reader, or the same reader with map holes applied.
/// A recover without `--map` stays on `Plain` and does not consult a mapfile.
pub(crate) enum GapSource<R> {
    Plain(R),
    Mapped(Box<MapGapReader<R>>),
}

pub(crate) fn apply_gap_map<R: SectorReader>(reader: R, map: Option<&MapFile>) -> GapSource<R> {
    match map {
        Some(map) => GapSource::Mapped(Box::new(MapGapReader::new(reader, map.clone()))),
        None => GapSource::Plain(reader),
    }
}

impl<R: SectorReader> SectorReader for GapSource<R> {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> crate::error::Result<()> {
        match self {
            GapSource::Plain(inner) => inner.read_exact_at(buf, offset),
            GapSource::Mapped(inner) => inner.read_exact_at(buf, offset),
        }
    }

    fn size(&self) -> u64 {
        match self {
            GapSource::Plain(inner) => inner.size(),
            GapSource::Mapped(inner) => inner.size(),
        }
    }

    fn take_unreadable(&self) -> Vec<UnreadableRange> {
        match self {
            GapSource::Plain(inner) => inner.take_unreadable(),
            GapSource::Mapped(inner) => inner.take_unreadable(),
        }
    }

    fn clear_unreadable(&self) {
        match self {
            GapSource::Plain(inner) => inner.clear_unreadable(),
            GapSource::Mapped(inner) => inner.clear_unreadable(),
        }
    }
}

fn align_down(v: u64, a: u64) -> u64 {
    v - v % a
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => false,
    }
}

/// ENOSPC (raw errno 28 / `ErrorKind::StorageFull`): the destination disk
/// is full. Retrying can never succeed, so the run aborts immediately
/// (after saving the map for a later resume).
fn dest_full(e: &std::io::Error) -> bool {
    crate::ioerr::classify_io_error(e) == crate::ioerr::IoClass::DestinationFull
}

/// ENODEV (19) / ENXIO (6) on the source: the device disappeared mid-copy.
/// Retrying or marking ranges bad can never help; the run aborts with the
/// map kept resumable for when the device is back.
fn source_device_gone(e: &crate::error::NtfsError) -> bool {
    matches!(
        e,
        crate::error::NtfsError::Io { source, .. }
            if crate::ioerr::classify_io_error(source) == crate::ioerr::IoClass::DeviceGone
    )
}

/// Image `opts.source` into `opts.dest`, tracking progress in `opts.map`.
pub fn run_image(opts: &ImageOptions) -> Result<ImageStats> {
    run_image_with(opts, &NullSink, None)
}

/// As [`run_image`], emitting progress events. When `stop` loads true
/// *between* chunks the map is saved and the run returns early.
pub fn run_image_with(
    opts: &ImageOptions,
    sink: &dyn ProgressSink,
    stop: Option<&AtomicBool>,
) -> Result<ImageStats> {
    let disk = crate::disk::Disk::open_ro(&opts.source)
        .with_context(|| format!("opening source {}", opts.source.display()))?;
    // Adaptive wrapper: timeouts + skip-ahead on dying drives (same stack as recover --rescue).
    let reader = AdaptiveReader::new(disk, opts.sector_size, opts.adaptive.clone());
    image_from_reader(&reader, opts, sink, stop)
}

/// Imaging over any [`SectorReader`]; `opts.source` is only used to refuse
/// writing the destination or map over the source.
pub fn image_from_reader<R: SectorReader + ?Sized>(
    reader: &R,
    opts: &ImageOptions,
    sink: &dyn ProgressSink,
    stop: Option<&AtomicBool>,
) -> Result<ImageStats> {
    if opts.sector_size == 0 || opts.block_size == 0 {
        bail!("sector size and block size must be non-zero");
    }
    if same_file(&opts.source, &opts.dest) || same_file(&opts.source, &opts.map) {
        bail!("refusing to write over the source device");
    }
    if opts.map == opts.dest {
        bail!("mapfile and destination must be different files");
    }

    let size = reader.size();
    let sector = opts.sector_size;

    // Keep a size-matching map even when the destination is missing (recreate
    // the dest and continue). Refuse a wrong-sized dest so we never silently
    // discard resume state.
    let (mut map, resumed) = match MapFile::load(&opts.map)? {
        Some(m) if m.size == size => (m, true),
        Some(m) => bail!(
            "mapfile {} is for a {}-byte source but source is {} bytes; \
             delete the map (or use a matching source) to start over",
            opts.map.display(),
            m.size,
            size
        ),
        None => (MapFile::new(size, sector), false),
    };
    map.sector = sector;

    let dest_usable = std::fs::metadata(&opts.dest)
        .map(|m| m.is_file() && m.len() == size)
        .unwrap_or(false);
    if resumed {
        if let Ok(meta) = std::fs::metadata(&opts.dest) {
            if meta.is_file() && meta.len() != 0 && meta.len() != size {
                bail!(
                    "destination {} is {} bytes but map expects {}; delete the dest \
                     (keeping the map) or delete both to start over",
                    opts.dest.display(),
                    meta.len(),
                    size
                );
            }
        }
        if !dest_usable {
            // Dest missing/empty: preserve bad ranges, re-fetch finished data.
            map.reopen_finished_as_nontried();
        }
    }

    let dest = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(!resumed)
        .open(&opts.dest)
        .with_context(|| format!("opening destination {}", opts.dest.display()))?;
    if dest.metadata()?.is_file() && dest.metadata()?.len() != size {
        dest.set_len(size)?;
    }

    image_with_dest(reader, dest, map, opts, sink, stop)
}

/// Positioned destination writer, so tests can inject an ENOSPC-full
/// destination without a real full filesystem.
trait DestWriter {
    fn write_all_at(&self, buf: &[u8], offset: u64) -> std::io::Result<()>;
    fn sync_data(&self) -> std::io::Result<()>;
}

impl DestWriter for std::fs::File {
    fn write_all_at(&self, buf: &[u8], offset: u64) -> std::io::Result<()> {
        FileExt::write_all_at(self, buf, offset)
    }

    fn sync_data(&self) -> std::io::Result<()> {
        std::fs::File::sync_data(self)
    }
}

/// Core imaging loop shared by [`image_from_reader`] and the
/// fault-injecting tests: checkpoints the map, then runs the four passes.
/// The map must already be loaded/validated (see [`image_from_reader`]).
fn image_with_dest<R: SectorReader + ?Sized, W: DestWriter>(
    reader: &R,
    dest: W,
    map: MapFile,
    opts: &ImageOptions,
    sink: &dyn ProgressSink,
    stop: Option<&AtomicBool>,
) -> Result<ImageStats> {
    let size = reader.size();
    let sector = opts.sector_size;
    let block = align_down(opts.block_size, sector).max(sector);
    let mut imager = Imager {
        reader,
        dest,
        dest_path: &opts.dest,
        finished: map.bytes(Status::Finished),
        bad: map.bytes(Status::Bad),
        map,
        map_path: &opts.map,
        sector,
        block,
        sink,
        stop,
        unsaved: 0,
        buf: vec![0u8; block as usize],
    };
    imager.checkpoint()?;
    let completed = imager.run_passes()?;
    imager.checkpoint()?;
    Ok(ImageStats {
        size,
        finished: imager.map.bytes(Status::Finished),
        bad: imager.map.bytes(Status::Bad),
        nontried: imager.map.bytes(Status::Nontried),
        stopped: !completed,
    })
}

struct Imager<'a, R: SectorReader + ?Sized, W: DestWriter> {
    reader: &'a R,
    dest: W,
    dest_path: &'a Path,
    map: MapFile,
    map_path: &'a Path,
    sector: u64,
    block: u64,
    finished: u64,
    bad: u64,
    sink: &'a dyn ProgressSink,
    stop: Option<&'a AtomicBool>,
    unsaved: u64,
    buf: Vec<u8>,
}

impl<R: SectorReader + ?Sized, W: DestWriter> Imager<'_, R, W> {
    fn stopped(&self) -> bool {
        self.stop.is_some_and(|s| s.load(Ordering::Relaxed))
    }

    fn checkpoint(&mut self) -> Result<()> {
        self.dest.sync_data()?;
        self.map.save(self.map_path)?;
        self.unsaved = 0;
        Ok(())
    }

    /// Returns `Ok(false)` if a stop was requested before all passes ran.
    fn run_passes(&mut self) -> Result<bool> {
        for pass in 0..4 {
            let name = ["image-skim", "image-forward", "image-reverse", "image-retry"][pass];
            self.sink.emit(ProgressEvent::PhaseStart { name });
            let done = match pass {
                0 => self.pass_skim()?,
                1 => self.pass_forward()?,
                2 => self.pass_reverse()?,
                _ => self.pass_retry()?,
            };
            if !done {
                return Ok(false);
            }
            self.checkpoint()?;
        }
        Ok(true)
    }

    /// Read one chunk; on success write it and mark finished, otherwise mark
    /// bad. Returns whether the read succeeded. Never-retryable errors abort
    /// the whole run (after a checkpoint, so the map stays resumable):
    /// destination-full (ENOSPC) and source-vanished (ENODEV/ENXIO).
    fn copy(&mut self, offset: u64, len: u64) -> Result<bool> {
        let n = len as usize;
        self.sink.emit(ProgressEvent::ClusterRange {
            start: offset / self.sector,
            count: len.div_ceil(self.sector),
            state: ClusterState::Reading,
        });
        let was_bad = self.map.bytes_in(offset, len, Status::Bad);
        let ok = match self.reader.read_exact_at(&mut self.buf[..n], offset) {
            Ok(()) => true,
            Err(e) if source_device_gone(&e) => {
                let _ = self.checkpoint();
                bail!(
                    "source device disappeared while reading at offset {offset:#x} \
                     (ENODEV/ENXIO — drive unplugged or lost); partial progress is \
                     saved in the mapfile, re-run once the device is back to resume"
                );
            }
            Err(_) => false,
        };
        if ok {
            if let Err(e) = self.dest.write_all_at(&self.buf[..n], offset) {
                if dest_full(&e) {
                    let _ = self.checkpoint();
                    bail!(
                        "destination {} is full — the write at offset {offset:#x} hit \
                         no-space-left (ENOSPC), so retrying can never succeed; partial \
                         progress is saved in the mapfile, free up space or use a larger \
                         destination, then re-run to resume",
                        self.dest_path.display()
                    );
                }
                return Err(e).with_context(|| format!("writing destination at offset {offset:#x}"));
            }
            self.map.set(offset, len, Status::Finished);
            self.finished += len;
            self.bad -= was_bad;
        } else {
            self.map.set(offset, len, Status::Bad);
            self.bad += len - was_bad;
            self.sink.emit(ProgressEvent::Bad { offset, len });
        }
        self.sink.emit(ProgressEvent::Stats {
            label: "image_copied",
            value: self.finished,
        });
        self.sink.emit(ProgressEvent::Stats {
            label: "image_bad",
            value: self.bad,
        });
        self.unsaved += len;
        if self.unsaved >= SAVE_EVERY {
            self.checkpoint()?;
        }
        Ok(ok)
    }

    fn pass_skim(&mut self) -> Result<bool> {
        let max_skip = align_down(self.map.size / 100, self.sector).max(self.block);
        let (mut pos, mut skip) = (0u64, 0u64);
        while let Some((start, end)) = self.map.next_range(pos, |s| s == Status::Nontried) {
            if self.stopped() {
                return Ok(false);
            }
            let len = self.block.min(end - start);
            if self.copy(start, len)? {
                skip = 0;
                pos = start + len;
            } else {
                skip = if skip == 0 {
                    self.block
                } else {
                    (skip * 2).min(max_skip)
                };
                pos = start + len + skip;
            }
        }
        Ok(true)
    }

    fn pass_forward(&mut self) -> Result<bool> {
        let mut pos = 0u64;
        while let Some((start, end)) = self.map.next_range(pos, |s| s == Status::Nontried) {
            if self.stopped() {
                return Ok(false);
            }
            let len = self.block.min(end - start);
            pos = if self.copy(start, len)? { start + len } else { end };
        }
        Ok(true)
    }

    fn pass_reverse(&mut self) -> Result<bool> {
        let mut before = self.map.size;
        while let Some((lo, end)) = self.map.prev_range(before, |s| s == Status::Nontried) {
            if self.stopped() {
                return Ok(false);
            }
            let start = align_down(end.saturating_sub(self.block), self.sector).max(lo);
            before = if self.copy(start, end - start)? { start } else { lo };
        }
        Ok(true)
    }

    fn pass_retry(&mut self) -> Result<bool> {
        let mut pos = 0u64;
        while let Some((start, end)) = self.map.next_range(pos, |s| s != Status::Finished) {
            if self.stopped() {
                return Ok(false);
            }
            let len = self.sector.min(end - start);
            self.copy(start, len)?;
            pos = start + len;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::RecordingSink;
    use crate::recover::reader::{FaultReader, MemImage};
    use std::cell::{Cell, RefCell};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "chkntfs-image-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }

        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Stops the run after N chunk reads.
    struct StopAfter<'a> {
        stop: &'a AtomicBool,
        left: Cell<u32>,
    }

    impl ProgressSink for StopAfter<'_> {
        fn emit(&self, event: ProgressEvent) {
            if matches!(event, ProgressEvent::ClusterRange { .. }) {
                let n = self.left.get().saturating_sub(1);
                self.left.set(n);
                if n == 0 {
                    self.stop.store(true, Ordering::Relaxed);
                }
            }
        }
    }

    /// Records every requested read range.
    struct CountingReader<R: SectorReader> {
        inner: R,
        reads: RefCell<Vec<(u64, u64)>>,
    }

    impl<R: SectorReader> SectorReader for CountingReader<R> {
        fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> crate::error::Result<()> {
            self.reads.borrow_mut().push((offset, buf.len() as u64));
            self.inner.read_exact_at(buf, offset)
        }

        fn size(&self) -> u64 {
            self.inner.size()
        }
    }

    const SECTOR: u64 = 512;
    const BAD: (u64, u64) = (10240, 11264);

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8 ^ (i / 512) as u8).collect()
    }

    fn opts(dir: &TempDir) -> ImageOptions {
        ImageOptions {
            source: dir.join("no-such-source"),
            dest: dir.join("out.img"),
            map: dir.join("out.map"),
            sector_size: SECTOR,
            block_size: 4096,
            // Tests use FaultReader path via image_from_reader; sync adaptive is fine.
            adaptive: AdaptiveOptions {
                io_timeout_ms: 0,
                ..AdaptiveOptions::default()
            },
        }
    }

    fn assert_dest_matches(dest: &Path, src: &[u8], bad: &[(u64, u64)]) {
        let out = std::fs::read(dest).unwrap();
        assert_eq!(out.len(), src.len());
        for (i, (a, b)) in out.iter().zip(src).enumerate() {
            let i = i as u64;
            if bad.iter().any(|&(s, e)| i >= s && i < e) {
                assert_eq!(*a, 0, "bad byte {i} should be zero");
            } else {
                assert_eq!(a, b, "byte {i} differs");
            }
        }
    }

    #[test]
    fn map_roundtrip_and_coalesce() {
        let dir = TempDir::new("map");
        let mut m = MapFile::new(10_000, 512);
        m.set(0, 2000, Status::Finished);
        m.set(2000, 1000, Status::Finished);
        m.set(5000, 500, Status::Bad);
        m.set(5500, 500, Status::Bad);
        m.set(1500, 100, Status::Nontried);
        m.set(1500, 100, Status::Finished);
        assert_eq!(
            m.ranges(),
            &[
                MapRange { offset: 0, len: 3000, status: Status::Finished },
                MapRange { offset: 3000, len: 2000, status: Status::Nontried },
                MapRange { offset: 5000, len: 1000, status: Status::Bad },
                MapRange { offset: 6000, len: 4000, status: Status::Nontried },
            ]
        );
        assert_eq!(m.bytes(Status::Finished), 3000);
        assert_eq!(m.bytes(Status::Bad), 1000);
        assert_eq!(m.bytes(Status::Nontried), 6000);

        let path = dir.join("m.map");
        m.save(&path).unwrap();
        assert!(!dir.join("m.map.tmp").exists());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("# chkntfs-map 1\n# size=10000 sector=512\n"));
        assert!(text.contains("5000 1000 bad\n"));
        assert_eq!(MapFile::load(&path).unwrap().unwrap(), m);
        assert!(MapFile::load(&dir.join("absent")).unwrap().is_none());
    }

    #[test]
    fn map_parse_coalesces_and_validates() {
        let text = "# chkntfs-map 1\n# size=300 sector=512\n0 100 finished\n100 100 finished\n200 100 bad\n";
        let m = MapFile::parse(text).unwrap();
        assert_eq!(m.ranges().len(), 2);
        assert_eq!(m.ranges()[0].len, 200);
        assert!(MapFile::parse("garbage\n").is_err());
        assert!(MapFile::parse("# chkntfs-map 1\n# size=300 sector=512\n0 100 finished\n").is_err());
        assert!(
            MapFile::parse("# chkntfs-map 1\n# size=300 sector=512\n0 100 finished\n200 100 bad\n")
                .is_err()
        );
        assert!(
            MapFile::parse("# chkntfs-map 1\n# size=100 sector=512\n0 100 weird\n").is_err()
        );
    }

    #[test]
    fn faulted_image_marks_bad_and_copies_good() {
        let dir = TempDir::new("fault");
        let src = pattern(64 * 1024);
        let reader = FaultReader::new(MemImage::new(src.clone()), vec![BAD]);
        let sink = RecordingSink::new();
        let st = image_from_reader(&reader, &opts(&dir), &sink, None).unwrap();

        assert!(!st.stopped);
        assert_eq!(st.bad, BAD.1 - BAD.0);
        assert_eq!(st.nontried, 0);
        assert_eq!(st.finished, st.size - st.bad);
        assert_dest_matches(&dir.join("out.img"), &src, &[BAD]);

        let map = MapFile::load(&dir.join("out.map")).unwrap().unwrap();
        assert!(map.ranges().contains(&MapRange {
            offset: BAD.0,
            len: BAD.1 - BAD.0,
            status: Status::Bad,
        }));
        assert_eq!(
            sink.phase_names(),
            vec!["image-skim", "image-forward", "image-reverse", "image-retry"]
        );
        assert!(sink.summary().contains("bad:0x2800+"));
    }

    #[test]
    fn resume_from_partial_map_completes() {
        let dir = TempDir::new("resume");
        let src = pattern(64 * 1024);
        let o = opts(&dir);

        let stop = AtomicBool::new(false);
        let sink = StopAfter {
            stop: &stop,
            left: Cell::new(5),
        };
        let reader = FaultReader::new(MemImage::new(src.clone()), vec![BAD]);
        let first = image_from_reader(&reader, &o, &sink, Some(&stop)).unwrap();
        assert!(first.stopped);
        assert!(first.nontried > 0 && first.finished > 0);
        let saved = MapFile::load(&o.map).unwrap().unwrap();
        assert_eq!(saved.bytes(Status::Finished), first.finished);

        let counting = CountingReader {
            inner: FaultReader::new(MemImage::new(src.clone()), vec![BAD]),
            reads: RefCell::new(Vec::new()),
        };
        let second = image_from_reader(&counting, &o, &NullSink, None).unwrap();
        assert!(!second.stopped);
        assert_eq!(second.nontried, 0);
        assert_eq!(second.bad, BAD.1 - BAD.0);
        assert_dest_matches(&o.dest, &src, &[BAD]);
        let reread: u64 = counting
            .reads
            .borrow()
            .iter()
            .filter(|&&(off, len)| {
                saved.bytes_in(off, len, Status::Finished) > 0
            })
            .count() as u64;
        assert_eq!(reread, 0, "resume must not re-read finished ranges");
    }

    #[test]
    fn retry_heals_bad_ranges_on_later_run() {
        let dir = TempDir::new("heal");
        let src = pattern(32 * 1024);
        let o = opts(&dir);
        let flaky = FaultReader::new(MemImage::new(src.clone()), vec![(4096, 8192)]);
        let first = image_from_reader(&flaky, &o, &NullSink, None).unwrap();
        assert_eq!(first.bad, 4096);

        let healthy = MemImage::new(src.clone());
        let second = image_from_reader(&healthy, &o, &NullSink, None).unwrap();
        assert_eq!(second.bad, 0);
        assert_eq!(second.finished, second.size);
        assert_dest_matches(&o.dest, &src, &[]);
    }

    #[test]
    fn size_mismatch_refuses_stale_map() {
        let dir = TempDir::new("stale");
        let o = opts(&dir);
        MapFile::new(999, 512).save(&o.map).unwrap();
        let src = pattern(8192);
        let err = image_from_reader(&MemImage::new(src), &o, &NullSink, None).unwrap_err();
        assert!(
            err.to_string().contains("mapfile") && err.to_string().contains("bytes"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn resume_recreates_missing_dest_keeping_bad_marks() {
        let dir = TempDir::new("missing_dest");
        let src = pattern(16 * 1024);
        let o = opts(&dir);
        let flaky = FaultReader::new(MemImage::new(src.clone()), vec![BAD]);
        let first = image_from_reader(&flaky, &o, &NullSink, None).unwrap();
        assert!(first.bad > 0);
        std::fs::remove_file(&o.dest).unwrap();
        // Map kept: bad stays bad; finished must be re-copied into a new dest.
        let second =
            image_from_reader(&FaultReader::new(MemImage::new(src.clone()), vec![BAD]), &o, &NullSink, None)
                .unwrap();
        assert!(!second.stopped);
        assert_eq!(second.bad, first.bad);
        assert_eq!(second.finished, second.size - second.bad);
        assert_dest_matches(&o.dest, &src, &[BAD]);
    }

    #[test]
    fn run_image_copies_file_and_never_touches_source() {
        let dir = TempDir::new("disk");
        let src = pattern(70_000);
        let src_path = dir.join("src.img");
        std::fs::write(&src_path, &src).unwrap();
        let mut o = opts(&dir);
        o.source = src_path.clone();
        let st = run_image(&o).unwrap();
        assert_eq!((st.finished, st.bad, st.nontried), (70_000, 0, 0));
        assert_dest_matches(&o.dest, &src, &[]);
        assert_eq!(std::fs::read(&src_path).unwrap(), src);

        let mut same = o.clone();
        same.dest = src_path.clone();
        assert!(run_image(&same).is_err());
        assert_eq!(std::fs::read(&src_path).unwrap(), src);
    }

    /// Destination that accepts `ok_writes` writes, then fails with ENOSPC.
    /// The counter is borrowed so it survives the move into the imager.
    struct FullAfter<'a> {
        ok_writes: u32,
        writes: &'a Cell<u32>,
    }

    impl DestWriter for FullAfter<'_> {
        fn write_all_at(&self, _buf: &[u8], _offset: u64) -> std::io::Result<()> {
            let n = self.writes.get() + 1;
            self.writes.set(n);
            if n > self.ok_writes {
                Err(std::io::Error::from_raw_os_error(28)) // ENOSPC
            } else {
                Ok(())
            }
        }

        fn sync_data(&self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Source whose reads all fail with the given errno (device vanished).
    struct VanishedSource {
        errno: i32,
        size: u64,
    }

    impl SectorReader for VanishedSource {
        fn read_exact_at(&self, _buf: &mut [u8], offset: u64) -> crate::error::Result<()> {
            Err(crate::error::NtfsError::Io {
                offset,
                source: std::io::Error::from_raw_os_error(self.errno),
            })
        }

        fn size(&self) -> u64 {
            self.size
        }
    }

    #[test]
    fn destination_full_aborts_promptly_and_map_stays_resumable() {
        let dir = TempDir::new("destfull");
        let src = pattern(64 * 1024);
        let o = opts(&dir);
        let writes = Cell::new(0);
        let dest = FullAfter {
            ok_writes: 3,
            writes: &writes,
        };
        let err = image_with_dest(
            &MemImage::new(src.clone()),
            dest,
            MapFile::new(src.len() as u64, SECTOR),
            &o,
            &NullSink,
            None,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("destination") && msg.contains("full"),
            "message should say the destination is full: {msg}"
        );
        // Aborted immediately: exactly one failing write, no retries, no
        // further passes.
        assert_eq!(writes.get(), 4);

        // The map is saved and valid for a later resume.
        let map = MapFile::load(&o.map).unwrap().unwrap();
        assert_eq!(map.size, src.len() as u64);
        assert_eq!(map.bytes(Status::Finished), 3 * 4096);
        assert_eq!(map.bytes(Status::Bad), 0);
        assert_eq!(map.bytes(Status::Nontried), map.size - 3 * 4096);

        // Resume with a real destination: ranges finished before the disk
        // filled are never re-read, and the run completes.
        std::fs::write(&o.dest, vec![0u8; src.len()]).unwrap();
        let counting = CountingReader {
            inner: MemImage::new(src.clone()),
            reads: RefCell::new(Vec::new()),
        };
        let second = image_from_reader(&counting, &o, &NullSink, None).unwrap();
        assert!(!second.stopped);
        assert_eq!(second.finished, second.size);
        assert_eq!(second.bad, 0);
        let reread = counting
            .reads
            .borrow()
            .iter()
            .filter(|&&(off, len)| map.bytes_in(off, len, Status::Finished) > 0)
            .count();
        assert_eq!(reread, 0, "resume must not re-read pre-fill ranges");
        // The fake destination never held the pre-fill bytes, so that span
        // is the only hole; everything past it must match the source.
        assert_dest_matches(&o.dest, &src, &[(0, 3 * 4096)]);
    }

    #[test]
    fn vanished_source_aborts_with_clear_error_and_resumable_map() {
        for errno in [19, 6] {
            let dir = TempDir::new("gone");
            let o = opts(&dir);
            let size = 32 * 1024u64;
            let err = image_with_dest(
                &VanishedSource { errno, size },
                FullAfter {
                    ok_writes: u32::MAX,
                    writes: &Cell::new(0),
                },
                MapFile::new(size, SECTOR),
                &o,
                &NullSink,
                None,
            )
            .unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("source device disappeared"),
                "errno {errno}: {msg}"
            );
            // Nothing was written and nothing marked bad: everything stays
            // nontried, so a later run resumes cleanly.
            let map = MapFile::load(&o.map).unwrap().unwrap();
            assert_eq!(map.bytes(Status::Finished), 0, "errno {errno}");
            assert_eq!(map.bytes(Status::Bad), 0, "errno {errno}");
            assert_eq!(map.bytes(Status::Nontried), size, "errno {errno}");
        }
    }

    #[test]
    fn status_at_past_size_is_nontried() {
        let mut map = MapFile::new(100, 512);
        map.set(0, 50, Status::Finished);
        map.set(50, 50, Status::Bad);
        assert_eq!(map.status_at(0), Status::Finished);
        assert_eq!(map.status_at(49), Status::Finished);
        assert_eq!(map.status_at(50), Status::Bad);
        assert_eq!(map.status_at(99), Status::Bad);
        assert_eq!(map.status_at(100), Status::Nontried);
        assert_eq!(map.status_at(1000), Status::Nontried);
    }

    #[test]
    fn map_gap_reader_zero_fills_bad_hole() {
        let mut data = vec![0u8; 300];
        data[..100].fill(0x11);
        data[100..200].fill(0x22);
        data[200..].fill(0x33);
        let mut map = MapFile::new(300, 512);
        map.set(0, 300, Status::Finished);
        map.set(100, 100, Status::Bad);
        let reader = MapGapReader::new(MemImage::new(data), map);
        let mut buf = [0u8; 300];
        reader.read_exact_at(&mut buf, 0).unwrap();
        assert_eq!(&buf[..100], &[0x11u8; 100]);
        assert_eq!(&buf[100..200], &[0u8; 100]);
        assert_eq!(&buf[200..], &[0x33u8; 100]);
        assert_eq!(
            reader.take_unreadable(),
            vec![UnreadableRange {
                offset: 100,
                len: 100
            }]
        );
    }

    #[test]
    fn map_gap_reader_nontried_is_a_gap_and_finished_is_raw() {
        let mut data = vec![0u8; 300];
        data[..100].fill(0x11);
        data[100..200].fill(0x22);
        data[200..].fill(0x33);
        let mut map = MapFile::new(300, 512);
        map.set(0, 100, Status::Finished);
        map.set(100, 100, Status::Nontried);
        map.set(200, 100, Status::Finished);
        let reader = MapGapReader::new(MemImage::new(data), map);
        let mut buf = [0u8; 300];
        reader.read_exact_at(&mut buf, 0).unwrap();
        assert_eq!(&buf[..100], &[0x11u8; 100]);
        assert_eq!(&buf[100..200], &[0u8; 100]);
        assert_eq!(&buf[200..], &[0x33u8; 100]);
        assert_eq!(
            reader.take_unreadable(),
            vec![UnreadableRange {
                offset: 100,
                len: 100
            }]
        );

        let raw = vec![0x55u8; 300];
        let mut finished = MapFile::new(300, 512);
        finished.set(0, 300, Status::Finished);
        let reader = MapGapReader::new(MemImage::new(raw.clone()), finished);
        let mut buf = [0u8; 300];
        reader.read_exact_at(&mut buf, 0).unwrap();
        assert_eq!(buf.as_slice(), raw.as_slice());
        assert!(reader.take_unreadable().is_empty());
    }

    #[test]
    fn map_gap_reader_propagates_device_gone_on_finished_bytes() {
        struct Gone;
        impl SectorReader for Gone {
            fn read_exact_at(&self, _buf: &mut [u8], offset: u64) -> crate::error::Result<()> {
                Err(crate::error::NtfsError::Io {
                    offset,
                    source: std::io::Error::from_raw_os_error(19),
                })
            }
            fn size(&self) -> u64 {
                300
            }
        }

        let mut finished = MapFile::new(300, 512);
        finished.set(0, 300, Status::Finished);
        let reader = MapGapReader::new(Gone, finished);
        let mut buf = [0u8; 10];
        let err = reader.read_exact_at(&mut buf, 0).unwrap_err();
        match err {
            crate::error::NtfsError::Io { source, .. } => {
                assert_eq!(source.raw_os_error(), Some(19));
            }
            other => panic!("expected device-gone Io, got {other:?}"),
        }

        // A hole is not read, so a vanished device under a bad range does not surface.
        let mut bad = MapFile::new(300, 512);
        bad.set(0, 300, Status::Bad);
        let reader = MapGapReader::new(Gone, bad);
        let mut buf = [1u8; 10];
        reader.read_exact_at(&mut buf, 0).unwrap();
        assert_eq!(buf, [0u8; 10]);
        assert_eq!(
            reader.take_unreadable(),
            vec![UnreadableRange { offset: 0, len: 10 }]
        );
    }
}
