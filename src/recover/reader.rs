//! Positioned sector readers for recovery: plain, rescue (per-sector
//! fallback with zero-fill), and fault injection for tests.

use std::cell::RefCell;
use std::io::ErrorKind;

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

/// Wraps a reader and, on I/O error for a multi-sector request, retries
/// sector-by-sector. Failed sectors are zero-filled and recorded — mirrors
/// ntfsclone's `rescue_sector` / `read_rescue` behaviour.
pub struct RescueReader<R: SectorReader> {
    inner: R,
    sector_size: u64,
    unreadable: RefCell<Vec<UnreadableRange>>,
}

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

    pub fn unreadable(&self) -> Vec<UnreadableRange> {
        self.unreadable.borrow().clone()
    }

    pub fn clear_unreadable(&self) {
        self.unreadable.borrow_mut().clear();
    }

    pub fn inner(&self) -> &R {
        &self.inner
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

/// Test double: wraps a reader and injects EIO for any read overlapping the
/// configured absolute byte ranges.
pub struct FaultReader<R: SectorReader> {
    inner: R,
    /// Inclusive-start, exclusive-end absolute byte ranges that fail.
    faults: Vec<(u64, u64)>,
}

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
pub struct MemImage {
    pub data: RefCell<Vec<u8>>,
}

impl MemImage {
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data: RefCell::new(data),
        }
    }
}

impl SectorReader for MemImage {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
        let data = self.data.borrow();
        let end = offset as usize + buf.len();
        if end > data.len() {
            return Err(NtfsError::Io {
                offset,
                source: std::io::Error::new(ErrorKind::UnexpectedEof, "past end"),
            });
        }
        buf.copy_from_slice(&data[offset as usize..end]);
        Ok(())
    }

    fn size(&self) -> u64 {
        self.data.borrow().len() as u64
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
}
