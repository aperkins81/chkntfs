//! Raw device / image file access with positioned (pread-style) reads,
//! so concurrent reads never fight over a shared cursor.

use std::fs::OpenOptions;
use std::io::Seek;
use std::os::unix::fs::{FileExt, FileTypeExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use crate::error::{NtfsError, Result};

#[derive(Debug)]
pub struct Disk {
    pub path: PathBuf,
    file: std::fs::File,
    pub size: u64,
    pub writable: bool,
    is_block_device: bool,
}

impl Disk {
    /// Open a block device or image file read-only.
    pub fn open_ro(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let file = std::fs::File::open(p)
            .map_err(|e| NtfsError::Io { offset: 0, source: e })?;
        let size = device_size(&file)
            .map_err(|e| NtfsError::Io { offset: 0, source: e })?;
        let is_block_device = p
            .metadata()
            .map(|m| m.file_type().is_block_device())
            .unwrap_or(false);
        Ok(Self {
            path: p.to_path_buf(),
            file,
            size,
            writable: false,
            is_block_device,
        })
    }

    /// Open read-write (fix mode only). Caller is responsible for confirmation.
    pub fn open_rw(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let file = OpenOptions::new().read(true).write(true).open(p)
            .map_err(|e| NtfsError::Io { offset: 0, source: e })?;
        let size = device_size(&file)
            .map_err(|e| NtfsError::Io { offset: 0, source: e })?;
        Ok(Self {
            path: p.to_path_buf(),
            file,
            size,
            writable: true,
            is_block_device: false,
        })
    }

    /// Positioned read: fills `buf` starting at byte `offset`. Returns error on short read.
    pub fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
        if offset + buf.len() as u64 > self.size {
            return Err(NtfsError::Io {
                offset,
                source: std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!("read past end (size {})", self.size),
                ),
            });
        }
        self.file
            .read_exact_at(buf, offset)
            .map_err(|e| NtfsError::Io { offset, source: e })
    }

    /// Positioned write (fix mode only).
    pub fn write_all_at(&self, buf: &[u8], offset: u64) -> Result<()> {
        if !self.writable {
            return Err(NtfsError::Parse("disk not opened read-write".into()));
        }
        self.file
            .write_all_at(buf, offset)
            .map_err(|e| NtfsError::Io { offset, source: e })
    }

    pub fn is_block_device(&self) -> bool {
        self.is_block_device
    }
}

/// Size of a block device or regular file. `metadata().len()` is 0 for block
/// devices on Linux, so seek to the end instead, which works for both.
fn device_size(file: &std::fs::File) -> std::io::Result<u64> {
    let meta_len = file.metadata()?.len();
    if meta_len > 0 {
        return Ok(meta_len);
    }
    // BLKGETSIZE64 would be nicer, but seek(End) works without libc bindings.
    let mut f = file;
    let end = f.seek(std::io::SeekFrom::End(0))?;
    f.seek(std::io::SeekFrom::Start(0))?;
    Ok(end)
}

// Silence unused warning for AsRawFd import kept for future ioctl use.
#[allow(dead_code)]
fn _fd(d: &Disk) -> i32 {
    d.file.as_raw_fd()
}
