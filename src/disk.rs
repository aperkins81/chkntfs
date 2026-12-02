//! Raw device / image file access with positioned (pread-style) reads,
//! so concurrent reads never fight over a shared cursor.

use std::fs::OpenOptions;
use std::io::Seek;
use std::os::unix::fs::{FileExt, FileTypeExt};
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

    /// Read-only open for `info`, `recover`, and `rescue`.
    ///
    /// A fixed VHD's footer is not part of the payload length. Dynamic and
    /// differencing VHDs keep the full file size. Block devices are unchanged,
    /// so `check` / `fix` / `image` (which use [`Self::open_ro`]) are too.
    pub fn open_ro_payload(path: impl AsRef<Path>) -> Result<Self> {
        let mut disk = Self::open_ro(path)?;
        if let Some(crate::vhd::Footer::Fixed { payload }) = vhd_footer(&disk) {
            disk.size = payload;
        }
        Ok(disk)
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

/// One VHD note for a regular file. Block devices and ordinary images are silent.
pub fn print_vhd_note(path: &Path) {
    let Ok(disk) = Disk::open_ro(path) else {
        return;
    };
    if let Some(kind) = vhd_footer(&disk) {
        println!("{}", crate::vhd::note(kind));
    }
}

fn vhd_footer(disk: &Disk) -> Option<crate::vhd::Footer> {
    if disk.is_block_device || disk.size < crate::vhd::FOOTER_LEN as u64 {
        return None;
    }
    let mut buf = [0u8; crate::vhd::FOOTER_LEN];
    let off = disk.size - crate::vhd::FOOTER_LEN as u64;
    if disk.read_exact_at(&mut buf, off).is_err() {
        return None;
    }
    crate::vhd::classify(&buf, disk.size)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn footer(original: u64, disk_type: u32) -> [u8; 512] {
        let mut buf = [0u8; 512];
        buf[..8].copy_from_slice(b"conectix");
        buf[0x28..0x30].copy_from_slice(&original.to_be_bytes());
        buf[0x3C..0x40].copy_from_slice(&disk_type.to_be_bytes());
        buf
    }

    fn write_file(name: &str, bytes: &[u8]) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "chkntfs_vhd_{name}_{}",
            std::process::id()
        ));
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(bytes).unwrap();
        path
    }

    #[test]
    fn fixed_vhd_payload_excludes_the_footer() {
        let payload = vec![0x11u8; 4096];
        let mut bytes = payload.clone();
        bytes.extend_from_slice(&footer(payload.len() as u64, 2));
        let path = write_file("fixed", &bytes);
        let full = Disk::open_ro(&path).unwrap();
        assert_eq!(full.size, bytes.len() as u64);
        let limited = Disk::open_ro_payload(&path).unwrap();
        assert_eq!(limited.size, payload.len() as u64);
        let mut one = [0u8; 1];
        assert!(limited.read_exact_at(&mut one, payload.len() as u64).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dynamic_vhd_keeps_the_full_file_size() {
        let payload_len = 2048u64;
        let mut bytes = vec![0xA5u8; payload_len as usize];
        // Original size matches a fixed disk, but type 3 must not trim.
        bytes.extend_from_slice(&footer(payload_len, 3));
        let path = write_file("dynamic", &bytes);
        let limited = Disk::open_ro_payload(&path).unwrap();
        assert_eq!(limited.size, bytes.len() as u64);
        let mut one = [0u8; 1];
        assert!(limited.read_exact_at(&mut one, payload_len).is_ok());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn plain_image_size_is_unchanged() {
        let bytes = vec![0u8; 1024];
        let path = write_file("plain", &bytes);
        let limited = Disk::open_ro_payload(&path).unwrap();
        assert_eq!(limited.size, bytes.len() as u64);
        let _ = std::fs::remove_file(&path);
    }
}
