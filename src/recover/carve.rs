//! R4 signature carving over free clusters (PhotoRec-style, contiguous only).

use std::fs::{self, File};
use std::io::Write;
use sha2::{Digest, Sha256};

use crate::attr::types;
use crate::volume::MFT_BITMAP;

use super::extract::{RecoverOptions, RecoverVolume};
use super::manifest::{ManifestEntry, ManifestWriter, RecoverStatus};
use super::reader::SectorReader;

/// One built-in file signature.
struct Sig {
    name: &'static str,
    ext: &'static str,
    header: &'static [u8],
    /// Optional footer; when present, carve ends at footer (inclusive).
    footer: Option<&'static [u8]>,
    /// Max bytes to emit when no footer is found.
    max_len: u64,
}

const SIGS: &[Sig] = &[
    Sig {
        name: "jpeg",
        ext: "jpg",
        header: &[0xFF, 0xD8, 0xFF],
        footer: Some(&[0xFF, 0xD9]),
        max_len: 32 * 1024 * 1024,
    },
    Sig {
        name: "png",
        ext: "png",
        header: &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A],
        footer: Some(&[0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82]),
        max_len: 64 * 1024 * 1024,
    },
    Sig {
        name: "gif",
        ext: "gif",
        header: b"GIF8",
        footer: Some(&[0x00, 0x3B]),
        max_len: 16 * 1024 * 1024,
    },
    Sig {
        name: "pdf",
        ext: "pdf",
        header: b"%PDF-",
        footer: Some(b"%%EOF"),
        max_len: 64 * 1024 * 1024,
    },
    Sig {
        name: "zip",
        ext: "zip",
        header: &[0x50, 0x4B, 0x03, 0x04],
        footer: Some(&[0x50, 0x4B, 0x05, 0x06]),
        max_len: 64 * 1024 * 1024,
    },
    Sig {
        name: "elf",
        ext: "elf",
        header: &[0x7F, 0x45, 0x4C, 0x46],
        footer: None,
        max_len: 16 * 1024 * 1024,
    },
    Sig {
        name: "pe",
        ext: "exe",
        header: &[0x4D, 0x5A],
        footer: None,
        max_len: 16 * 1024 * 1024,
    },
];

fn match_sig(buf: &[u8]) -> Option<&'static Sig> {
    SIGS.iter().find(|s| buf.starts_with(s.header))
}

/// Load volume `$Bitmap` bits; `None` if unavailable.
fn load_bitmap_bits<R: SectorReader>(vol: &RecoverVolume<R>) -> Option<Vec<u8>> {
    let rec = vol.read_record(MFT_BITMAP).ok()?;
    let attr = rec.find_attr(types::DATA).ok().flatten()?;
    let (bits, _) = super::extract::read_attr_bytes(vol, &attr).ok()?;
    Some(bits)
}

fn bit_allocated(bits: &[u8], lcn: u64) -> bool {
    let byte = (lcn / 8) as usize;
    let bit = (lcn % 8) as u8;
    byte < bits.len() && bits[byte] & (1 << bit) != 0
}

fn find_in(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Carve free (or all, when bitmap missing) clusters for known signatures.
pub fn carve_free_clusters<R: SectorReader>(
    vol: &RecoverVolume<R>,
    opts: &RecoverOptions,
    manifest: &mut ManifestWriter,
) -> anyhow::Result<u64> {
    let bitmap = load_bitmap_bits(vol);
    carve_clusters(vol, opts, manifest, bitmap)
}

/// Like [`carve_free_clusters`], but the caller supplies the `$Bitmap` bits
/// (mft-carve mode loads them from the carved record 6 instead of walking
/// the destroyed MFT). `None` carves all clusters.
pub fn carve_clusters<R: SectorReader>(
    vol: &RecoverVolume<R>,
    opts: &RecoverOptions,
    manifest: &mut ManifestWriter,
    bitmap: Option<Vec<u8>>,
) -> anyhow::Result<u64> {
    let cluster = vol.bytes_per_cluster.max(512);
    let disk_size = vol.reader.size();
    let total_clusters = disk_size / cluster;
    let carve_root = opts.output.join("carved");
    if !opts.dry_run {
        fs::create_dir_all(&carve_root)?;
        for s in SIGS {
            fs::create_dir_all(carve_root.join(s.name))?;
        }
    }

    let mut counters = [0u64; SIGS.len()];
    let mut carved = 0u64;
    let mut lcn = 1u64; // skip boot
    let mut cluster_buf = vec![0u8; cluster as usize];

    while lcn < total_clusters {
        let free = match &bitmap {
            Some(bits) => !bit_allocated(bits, lcn),
            None => true,
        };
        if !free {
            lcn += 1;
            continue;
        }
        let off = lcn * cluster;
        if off + cluster > disk_size {
            break;
        }
        vol.reader.clear_unreadable();
        if vol.reader.read_exact_at(&mut cluster_buf, off).is_err() {
            lcn += 1;
            continue;
        }
        let Some(sig) = match_sig(&cluster_buf) else {
            lcn += 1;
            continue;
        };
        let sig_idx = SIGS.iter().position(|s| s.name == sig.name).unwrap_or(0);

        // Grow contiguous free run until footer or max_len.
        let mut data = cluster_buf.clone();
        let mut end_lcn = lcn;
        let mut done = false;
        if let Some(footer) = sig.footer
            && let Some(pos) = find_in(&data, footer)
        {
            data.truncate(pos + footer.len());
            done = true;
        }
        while !done && (data.len() as u64) < sig.max_len {
            let next = end_lcn + 1;
            if next >= total_clusters {
                break;
            }
            let next_free = match &bitmap {
                Some(bits) => !bit_allocated(bits, next),
                None => true,
            };
            if !next_free {
                break;
            }
            let noff = next * cluster;
            if noff + cluster > disk_size {
                break;
            }
            let mut next_buf = vec![0u8; cluster as usize];
            if vol.reader.read_exact_at(&mut next_buf, noff).is_err() {
                break;
            }
            // Stop if another header begins this cluster (avoid swallowing next file).
            if match_sig(&next_buf).is_some() && sig.footer.is_some() {
                break;
            }
            data.extend_from_slice(&next_buf);
            end_lcn = next;
            if let Some(footer) = sig.footer
                && let Some(pos) = find_in(&data, footer)
            {
                data.truncate(pos + footer.len());
                done = true;
            }
        }
        if data.len() as u64 > sig.max_len {
            data.truncate(sig.max_len as usize);
        }

        counters[sig_idx] += 1;
        let n = counters[sig_idx];
        let rel = format!("carved/{}/{:05}.{}", sig.name, n, sig.ext);
        let abs = opts.output.join(&rel);
        let size = data.len() as u64;
        let sha = if opts.hash {
            let mut h = Sha256::new();
            h.update(&data);
            Some(format!("{:x}", h.finalize()))
        } else {
            None
        };

        if !opts.dry_run {
            if let Some(parent) = abs.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut f = File::create(&abs)?;
            f.write_all(&data)?;
        }

        let entry = ManifestEntry {
            path: rel,
            mft_record: 0,
            size,
            status: RecoverStatus::Carved,
            stream: None,
            sha256: sha,
            unreadable: vec![],
            reason: Some(format!(
                "signature {} at LCN {}..{} (byte {}..{})",
                sig.name,
                lcn,
                end_lcn,
                lcn * cluster,
                lcn * cluster + size
            )),
        };
        manifest.write_entry(&entry)?;
        carved += 1;
        lcn = end_lcn + 1;
    }
    Ok(carved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_jpeg_png_pdf() {
        assert_eq!(match_sig(&[0xFF, 0xD8, 0xFF, 0xE0]).map(|s| s.name), Some("jpeg"));
        assert_eq!(
            match_sig(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]).map(|s| s.name),
            Some("png")
        );
        assert_eq!(match_sig(b"%PDF-1.4").map(|s| s.name), Some("pdf"));
        assert!(match_sig(b"notasignature").is_none());
    }

    #[test]
    fn find_footer() {
        let data = b"xxxx\xFF\xD9yyyy";
        assert_eq!(find_in(data, &[0xFF, 0xD9]), Some(4));
    }
}
