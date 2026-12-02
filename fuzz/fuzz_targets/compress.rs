#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(64 * 1024)];
    let mut dest = vec![0u8; 8 * chkntfs::compress::NTFS_SB_SIZE];
    let _ = chkntfs::compress::decompress_unit(&mut dest, data);
    // Cluster size stays a real NTFS size; the unit exponent is clamped
    // inside unit_size_bytes (values above 20 return 0).
    let unit = data.first().copied().unwrap_or(0) as u16;
    let _ = chkntfs::compress::unit_size_bytes(4096, unit);
});
