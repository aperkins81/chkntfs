#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(4096)];
    if let Ok(boot) = chkntfs::boot::BootSector::parse(data.to_vec()) {
        let _ = boot.bytes_per_cluster();
        let _ = boot.total_clusters();
        let _ = boot.mft_record_size();
        let _ = boot.index_record_size();
        let _ = boot.backup_boot_offset();
        let _ = boot.oem();
    }
});
