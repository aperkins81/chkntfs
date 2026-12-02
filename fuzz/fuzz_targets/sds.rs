#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(64 * 1024)];
    let scan = chkntfs::sds::scan_sds_stream(data);
    for (_off, entry) in &scan.entries {
        let _ = chkntfs::sds::descriptor_looks_sane(&entry.descriptor);
        let _ = entry.with_recomputed_hash();
    }
    for problem in &scan.problems {
        let _ = problem.describe();
    }
    let key = &data[..data.len().min(4)];
    let body = &data[..data.len().min(20)];
    let _ = chkntfs::sds::parse_sii_entry(key, body);
    let _ = chkntfs::sds::security_hash(data);
    let _ = chkntfs::sds::quota_bytes_used(key, body);
    let _ = chkntfs::sds::quota_o_owner(data, key);
    let _ = chkntfs::sds::patch_quota_entry(data, 1);
});
