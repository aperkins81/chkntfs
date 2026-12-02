#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(64 * 1024)];
    if let Ok(runs) = chkntfs::runlist::decode(data) {
        let _ = chkntfs::runlist::total_vcn_length(&runs);
        let vcn = data.first().copied().unwrap_or(0) as u64;
        let _ = chkntfs::runlist::vcn_to_lcn(&runs, vcn);
        if let Ok(enc) = chkntfs::runlist::encode(&runs) {
            let _ = chkntfs::runlist::decode(&enc);
        }
    }
});
