#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut page = data[..data.len().min(64 * 1024)].to_vec();
    while page.is_empty() || !page.len().is_multiple_of(512) {
        page.push(0);
    }
    let info = chkntfs::logfile::classify_restart_page(&page);
    let _ = format!("{:?}", info.state);
});
