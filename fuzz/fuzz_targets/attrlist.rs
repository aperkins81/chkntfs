#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(64 * 1024)];
    let _ = chkntfs::attrlist::decode_entries(data);
    let _ = chkntfs::attrlist::list_raw_attrs(data);
});
