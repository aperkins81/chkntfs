#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(64 * 1024)];
    let mut buf = data.to_vec();
    while buf.is_empty() || !buf.len().is_multiple_of(512) {
        buf.push(0);
    }
    let Ok(rec) = chkntfs::mft::MftRecord::parse(buf, 512, 0) else {
        return;
    };
    let _ = rec.is_in_use();
    let _ = rec.is_directory();
    let _ = rec.base_record_number();
    for attr in rec.attributes() {
        match attr {
            Ok(a) => {
                let _ = a.type_name();
                let _ = a.is_compressed();
                let _ = rec.resident_data(&a);
            }
            Err(_) => break,
        }
    }
    let _ = rec.find_attr(0x80);
    let _ = rec.find_attrs(0x30);
});
