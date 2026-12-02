#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = cap(data);
    if data.is_empty() {
        return;
    }
    let sector = match data[0] % 3 {
        0 => 512u16,
        1 => 1024,
        _ => 4096,
    };
    let mut buf = data.to_vec();
    pad_to_multiple(&mut buf, usize::from(sector));
    let _ = chkntfs::mst::apply_usa_fixups(&mut buf, sector, "fuzz");
});

fn cap(data: &[u8]) -> &[u8] {
    &data[..data.len().min(64 * 1024)]
}

fn pad_to_multiple(buf: &mut Vec<u8>, m: usize) {
    while buf.is_empty() || !buf.len().is_multiple_of(m) {
        buf.push(0);
    }
}
