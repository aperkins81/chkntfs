#![no_main]

use libfuzzer_sys::fuzz_target;

// INDEX_ROOT and INDX blocks. Both must return errors on hostile input,
// never panic.
fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(64 * 1024)];
    if let Ok(root) = chkntfs::index::IndexRoot::parse(data) {
        let _ = root.entries_offset();
        let _ = root.index_length();
        let _ = root.flags();
        for entry in root.entries() {
            match entry {
                Ok(e) => {
                    let _ = e.file_name();
                    let _ = e.child_vcn();
                    let _ = e.is_end();
                }
                Err(_) => break,
            }
        }
    }
    let off = data.first().map(|b| *b as usize).unwrap_or(0);
    let len = data.get(1).map(|b| *b as usize).unwrap_or(0);
    for entry in chkntfs::index::entries_in(data, off, len, 0) {
        if entry.is_err() {
            break;
        }
    }

    let mut block = data.to_vec();
    while block.is_empty() || !block.len().is_multiple_of(512) {
        block.push(0);
    }
    if chkntfs::mst::apply_usa_fixups(&mut block, 512, "fuzz").is_ok() {
        let view = chkntfs::index::IndexBlockView::new(&block, 0);
        let _ = view.block_vcn();
        let _ = view.entries_offset();
        let _ = view.index_length();
        for entry in view.entries() {
            match entry {
                Ok(e) => {
                    let _ = e.file_name();
                    let _ = e.child_vcn();
                }
                Err(_) => break,
            }
        }
        let _ = chkntfs::index::collect_index_entries_with_end_child(&block);
    }
});
