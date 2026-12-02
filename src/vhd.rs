//! Fixed, dynamic, and differencing VHD footer recognition.
//!
//! The Microsoft VHD hard-disk footer is 512 bytes, stored big-endian.
//! Cookie `conectix` is at offset 0, original size is the 8-byte field at
//! `0x28`, and disk type is the 4-byte field at `0x3C` (2 fixed, 3 dynamic,
//! 4 differencing).

pub const FOOTER_LEN: usize = 512;

const ORIGINAL_SIZE_OFF: usize = 0x28;
const DISK_TYPE_OFF: usize = 0x3C;
const TYPE_FIXED: u32 = 2;
const TYPE_DYNAMIC: u32 = 3;
const TYPE_DIFFERENCING: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Footer {
    /// Fixed disk. `payload` is the byte length in front of the footer.
    Fixed { payload: u64 },
    /// Dynamic (3) or differencing (4). The file stays a raw image.
    DynamicOrDifferencing,
}

/// Classify the last 512 bytes of a file of `file_size` bytes.
///
/// A fixed disk matches only when the original size plus 512 equals
/// `file_size`. Any other disk type, or a fixed disk whose recorded size
/// does not match, is not a payload trim.
pub fn classify(footer: &[u8], file_size: u64) -> Option<Footer> {
    if footer.len() < FOOTER_LEN || file_size < FOOTER_LEN as u64 {
        return None;
    }
    if &footer[..8] != b"conectix" {
        return None;
    }
    let mut type_bytes = [0u8; 4];
    type_bytes.copy_from_slice(&footer[DISK_TYPE_OFF..DISK_TYPE_OFF + 4]);
    let disk_type = u32::from_be_bytes(type_bytes);
    match disk_type {
        TYPE_FIXED => {
            let mut size_bytes = [0u8; 8];
            size_bytes.copy_from_slice(&footer[ORIGINAL_SIZE_OFF..ORIGINAL_SIZE_OFF + 8]);
            let original = u64::from_be_bytes(size_bytes);
            if original.checked_add(FOOTER_LEN as u64) == Some(file_size) {
                Some(Footer::Fixed { payload: original })
            } else {
                None
            }
        }
        TYPE_DYNAMIC | TYPE_DIFFERENCING => Some(Footer::DynamicOrDifferencing),
        _ => None,
    }
}

pub fn note(footer: Footer) -> String {
    match footer {
        Footer::Fixed { payload } => {
            format!("note: fixed VHD footer ignored ({payload} bytes of payload)")
        }
        Footer::DynamicOrDifferencing => {
            "note: dynamic or differencing VHD is not read".to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn footer(original: u64, disk_type: u32) -> [u8; FOOTER_LEN] {
        let mut buf = [0u8; FOOTER_LEN];
        buf[..8].copy_from_slice(b"conectix");
        buf[ORIGINAL_SIZE_OFF..ORIGINAL_SIZE_OFF + 8].copy_from_slice(&original.to_be_bytes());
        buf[DISK_TYPE_OFF..DISK_TYPE_OFF + 4].copy_from_slice(&disk_type.to_be_bytes());
        buf
    }

    #[test]
    fn fixed_footer_matches_only_when_original_size_plus_footer_is_the_file() {
        let payload = 4096u64;
        let file_size = payload + FOOTER_LEN as u64;
        let kind = classify(&footer(payload, TYPE_FIXED), file_size);
        assert_eq!(kind, Some(Footer::Fixed { payload }));
        assert_eq!(
            note(kind.unwrap()),
            "note: fixed VHD footer ignored (4096 bytes of payload)"
        );
    }

    #[test]
    fn fixed_footer_with_a_mismatched_size_is_not_a_vhd() {
        let buf = footer(100, TYPE_FIXED);
        assert_eq!(classify(&buf, 4096), None);
    }

    #[test]
    fn dynamic_and_differencing_are_recognized_without_a_size_trim() {
        let payload = 2048u64;
        let file_size = payload + FOOTER_LEN as u64;
        assert_eq!(
            classify(&footer(payload, TYPE_DYNAMIC), file_size),
            Some(Footer::DynamicOrDifferencing)
        );
        assert_eq!(
            classify(&footer(payload, TYPE_DIFFERENCING), file_size),
            Some(Footer::DynamicOrDifferencing)
        );
        assert_eq!(
            note(Footer::DynamicOrDifferencing),
            "note: dynamic or differencing VHD is not read"
        );
    }

    #[test]
    fn other_cookies_and_disk_types_are_ignored() {
        let mut buf = footer(512, TYPE_FIXED);
        buf[..8].copy_from_slice(b"vhdxfile");
        assert_eq!(classify(&buf, 512 + FOOTER_LEN as u64), None);
        assert_eq!(classify(&footer(512, 0), 512 + FOOTER_LEN as u64), None);
        assert_eq!(classify(&footer(512, 1), 512 + FOOTER_LEN as u64), None);
        assert_eq!(classify(&[0u8; 64], 64), None);
    }
}
