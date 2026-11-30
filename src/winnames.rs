//! Windows-illegal filename rules, ported from ntfs-3g `unistr.c`
//! (`ntfs_forbidden_chars` / `ntfs_forbidden_names`) — the same checks
//! enforced by the `windows_names` mount option.

/// Why a name is illegal for Win32 / DOS use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowsNameIssue {
    Empty,
    ForbiddenChar(char),
    ControlChar(u16),
    TrailingDotOrSpace,
    ReservedDevice(&'static str),
}

impl WindowsNameIssue {
    pub fn describe(&self) -> String {
        match self {
            Self::Empty => "empty name".into(),
            Self::ForbiddenChar(c) => format!("forbidden character {c:?}"),
            Self::ControlChar(u) => format!("ASCII control character U+{u:04X}"),
            Self::TrailingDotOrSpace => "trailing '.' or space".into(),
            Self::ReservedDevice(d) => format!("reserved DOS/Win32 device name {d}"),
        }
    }
}

/// Strict Windows-name check (trailing `.` / space forbidden), matching
/// ntfs-3g `ntfs_forbidden_names(..., strict=TRUE)`.
pub fn windows_name_issue(name_units: &[u16]) -> Option<WindowsNameIssue> {
    if name_units.is_empty() {
        return Some(WindowsNameIssue::Empty);
    }
    if let Some(last) = name_units.last() {
        if *last == b' ' as u16 || *last == b'.' as u16 {
            return Some(WindowsNameIssue::TrailingDotOrSpace);
        }
    }
    for &u in name_units {
        if u < 0x20 {
            return Some(WindowsNameIssue::ControlChar(u));
        }
        if u <= 0x7F {
            let c = u as u8 as char;
            if matches!(c, '"' | '*' | '/' | ':' | '<' | '>' | '?' | '\\' | '|') {
                return Some(WindowsNameIssue::ForbiddenChar(c));
            }
        }
    }
    if let Some(dev) = reserved_device(name_units) {
        return Some(WindowsNameIssue::ReservedDevice(dev));
    }
    None
}

#[cfg(test)]
pub fn is_windows_illegal(name: &str) -> Option<WindowsNameIssue> {
    let units: Vec<u16> = name.encode_utf16().collect();
    windows_name_issue(&units)
}

fn reserved_device(name_units: &[u16]) -> Option<&'static str> {
    // Base is everything before the first '.'.
    let base_end = name_units
        .iter()
        .position(|&u| u == b'.' as u16)
        .unwrap_or(name_units.len());
    let base = &name_units[..base_end];
    if base.len() < 3 || base.len() > 4 {
        return None;
    }
    let mut ascii = [0u8; 4];
    for (i, &u) in base.iter().enumerate() {
        if u > 0x7F {
            return None;
        }
        ascii[i] = (u as u8).to_ascii_uppercase();
    }
    let s = std::str::from_utf8(&ascii[..base.len()]).ok()?;
    match s {
        "CON" => Some("CON"),
        "PRN" => Some("PRN"),
        "AUX" => Some("AUX"),
        "NUL" => Some("NUL"),
        "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9" => {
            Some(match s {
                "COM1" => "COM1",
                "COM2" => "COM2",
                "COM3" => "COM3",
                "COM4" => "COM4",
                "COM5" => "COM5",
                "COM6" => "COM6",
                "COM7" => "COM7",
                "COM8" => "COM8",
                _ => "COM9",
            })
        }
        "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9" => {
            Some(match s {
                "LPT1" => "LPT1",
                "LPT2" => "LPT2",
                "LPT3" => "LPT3",
                "LPT4" => "LPT4",
                "LPT5" => "LPT5",
                "LPT6" => "LPT6",
                "LPT7" => "LPT7",
                "LPT8" => "LPT8",
                _ => "LPT9",
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_name_ok() {
        assert!(is_windows_illegal("file.txt").is_none());
        assert!(is_windows_illegal("COM10").is_none()); // not COM1–9
    }

    #[test]
    fn forbidden_chars() {
        assert!(matches!(
            is_windows_illegal("a:b"),
            Some(WindowsNameIssue::ForbiddenChar(':'))
        ));
        assert!(matches!(
            is_windows_illegal("a*b"),
            Some(WindowsNameIssue::ForbiddenChar('*'))
        ));
    }

    #[test]
    fn trailing_dot() {
        assert_eq!(
            is_windows_illegal("foo."),
            Some(WindowsNameIssue::TrailingDotOrSpace)
        );
        assert_eq!(
            is_windows_illegal("foo "),
            Some(WindowsNameIssue::TrailingDotOrSpace)
        );
    }

    #[test]
    fn reserved_con() {
        assert_eq!(
            is_windows_illegal("CON"),
            Some(WindowsNameIssue::ReservedDevice("CON"))
        );
        assert_eq!(
            is_windows_illegal("con.txt"),
            Some(WindowsNameIssue::ReservedDevice("CON"))
        );
        assert_eq!(
            is_windows_illegal("Com1.dat"),
            Some(WindowsNameIssue::ReservedDevice("COM1"))
        );
    }
}
