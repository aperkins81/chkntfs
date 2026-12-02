//! Shared classification of raw I/O errors into user-facing classes.
//!
//! Pure `std` — no external deps and no `tui` dependency, so this compiles
//! under `--no-default-features`. The TUI (and any future caller) uses it to
//! turn a bare `std::io::Error` into actionable text instead of leaking the
//! OS error string.
//!
//! Classification order matters: the raw errno is checked first because the
//! `ErrorKind` alone is ambiguous — EACCES (13) and EPERM (1) both surface as
//! `ErrorKind::PermissionDenied`, and ENODEV (19) / ENXIO (6) may surface as
//! `ErrorKind::NotFound` depending on where the error came from.

/// A user-facing classification of an I/O failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IoClass {
    /// ENXIO (6) / ENODEV (19) / ENOMEDIUM (123) — the drive vanished.
    DeviceGone,
    /// ENOSPC (28) — no space left on the destination.
    DestinationFull,
    /// EROFS (30) — write attempted on a read-only target.
    ReadOnly,
    /// EACCES (13) / EPERM (1) — needs root (or different permissions).
    Permission,
    /// ENOENT (2) — the path does not exist.
    NotFound,
    /// Timed out (dying drives stall past the per-read timeout).
    TimedOut,
    /// Everything else (EIO, UnexpectedEof, BrokenPipe, Interrupted, …).
    Generic,
}

/// Generic user-facing wording for the TUI's device-error surface. The
/// non-TUI binary crafts context-specific messages per site instead, so
/// these helpers are compiled only for the `tui` feature (and the unit
/// tests that pin their wording).
#[cfg(any(feature = "tui", test))]
impl IoClass {
    /// Short, distinct, non-empty user-facing description of the failure.
    pub fn user_message(&self) -> String {
        match self {
            IoClass::DeviceGone => "the device disappeared — was it unplugged?".into(),
            IoClass::DestinationFull => "destination is full (no space left)".into(),
            IoClass::ReadOnly => "target is read-only".into(),
            IoClass::Permission => "permission denied".into(),
            IoClass::NotFound => "not found".into(),
            IoClass::TimedOut => "timed out".into(),
            IoClass::Generic => "I/O error".into(),
        }
    }

    /// Optional actionable hint appended after the message.
    pub fn hint(&self) -> Option<String> {
        match self {
            IoClass::DeviceGone => {
                Some("reconnect the drive, then re-run device discovery".into())
            }
            IoClass::DestinationFull => {
                Some("free space on the destination or pick another output location".into())
            }
            IoClass::ReadOnly => Some(
                "mount the filesystem read-write or remove the write protection".into(),
            ),
            IoClass::Permission => {
                // Keep the first-run TUI sudo hint wording verbatim.
                Some("re-run as root (e.g. sudo chkntfs tui DEVICE)".into())
            }
            IoClass::NotFound => Some("check that the device is connected and the path is correct".into()),
            IoClass::TimedOut => Some(
                "the drive may be stalling — image it with a longer per-read timeout".into(),
            ),
            IoClass::Generic => None,
        }
    }
}

/// Classify an I/O error into a user-facing [`IoClass`].
///
/// Checks `raw_os_error()` first (see the module docs for why), then falls
/// back to `ErrorKind` for errno-less errors (and errnos without a special
/// class, e.g. ETIMEDOUT → `ErrorKind::TimedOut`).
pub fn classify_io_error(err: &std::io::Error) -> IoClass {
    if let Some(errno) = err.raw_os_error() {
        match errno {
            1 | 13 => return IoClass::Permission,        // EPERM, EACCES
            2 => return IoClass::NotFound,               // ENOENT
            6 | 19 | 123 => return IoClass::DeviceGone,  // ENXIO, ENODEV, ENOMEDIUM
            28 => return IoClass::DestinationFull,      // ENOSPC
            30 => return IoClass::ReadOnly,              // EROFS
            _ => {}
        }
    }
    match err.kind() {
        std::io::ErrorKind::PermissionDenied => IoClass::Permission,
        std::io::ErrorKind::NotFound => IoClass::NotFound,
        std::io::ErrorKind::StorageFull => IoClass::DestinationFull,
        std::io::ErrorKind::TimedOut => IoClass::TimedOut,
        // EIO (5), UnexpectedEof, BrokenPipe, Interrupted and everything
        // else stay generic — the raw error text adds the details.
        _ => IoClass::Generic,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    #[test]
    fn eacces_13_is_permission() {
        let io = std::io::Error::from_raw_os_error(13);
        assert_eq!(io.kind(), ErrorKind::PermissionDenied);
        assert_eq!(classify_io_error(&io), IoClass::Permission);
    }

    #[test]
    fn eperm_1_is_permission_despite_kind_only_saying_permission_denied() {
        // EPERM and EACCES share ErrorKind::PermissionDenied; the raw errno
        // must still classify both identically.
        let io = std::io::Error::from_raw_os_error(1);
        assert_eq!(io.kind(), ErrorKind::PermissionDenied);
        assert_eq!(io.raw_os_error(), Some(1));
        assert_eq!(classify_io_error(&io), IoClass::Permission);
    }

    #[test]
    fn enoent_2_is_not_found() {
        let io = std::io::Error::from_raw_os_error(2);
        assert_eq!(io.kind(), ErrorKind::NotFound);
        assert_eq!(classify_io_error(&io), IoClass::NotFound);
    }

    #[test]
    fn errno_less_storage_full_kind_is_destination_full() {
        let io = std::io::Error::new(ErrorKind::StorageFull, "no space");
        assert_eq!(io.raw_os_error(), None);
        assert_eq!(classify_io_error(&io), IoClass::DestinationFull);
    }

    #[test]
    fn eio_5_is_generic() {
        let io = std::io::Error::from_raw_os_error(5);
        assert_eq!(classify_io_error(&io), IoClass::Generic);
    }

    #[test]
    fn enxio_6_is_device_gone() {
        let io = std::io::Error::from_raw_os_error(6);
        assert_eq!(classify_io_error(&io), IoClass::DeviceGone);
    }

    #[test]
    fn enodev_19_is_device_gone_even_though_kind_is_not_found() {
        // ENODEV's ErrorKind is NotFound or Uncategorized depending on std's
        // errno mapping (and Uncategorized is unstable to name); the raw
        // errno must win either way, so only pin errno + classification.
        let io = std::io::Error::from_raw_os_error(19);
        assert_eq!(io.raw_os_error(), Some(19));
        assert_eq!(classify_io_error(&io), IoClass::DeviceGone);
    }

    #[test]
    fn erofs_30_is_read_only() {
        let io = std::io::Error::from_raw_os_error(30);
        assert_eq!(classify_io_error(&io), IoClass::ReadOnly);
    }

    #[test]
    fn enospc_28_is_destination_full() {
        let io = std::io::Error::from_raw_os_error(28);
        assert_eq!(classify_io_error(&io), IoClass::DestinationFull);
    }

    #[test]
    fn enomedium_123_is_device_gone() {
        let io = std::io::Error::from_raw_os_error(123);
        assert_eq!(classify_io_error(&io), IoClass::DeviceGone);
    }

    #[test]
    fn kind_timed_out_is_timed_out() {
        let io = std::io::Error::from(ErrorKind::TimedOut);
        assert_eq!(classify_io_error(&io), IoClass::TimedOut);
    }

    #[test]
    fn kind_unexpected_eof_is_generic() {
        let io = std::io::Error::new(ErrorKind::UnexpectedEof, "short read");
        assert_eq!(classify_io_error(&io), IoClass::Generic);
    }

    #[test]
    fn kind_broken_pipe_is_generic() {
        let io = std::io::Error::from(ErrorKind::BrokenPipe);
        assert_eq!(classify_io_error(&io), IoClass::Generic);
    }

    #[test]
    fn kind_interrupted_is_generic() {
        let io = std::io::Error::from(ErrorKind::Interrupted);
        assert_eq!(classify_io_error(&io), IoClass::Generic);
    }

    #[test]
    fn kind_only_permission_denied_and_not_found_classify_without_errno() {
        let perm = std::io::Error::from(ErrorKind::PermissionDenied);
        assert_eq!(classify_io_error(&perm), IoClass::Permission);
        let nf = std::io::Error::from(ErrorKind::NotFound);
        assert_eq!(classify_io_error(&nf), IoClass::NotFound);
    }

    #[test]
    fn user_messages_are_non_empty_and_distinct_per_class() {
        let classes = [
            IoClass::DeviceGone,
            IoClass::DestinationFull,
            IoClass::ReadOnly,
            IoClass::Permission,
            IoClass::NotFound,
            IoClass::TimedOut,
            IoClass::Generic,
        ];
        let mut seen: Vec<String> = Vec::new();
        for class in &classes {
            let msg = class.user_message();
            assert!(!msg.is_empty(), "empty message for {class:?}");
            assert!(!seen.contains(&msg), "duplicate message: {msg}");
            seen.push(msg);
        }
    }

    #[test]
    fn permission_hint_keeps_sudo_wording_and_device_gone_says_unplugged() {
        assert!(IoClass::Permission
            .hint()
            .is_some_and(|h| h.contains("sudo chkntfs tui")));
        assert!(IoClass::DeviceGone
            .user_message()
            .contains("unplugged"));
        assert!(IoClass::Generic.hint().is_none());
    }
}
