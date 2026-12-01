//! Read-only data recovery from unmountable NTFS volumes.

pub mod carve;
pub mod discovery;
pub mod extract;
pub mod hints;
pub mod image;
pub mod manifest;
pub mod mftcarve;
pub mod partscan;
pub mod reader;
pub mod session;
pub mod usn;

pub use extract::{run_recover_disk, RecoverOptions};
pub use partscan::scan_ntfs_volumes;
// Only the TUI drives recover with an external stop flag.
#[cfg(feature = "tui")]
pub use extract::run_recover_disk_stopped;
pub use image::{run_image, ImageOptions};
pub use reader::AdaptiveOptions;
