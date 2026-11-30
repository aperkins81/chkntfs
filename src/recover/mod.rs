//! Read-only data recovery from unmountable NTFS volumes.

pub mod discovery;
pub mod extract;
pub mod manifest;
pub mod reader;

pub use extract::{run_recover_disk, RecoverOptions};
