//! Library facade for chkntfs.
//!
//! The CLI lives in `main.rs` (which declares the same modules for the
//! binary); this crate exposes the NTFS parsers as a library so integration
//! tests (`tests/`) and the `fuzz/` cargo-fuzz workspace can exercise them
//! directly. Keep the module list in sync with `main.rs`.

pub mod alloc;
pub mod attr;
pub mod attrdef;
pub mod attrlist;
pub mod badclus;
pub mod boot;
pub mod check;
pub mod compress;
pub mod crosslink;
pub mod disk;
pub mod error;
pub mod events;
pub mod filename;
pub mod fix;
pub mod hiber;
mod health;
pub mod index;
pub mod ioerr;
pub mod logfile;
pub mod mft;
pub mod mst;
pub mod recover;
pub mod rescue;
pub mod runlist;
pub mod sds;
pub mod stdinfo;
#[cfg(feature = "tui")]
pub mod tui;
pub mod upcase;
pub mod viewindex;
pub mod volume;
pub mod vhd;
pub mod winnames;
