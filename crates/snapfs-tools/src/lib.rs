//! Host image-building, formatting, and read-only verification utilities for
//! `SnapFS` (`FS28`, `docs/skyuos-design.md` §5).
//!
//! All APIs are strictly safe (`#![forbid(unsafe_code)]`) and depend only on
//! `snapfs-core` with zero external crates.

#![forbid(unsafe_code)]

pub mod build_image;
pub mod digest;
pub mod error;
pub mod file_dev;
#[cfg(feature = "fixture")]
pub mod fixture;
pub mod mkfs;
pub mod verify;

pub use build_image::{build_image_from_dir, BuildImageOptions, BuildImageSummary};
pub use digest::{digest_bytes, format_digest_hex, ContentDigest, TreeDigest};
pub use error::ToolsError;
pub use file_dev::{parse_size_bytes, FileBlockDev};
pub use mkfs::{mkfs_image, MkfsOptions, MkfsSummary, DEFAULT_CACHE_CAPACITY, DEFAULT_LOG_KEY};
pub use verify::{compare_image_to_dir, verify_image, VerifyOptions, VerifyReport};
