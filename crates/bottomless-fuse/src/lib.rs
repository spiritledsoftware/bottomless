//! FUSE mount adapter for Bottomless.
//!
//! This crate maps FUSE operations onto [`bottomless_core::vfs::Vfs`].
//! Full `fuser` integration is tracked in a follow-up ticket so the workspace
//! builds cleanly without `libfuse3`/macFUSE in early slices.

pub use bottomless_core::vfs::Vfs;
