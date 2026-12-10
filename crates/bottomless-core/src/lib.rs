//! Core storage, cryptography, metadata, and platform-neutral VFS seams for Bottomless.

pub mod bpack;
pub mod chunker;
pub mod clock;
pub mod config;
pub mod crypto;
pub mod db;
pub mod gdrive_auth;
pub mod hot_cache;
pub mod init;
pub mod keystore;
pub mod lease;
pub mod local_cache;
pub mod local_vfs;
pub mod locks;
pub mod manifest;
pub mod meta_store;
pub mod packer;
pub mod remote;
pub mod staging;
pub mod vfs;
