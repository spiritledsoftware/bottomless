//! Client-resolved host-local build directory redirections (`bottomless redirect`).
//!
//! A redirection is a symlink at `<mountpoint>/<subdir>` inside a mounted Volume pointing to a
//! private host-local cache directory. The kernel resolves the symlink under the caller's
//! credentials, so no elevated privileges (`CAP_SYS_ADMIN`) or `.appex` filesystem access are
//! required and App Sandbox resolution keeps working.

use std::fs;
use std::io;
use std::path::Path;

use bottomless_core::config::{join_volume_subdir, validate_redirect_subdir};

/// Outcome of applying a redirection symlink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectApplyOutcome {
    Created,
    AlreadyRedirected,
}

/// Reject any existing symlink ancestor between `mountpoint` and the leaf component of
/// `normalized_subdir` so directory creation/removal and symlink creation cannot escape the
/// mounted Volume.
fn ensure_no_symlink_ancestors(mountpoint: &Path, normalized_subdir: &str) -> Result<(), String> {
    let segments: Vec<&str> = normalized_subdir.split('/').collect();
    let Some((_leaf, ancestors)) = segments.split_last() else {
        return Ok(());
    };
    let mut current = mountpoint.to_path_buf();
    for segment in ancestors {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "ancestor '{}' is a symlink; refusing redirect path that could escape the Volume mountpoint",
                        current.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "ancestor '{}' exists and is not a directory; refusing redirect path",
                        current.display()
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(format!(
                    "failed to inspect ancestor '{}': {e}",
                    current.display()
                ));
            }
        }
    }
    Ok(())
}

/// Ensure `path` exists as a directory with owner-only `0700` permissions.
pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Validate `raw_subdir`, create the private host-local target directory, and wire
/// `<mountpoint>/<normalized_subdir>` as a symlink to `target`.
///
/// Refuses to clobber a non-empty directory, a non-symlink file, or a symlink pointing elsewhere.
/// An existing empty directory is replaced; an already-correct symlink is idempotent.
pub fn apply_redirect(
    mountpoint: &Path,
    raw_subdir: &str,
    target: &Path,
) -> Result<(String, RedirectApplyOutcome), String> {
    let subdir = validate_redirect_subdir(raw_subdir).map_err(|e| e.to_string())?;
    let mount_meta = fs::metadata(mountpoint).map_err(|e| {
        format!(
            "failed to inspect mountpoint '{}': {e}",
            mountpoint.display()
        )
    })?;
    if !mount_meta.is_dir() {
        return Err(format!(
            "mountpoint '{}' is not a directory",
            mountpoint.display()
        ));
    }
    if !target.is_absolute() {
        return Err(format!(
            "redirect target '{}' must be an absolute path",
            target.display()
        ));
    }
    let source = join_volume_subdir(mountpoint, &subdir);
    ensure_no_symlink_ancestors(mountpoint, &subdir)?;
    ensure_private_dir(target).map_err(|e| {
        format!(
            "failed to create host-local redirect directory '{}': {e}",
            target.display()
        )
    })?;
    let target_meta = fs::metadata(target).map_err(|e| {
        format!(
            "failed to inspect redirect target '{}': {e}",
            target.display()
        )
    })?;
    if !target_meta.is_dir() {
        return Err(format!(
            "redirect target '{}' is not a directory",
            target.display()
        ));
    }

    match fs::symlink_metadata(&source) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                let existing = fs::read_link(&source).map_err(|e| {
                    format!(
                        "failed to read existing symlink '{}': {e}",
                        source.display()
                    )
                })?;
                if existing == target {
                    return Ok((subdir, RedirectApplyOutcome::AlreadyRedirected));
                }
                return Err(format!(
                    "'{}' is already a symlink to '{}'; refusing to overwrite (expected '{}')",
                    source.display(),
                    existing.display(),
                    target.display()
                ));
            }
            if meta.is_dir() {
                let is_empty = fs::read_dir(&source)
                    .map_err(|e| format!("failed to read directory '{}': {e}", source.display()))?
                    .next()
                    .is_none();
                if !is_empty {
                    return Err(format!(
                        "'{}' is a non-empty directory; refusing to clobber it with a redirect symlink",
                        source.display()
                    ));
                }
                fs::remove_dir(&source).map_err(|e| {
                    format!(
                        "failed to remove empty directory '{}': {e}",
                        source.display()
                    )
                })?;
            } else {
                return Err(format!(
                    "'{}' exists and is not a directory or symlink; refusing to overwrite",
                    source.display()
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = source.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "failed to create parent directory '{}': {e}",
                        parent.display()
                    )
                })?;
            }
        }
        Err(e) => {
            return Err(format!("failed to inspect '{}': {e}", source.display()));
        }
    }

    symlink_dir(target, &source)
        .map_err(|e| format!("failed to create symlink '{}': {e}", source.display()))?;
    Ok((subdir, RedirectApplyOutcome::Created))
}

/// Remove the `<mountpoint>/<subdir>` symlink if it matches `expected_target`.
///
/// Returns `Ok(true)` when a symlink was removed, `Ok(false)` when it was already absent.
/// Refuses to delete a regular file/directory or a symlink pointing elsewhere.
pub fn remove_redirect(
    mountpoint: &Path,
    raw_subdir: &str,
    expected_target: &Path,
) -> Result<(String, bool), String> {
    let subdir = validate_redirect_subdir(raw_subdir).map_err(|e| e.to_string())?;
    ensure_no_symlink_ancestors(mountpoint, &subdir)?;
    let source = join_volume_subdir(mountpoint, &subdir);
    match fs::symlink_metadata(&source) {
        Ok(meta) => {
            if !meta.file_type().is_symlink() {
                return Err(format!(
                    "'{}' is not a symlink; refusing to remove it",
                    source.display()
                ));
            }
            let existing = fs::read_link(&source).map_err(|e| {
                format!(
                    "failed to read existing symlink '{}': {e}",
                    source.display()
                )
            })?;
            if existing != expected_target {
                return Err(format!(
                    "'{}' points to '{}', not the configured redirect target '{}'; refusing to remove it",
                    source.display(),
                    existing.display(),
                    expected_target.display()
                ));
            }
            fs::remove_file(&source)
                .map_err(|e| format!("failed to remove symlink '{}': {e}", source.display()))?;
            Ok((subdir, true))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((subdir, false)),
        Err(e) => Err(format!("failed to inspect '{}': {e}", source.display())),
    }
}

#[cfg(unix)]
fn symlink_dir(target: &Path, source: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, source)
}

#[cfg(windows)]
fn symlink_dir(target: &Path, source: &Path) -> io::Result<()> {
    std::os::windows::fs::symlink_dir(target, source)
}
