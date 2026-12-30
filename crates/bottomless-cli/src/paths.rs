//! Host-path to Volume-relative CLI path resolution and safe leaf-only mountpoint preparation.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use bottomless_core::config::{AppConfig, PlatformPaths};

use crate::fskit::{
    IpcSocketKind, LiveIpcSocket, probe_live_ipc_socket, probe_live_ipc_socket_with_status,
};

/// A resolved CLI target identifying both the Volume (and its live IPC socket, if discovered)
/// and the normalized Volume-relative path (always starting with `/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedVolumePath {
    pub volume: String,
    pub volume_path: String,
    pub live_socket: Option<LiveIpcSocket>,
}

/// Lexically normalize an absolute or relative path by removing `.` and collapsing `..`
/// without accessing the filesystem.
pub fn lexical_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(
                    normalized.components().next_back(),
                    Some(Component::Normal(_))
                ) {
                    normalized.pop();
                } else if !normalized.is_absolute() {
                    normalized.push(comp.as_os_str());
                }
            }
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::Normal(seg) => normalized.push(seg),
        }
    }
    if normalized.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        normalized
    }
}

/// Absolutize `path` using `cwd` when relative, then lexically normalize it.
pub fn absolutize_with_cwd(path: &Path, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        lexical_normalize(path)
    } else {
        lexical_normalize(&cwd.join(path))
    }
}

fn validate_existing_mountpoint_dir(mountpoint: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(mountpoint).map_err(|err| {
        format_mountpoint_io_error(mountpoint, "failed to inspect mountpoint", &err)
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "mountpoint '{}' must not be a symlink",
            mountpoint.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!(
            "mountpoint '{}' exists and is not a directory",
            mountpoint.display()
        ));
    }
    let mut entries = std::fs::read_dir(mountpoint).map_err(|err| {
        format_mountpoint_io_error(mountpoint, "failed to inspect mountpoint", &err)
    })?;
    if entries.next().is_some() {
        return Err(format!(
            "mountpoint '{}' is not empty; pass an empty directory or a new leaf directory path",
            mountpoint.display()
        ));
    }
    Ok(())
}

/// Safely prepare a mountpoint directory before mounting a Volume.
///
/// Rules:
/// - Strips trailing separators before calling `symlink_metadata` so POSIX `lstat` never follows
///   a leaf symlink via trailing `/`.
/// - Rejects leaf symlinks, non-directories, and non-empty directories.
/// - Surfaces an actionable stale-mount hint when inspecting or reading the mountpoint
///   fails with `ENOTCONN` (e.g. a crashed or disconnected FUSE daemon).
/// - When the leaf does not exist, requires its immediate parent to already exist as a
///   directory and creates only the single leaf directory (`create_dir`, never `create_dir_all`).
pub fn prepare_mountpoint(mountpoint: &Path) -> Result<(), String> {
    if mountpoint.as_os_str().is_empty() {
        return Err("mountpoint path must not be empty".to_string());
    }

    // Normalize away trailing separators so POSIX `lstat("/path/link/")` cannot follow a leaf symlink.
    let normalized = lexical_normalize(mountpoint);
    let target = normalized.as_path();

    match std::fs::symlink_metadata(target) {
        Ok(_) => validate_existing_mountpoint_dir(target),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let parent = target
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or_else(|| {
                    format!("mountpoint '{}' has no parent directory", target.display())
                })?;

            let parent_meta = std::fs::metadata(parent).map_err(|perr| {
                if perr.kind() == std::io::ErrorKind::NotFound {
                    format!(
                        "parent directory '{}' of mountpoint '{}' does not exist; create it first",
                        parent.display(),
                        target.display()
                    )
                } else {
                    format_mountpoint_io_error(parent, "failed to inspect mountpoint parent", &perr)
                }
            })?;
            if !parent_meta.is_dir() {
                return Err(format!(
                    "parent '{}' of mountpoint '{}' is not a directory",
                    parent.display(),
                    target.display()
                ));
            }

            match std::fs::create_dir(target) {
                Ok(()) => Ok(()),
                Err(cerr) if cerr.kind() == std::io::ErrorKind::AlreadyExists => {
                    validate_existing_mountpoint_dir(target)
                }
                Err(cerr) => Err(format_mountpoint_io_error(
                    target,
                    "failed to create mountpoint directory",
                    &cerr,
                )),
            }
        }
        Err(err) => Err(format_mountpoint_io_error(
            target,
            "failed to inspect mountpoint",
            &err,
        )),
    }
}

fn format_mountpoint_io_error(path: &Path, context: &str, err: &std::io::Error) -> String {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ENOTCONN) {
        return format!(
            "{context} '{}': stale or disconnected mount (ENOTCONN); unmount it first with `bottomless unmount \"{}\"` (or `umount \"{}\"`) and retry",
            path.display(),
            path.display(),
            path.display()
        );
    }
    format!("{context} '{}': {err}", path.display())
}

/// Resolve `host_path` relative to a mounted Volume's `live_mountpoint`.
///
/// Returns `Some("/...")` if `host_path` is equal to or inside `live_mountpoint`, or `None`
/// otherwise.
///
/// Safety properties:
/// - Canonicalizes `live_mountpoint` and resolves host symlinks *above* or *at* the mountpoint
///   (e.g. `/tmp -> /private/tmp` on macOS).
/// - Never canonicalizes components *inside* the mountpoint, so dangling symlinks and symlinks
///   pointing outside the Volume stay anchored inside the Volume path without escaping.
/// - Never opens or reads file bytes (zero remote Hydrates).
/// - Respects component boundaries so `/mnt/vol2` never matches `/mnt/vol`.
pub fn resolve_host_path_under_mount(
    host_path: &Path,
    live_mountpoint: &Path,
    cwd: &Path,
) -> Option<String> {
    if host_path.as_os_str().is_empty() || live_mountpoint.as_os_str().is_empty() {
        return None;
    }

    let lex_mp = absolutize_with_cwd(live_mountpoint, cwd);
    let canon_mp = std::fs::canonicalize(&lex_mp).unwrap_or_else(|_| lex_mp.clone());
    let lex_host = absolutize_with_cwd(host_path, cwd);

    let components: Vec<Component<'_>> = lex_host.components().collect();
    let mut prefix = PathBuf::new();

    for (idx, comp) in components.iter().enumerate() {
        prefix.push(comp.as_os_str());

        let is_match = if prefix == canon_mp || prefix == lex_mp {
            true
        } else {
            // Only canonicalize host ancestors up to the mountpoint; stop early on ENOENT
            // or non-matching deeper paths after canonicalizing.
            match std::fs::canonicalize(&prefix) {
                Ok(resolved) => resolved == canon_mp,
                Err(_) => false,
            }
        };

        if is_match {
            let mut rel = String::new();
            for tail in &components[idx + 1..] {
                if let Component::Normal(seg) = tail {
                    rel.push('/');
                    rel.push_str(&seg.to_string_lossy());
                }
            }
            if rel.is_empty() {
                return Some("/".to_string());
            }
            return Some(rel);
        }
    }

    None
}

/// Normalize a Volume-relative path so it starts with `/`.
pub fn normalize_volume_relative_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" || trimmed == "." {
        return "/".to_string();
    }
    let normalized = lexical_normalize(Path::new(trimmed.trim_start_matches('/')));
    let s = normalized.to_string_lossy();
    if s.is_empty() || s == "." {
        "/".to_string()
    } else {
        format!("/{}", s.trim_start_matches('/'))
    }
}

/// Live mounted Volume descriptor used for longest-prefix Volume inference.
#[derive(Debug, Clone)]
pub struct MountedVolumeInfo {
    pub volume: String,
    pub mountpoint: PathBuf,
    pub canonical_mountpoint: PathBuf,
    pub live_socket: LiveIpcSocket,
}

/// Pure selector picking the live mounted Volume whose canonical mountpoint is the longest
/// prefix matching `host_path`.
pub fn select_best_mounted_volume_for_host_path(
    host_path: &Path,
    mounted_volumes: &[MountedVolumeInfo],
    cwd: &Path,
) -> Option<ResolvedVolumePath> {
    let mut best: Option<(usize, usize, ResolvedVolumePath)> = None;

    for mounted in mounted_volumes {
        if let Some(rel) = resolve_host_path_under_mount(host_path, &mounted.mountpoint, cwd) {
            let comp_len = mounted.canonical_mountpoint.components().count();
            let byte_len = mounted.canonical_mountpoint.as_os_str().len();
            let candidate = ResolvedVolumePath {
                volume: mounted.volume.clone(),
                volume_path: rel,
                live_socket: Some(mounted.live_socket.clone()),
            };
            let is_better = match &best {
                None => true,
                Some((best_comps, best_bytes, _)) => {
                    (comp_len, byte_len) > (*best_comps, *best_bytes)
                }
            };
            if is_better {
                best = Some((comp_len, byte_len, candidate));
            }
        }
    }

    best.map(|(_, _, resolved)| resolved)
}

/// Discover all currently mounted Volumes (combining `config.toml` entries and any live sockets
/// in the platform runtime directory) and query their live `StatusReport.mountpoint`.
pub async fn discover_mounted_volumes(
    config_dir: Option<PathBuf>,
) -> Result<Vec<MountedVolumeInfo>, String> {
    let paths = PlatformPaths::resolve(config_dir.clone(), None).map_err(|e| e.to_string())?;
    let mut candidate_volumes = BTreeSet::new();

    if let Ok(app_cfg) = AppConfig::load(&paths.config_file()) {
        for name in app_cfg.volumes.keys() {
            candidate_volumes.insert(name.clone());
        }
    }

    // Also scan the local runtime directory for `<volume>.sock` files in case a Volume was
    // mounted from an alternate config or before config reload.
    if let Some(runtime_dir) = paths.ipc_socket_path("probe").parent()
        && let Ok(entries) = std::fs::read_dir(runtime_dir)
    {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && let Some(vol) = s.strip_suffix(".sock")
                && !vol.is_empty()
            {
                candidate_volumes.insert(vol.to_owned());
            }
        }
    }

    // Probe all candidate Volume sockets concurrently, each over a single connect that both
    // verifies liveness and fetches `StatusReport` (instead of probing then reconnecting).
    let candidates: Vec<String> = candidate_volumes.into_iter().collect();
    let candidate_count = candidates.len();
    let mut tasks = tokio::task::JoinSet::new();
    for (idx, volume) in candidates.into_iter().enumerate() {
        let config_dir = config_dir.clone();
        tasks.spawn(async move {
            let Ok(Some((live_socket, report))) =
                probe_live_ipc_socket_with_status(config_dir, &volume).await
            else {
                return (idx, None);
            };
            let Some(mp) = report.mountpoint else {
                return (idx, None);
            };
            let mountpoint = PathBuf::from(&mp);
            let canonical_mountpoint = std::fs::canonicalize(&mountpoint)
                .unwrap_or_else(|_| lexical_normalize(&mountpoint));
            (
                idx,
                Some(MountedVolumeInfo {
                    volume,
                    mountpoint,
                    canonical_mountpoint,
                    live_socket,
                }),
            )
        });
    }

    let mut ordered: Vec<Option<MountedVolumeInfo>> = (0..candidate_count).map(|_| None).collect();
    while let Some(joined) = tasks.join_next().await {
        if let Ok((idx, info)) = joined
            && let Some(info) = info
        {
            ordered[idx] = Some(info);
        }
    }

    Ok(ordered.into_iter().flatten().collect())
}

/// Resolve 1-arg `<host_path>` or 2-arg `<volume> <path>` CLI arguments for `pin`, `unpin`,
/// `hydrate`, and `evict`.
///
/// - 2-arg form (`volume_or_path` + `Some(raw_path)`): preserves backwards-compatible
///   `<volume> <volume_relative_path>` (including relative paths when `cwd` is inside the mounted
///   Volume), while stripping the Volume's live mountpoint prefix when `raw_path` is an absolute
///   host path inside that mounted Volume.
/// - 1-arg form (`volume_or_path` + `None`): treats `volume_or_path` as a host path (relative to
///   `cwd` or absolute) and infers the mounted Volume via longest canonical live mountpoint prefix.
pub async fn resolve_cli_volume_and_path(
    volume_or_path: &str,
    optional_path: Option<&str>,
    config_dir: Option<PathBuf>,
) -> Result<ResolvedVolumePath, String> {
    let cwd =
        std::env::current_dir().map_err(|e| format!("failed to resolve current directory: {e}"))?;
    resolve_cli_volume_and_path_with_cwd(volume_or_path, optional_path, config_dir, &cwd).await
}

/// Testable implementation of [`resolve_cli_volume_and_path`] accepting an explicit `cwd`.
pub async fn resolve_cli_volume_and_path_with_cwd(
    volume_or_path: &str,
    optional_path: Option<&str>,
    config_dir: Option<PathBuf>,
    cwd: &Path,
) -> Result<ResolvedVolumePath, String> {
    if let Some(raw_path) = optional_path {
        let volume = volume_or_path;

        // In 2-arg mode, only check whether `raw_path` is a host path under the live mountpoint
        // when `raw_path` is absolute; relative 2-arg paths (`bottomless pin work projects/a.bin`)
        // must always stay Volume-relative even if `cwd` is inside the mountpoint.
        let live_socket = if Path::new(raw_path).is_absolute() {
            match probe_live_ipc_socket_with_status(config_dir.clone(), volume).await? {
                Some((live, report)) => {
                    if let Some(mp) = report.mountpoint
                        && let Some(stripped) =
                            resolve_host_path_under_mount(Path::new(raw_path), Path::new(&mp), cwd)
                    {
                        return Ok(ResolvedVolumePath {
                            volume: volume.to_owned(),
                            volume_path: stripped,
                            live_socket: Some(live),
                        });
                    }
                    Some(live)
                }
                None => None,
            }
        } else {
            probe_live_ipc_socket(config_dir.clone(), volume).await?
        };

        let paths = PlatformPaths::resolve(config_dir, None).map_err(|e| e.to_string())?;
        let fallback_socket = live_socket.unwrap_or(LiveIpcSocket {
            path: paths.ipc_socket_path(volume),
            kind: IpcSocketKind::FuseDaemon,
        });

        return Ok(ResolvedVolumePath {
            volume: volume.to_owned(),
            volume_path: normalize_volume_relative_path(raw_path),
            live_socket: Some(fallback_socket),
        });
    }

    // 1-arg form: infer Volume from live mounted Volumes by longest canonical mountpoint prefix.
    let host_path = Path::new(volume_or_path);
    let mounted_volumes = discover_mounted_volumes(config_dir).await?;
    if let Some(resolved) =
        select_best_mounted_volume_for_host_path(host_path, &mounted_volumes, cwd)
    {
        return Ok(resolved);
    }

    if mounted_volumes.is_empty() {
        Err(format!(
            "cannot infer Volume for path '{}': no mounted Bottomless Volumes found (pass `<volume> <path>` or mount the Volume first)",
            host_path.display()
        ))
    } else {
        let mounted_list = mounted_volumes
            .iter()
            .map(|m| format!("{} ({})", m.volume, m.mountpoint.display()))
            .collect::<Vec<_>>()
            .join(", ");
        Err(format!(
            "path '{}' is not inside any mounted Bottomless Volume (mounted: {mounted_list}); pass `<volume> <path>` explicitly",
            host_path.display()
        ))
    }
}
