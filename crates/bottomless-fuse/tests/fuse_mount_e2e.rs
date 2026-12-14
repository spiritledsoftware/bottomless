use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::symlink;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use bottomless_core::clock::SystemClock;
use bottomless_core::config::KeyStoreConfig;
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::remote::OpenDalRemoteStore;
use bottomless_core::vfs::{CasePolicy, Vfs};
use bottomless_fuse::platform::check_mount_prerequisites;
use bottomless_fuse::{MountConfig, mount_volume};
use tempfile::tempdir;

fn set_xattr(path: &Path, name: &str, value: &[u8]) -> std::io::Result<()> {
    let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    let c_name = std::ffi::CString::new(name).unwrap();
    #[cfg(target_os = "macos")]
    let rc = unsafe {
        libc::setxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
            0,
        )
    };
    #[cfg(target_os = "linux")]
    let rc = unsafe {
        libc::setxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn get_xattr(path: &Path, name: &str) -> std::io::Result<Vec<u8>> {
    let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    let c_name = std::ffi::CString::new(name).unwrap();
    #[cfg(target_os = "macos")]
    let size = unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            std::ptr::null_mut(),
            0,
            0,
            0,
        )
    };
    #[cfg(target_os = "linux")]
    let size = unsafe { libc::getxattr(c_path.as_ptr(), c_name.as_ptr(), std::ptr::null_mut(), 0) };
    if size < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut buf = vec![0u8; size as usize];
    #[cfg(target_os = "macos")]
    let read = unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            0,
            0,
        )
    };
    #[cfg(target_os = "linux")]
    let read = unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if read < 0 {
        return Err(std::io::Error::last_os_error());
    }
    buf.truncate(read as usize);
    Ok(buf)
}

#[test]
fn live_fuse_mount_posix_xattrs_locks_and_git_workflow() {
    if let Err(reason) = check_mount_prerequisites() {
        eprintln!("skipping live FUSE mount E2E test: {reason}");
        return;
    }

    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let mountpoint = tmp.path().join("mnt");
    fs::create_dir_all(&mountpoint).unwrap();

    let remote = OpenDalRemoteStore::from_uri("memory://").unwrap();
    let clock = Arc::new(SystemClock::new());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        init_volume(
            InitOptions {
                name: "e2e".into(),
                remote_uri: "memory://".into(),
                config_dir: Some(config_dir),
                data_dir: Some(data_dir.clone()),
                case_policy: CasePolicy::Sensitive,
                allow_spotlight: true,
                key_store_config: KeyStoreConfig::Env,
                s3_endpoint: None,
                s3_region: None,
                gdrive_account: None,
                tls_policy: None,
            },
            &remote,
            None,
            clock.as_ref(),
        )
        .await
        .unwrap();
    });

    let vfs: Arc<dyn Vfs> = Arc::new(LocalVfs::open(&data_dir, clock.clone()).unwrap());
    let mut cfg = MountConfig::new("e2e");
    cfg.data_dir = Some(data_dir.clone());

    let mounted = mount_volume(vfs, clock, &mountpoint, cfg)
        .expect("mount_volume failed despite satisfied host FUSE prerequisites");

    // On macOS macFUSE 5.5+, verify zero-copy Darwin reply-buffer, thread-safety, and extended
    // rename flags were negotiated during FUSE_INIT.
    #[cfg(target_os = "macos")]
    {
        const DARWIN_FUSE_REPLY_BUF: u32 = 1 << 21;
        const DARWIN_FUSE_THREAD_SAFE: u32 = 1 << 24;
        const DARWIN_FUSE_RENAME_EXT: u32 = (1 << 25) | (1 << 26);
        let flags = mounted.negotiated_flags();
        assert_ne!(
            flags & DARWIN_FUSE_REPLY_BUF,
            0,
            "expected FUSE_DARWIN_REPLY_BUF to be negotiated (flags=0x{flags:08x})"
        );
        assert_ne!(
            flags & DARWIN_FUSE_THREAD_SAFE,
            0,
            "expected FUSE_DARWIN_THREAD_SAFE to be negotiated (flags=0x{flags:08x})"
        );
        assert_eq!(
            flags & DARWIN_FUSE_RENAME_EXT,
            DARWIN_FUSE_RENAME_EXT,
            "expected FUSE_DARWIN_RENAME_EXT to be negotiated (flags=0x{flags:08x})"
        );
    }

    // 1. POSIX file CRUD + 0-byte EOF + multi-MiB zero-copy I/O + mkdir + rename + unlink
    let sub = mountpoint.join("sub");
    fs::create_dir(&sub).unwrap();
    let empty_file = sub.join("empty.bin");
    fs::write(&empty_file, b"").unwrap();
    assert!(fs::read(&empty_file).unwrap().is_empty());
    fs::remove_file(&empty_file).unwrap();

    let large_file = sub.join("large.bin");
    let large_payload: Vec<u8> = (0..(2 * 1024 * 1024 + 137))
        .map(|i| (i % 251) as u8)
        .collect();
    fs::write(&large_file, &large_payload).unwrap();
    assert_eq!(fs::read(&large_file).unwrap(), large_payload);
    fs::remove_file(&large_file).unwrap();

    let file_a = sub.join("a.txt");
    fs::write(&file_a, b"hello bottomless").unwrap();
    assert_eq!(fs::read(&file_a).unwrap(), b"hello bottomless");

    let file_b = sub.join("b.txt");
    fs::rename(&file_a, &file_b).unwrap();
    assert!(!file_a.exists());
    assert_eq!(fs::read_to_string(&file_b).unwrap(), "hello bottomless");

    // 2. Hardlink and Symlink
    let hard = sub.join("hard.txt");
    fs::hard_link(&file_b, &hard).unwrap();
    assert_eq!(fs::read_to_string(&hard).unwrap(), "hello bottomless");

    let sym = sub.join("sym.txt");
    symlink("b.txt", &sym).unwrap();
    assert_eq!(fs::read_link(&sym).unwrap(), Path::new("b.txt"));
    assert_eq!(fs::read_to_string(&sym).unwrap(), "hello bottomless");

    // 3. Extended attributes
    let xattr_key = if cfg!(target_os = "linux") {
        "user.bottomless.test"
    } else {
        "com.bottomless.test"
    };
    set_xattr(&file_b, xattr_key, b"xattr-value-123").unwrap();
    assert_eq!(get_xattr(&file_b, xattr_key).unwrap(), b"xattr-value-123");

    // 4. BSD flock (exclusive lock blocks non-blocking exclusive lock on second fd)
    let f1 = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&file_b)
        .unwrap();
    let f2 = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&file_b)
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(f1.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let rc_conflict = unsafe { libc::flock(f2.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc_conflict, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EWOULDBLOCK)
    );
    assert_eq!(unsafe { libc::flock(f1.as_raw_fd(), libc::LOCK_UN) }, 0);
    assert_eq!(
        unsafe { libc::flock(f2.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    drop(f2);
    drop(f1);

    // 5. Read-after-O_WRONLY write (exercises kernel writeback RMW & open handles)
    {
        let mut w = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(sub.join("wronly.txt"))
            .unwrap();
        w.write_all(b"written-via-wronly").unwrap();
        w.sync_all().unwrap();
    }
    let mut s = String::new();
    File::open(sub.join("wronly.txt"))
        .unwrap()
        .read_to_string(&mut s)
        .unwrap();
    assert_eq!(s, "written-via-wronly");

    fs::remove_file(&sym).unwrap();
    fs::remove_file(&hard).unwrap();
    fs::remove_file(&file_b).unwrap();

    // 6. Git init / add / commit / status inside the mounted Volume
    let repo_dir = mountpoint.join("repo");
    fs::create_dir(&repo_dir).unwrap();

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo_dir)
            .env("GIT_AUTHOR_NAME", "Bottomless Test")
            .env("GIT_AUTHOR_EMAIL", "test@bottomless.local")
            .env("GIT_COMMITTER_NAME", "Bottomless Test")
            .env("GIT_COMMITTER_EMAIL", "test@bottomless.local")
            .output()
            .expect("git command failed to spawn");
        assert!(
            out.status.success(),
            "git {:?} failed: stdout={}, stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    // Empty template avoids copying Git's >4 KiB sample hooks before #14 adds chunked files.
    run_git(&["init", "-q", "--template="]);
    fs::write(repo_dir.join("README.md"), b"# Bottomless E2E\n").unwrap();
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-q", "-m", "initial commit"]);
    // Second commit exercises O_APPEND on .git/logs/HEAD under FUSE_WRITEBACK_CACHE
    fs::write(
        repo_dir.join("README.md"),
        b"# Bottomless E2E\nsecond line\n",
    )
    .unwrap();
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-q", "-m", "second commit"]);
    let status = run_git(&["status", "--porcelain"]);
    assert!(
        status.trim().is_empty(),
        "expected clean git status, got: {status}"
    );
    let log = run_git(&["log", "--oneline"]);
    assert_eq!(log.lines().count(), 2, "expected 2 git commits, got: {log}");

    // Clean unmount
    mounted.unmount().unwrap();
}
