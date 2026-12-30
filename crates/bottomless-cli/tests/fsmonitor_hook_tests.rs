use std::process::Command;
use std::sync::Arc;

use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::crypto::VolumeId;
use bottomless_core::db::init_meta_db;
use bottomless_core::ipc::{IpcServer, VolumeIpcHandler};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::vfs::{CasePolicy, OpenFlags, PrincipalId, ROOT_INODE, Vfs};
use tempfile::tempdir;

const OWNER: PrincipalId = PrincipalId {
    uid: 1000,
    gid: 1000,
};

fn split_nul_fields(bytes: &[u8]) -> Vec<String> {
    assert_eq!(
        bytes.last().copied(),
        Some(0),
        "Git fsmonitor v2 output must be NUL-terminated"
    );
    bytes[..bytes.len() - 1]
        .split(|&b| b == 0)
        .map(|s| String::from_utf8(s.to_vec()).unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_fsmonitor_hook_v2_roundtrip_and_fallback() {
    let data_dir = tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let volume_id = VolumeId::new_v4();
    init_meta_db(
        &data_dir.path().join("meta.db"),
        volume_id,
        CasePolicy::Sensitive,
        clock.now_ns(),
        true,
    )
    .unwrap();

    let vfs = Arc::new(LocalVfs::open(data_dir.path(), clock).unwrap());

    let sock_dir = tempdir().unwrap();
    let sock_path = sock_dir.path().join("hook.sock");
    let handler = Arc::new(VolumeIpcHandler::new(
        "dev",
        None,
        false,
        vfs.clone(),
        vfs.pin_propagator(),
        None,
        None,
        None,
    ));
    let server = IpcServer::bind(&sock_path, handler).unwrap();
    let bin = env!("CARGO_BIN_EXE_bottomless");

    // 1. Initial empty token -> `<new_token>\0/\0`.
    let out1 = Command::new(bin)
        .args(["fsmonitor", "dev", "2", "", "--socket"])
        .arg(&sock_path)
        .output()
        .unwrap();
    assert!(out1.status.success());
    let fields1 = split_nul_fields(&out1.stdout);
    assert_eq!(fields1.len(), 2);
    assert_eq!(fields1[1], "/");
    let tok1 = fields1[0].clone();

    // 2. Create, edit, rename, delete inside `app/` and query with `--prefix app`.
    let app = vfs.mkdir(ROOT_INODE, b"app", 0o755, OWNER).unwrap().inode;
    let (_a, fh) = vfs
        .create(app, b"hello.txt", 0o644, OpenFlags::WRITE, OWNER)
        .unwrap();
    vfs.write(fh.fh, 0, b"hi").unwrap();
    vfs.release(fh.fh).unwrap();
    vfs.rename(app, b"hello.txt", app, b"world.txt").unwrap();

    let out2 = Command::new(bin)
        .args([
            "fsmonitor",
            "dev",
            "2",
            &tok1,
            "--prefix",
            "app",
            "--socket",
        ])
        .arg(&sock_path)
        .output()
        .unwrap();
    assert!(out2.status.success());
    let fields2 = split_nul_fields(&out2.stdout);
    assert!(fields2.len() >= 3);
    assert!(fields2[1..].contains(&"hello.txt".to_owned()));
    assert!(fields2[1..].contains(&"world.txt".to_owned()));
    let tok2 = fields2[0].clone();

    // 3. Unreachable daemon socket -> graceful `0\0/\0` fallback with exit 0.
    server.shutdown().await;
    let out3 = Command::new(bin)
        .args(["fsmonitor", "dev", "2", &tok2, "--socket"])
        .arg(&sock_path)
        .output()
        .unwrap();
    assert!(out3.status.success());
    assert_eq!(out3.stdout, b"0\0/\0");
}
