use std::ffi::{CString, c_void};
use std::mem::{offset_of, size_of};
use std::process::Command;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;

use tempfile::TempDir;

use bottomless_core::clock::SystemClock;
use bottomless_core::config::KeyStoreConfig;
use bottomless_core::crypto::MasterKey;
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::keystore::InMemoryKeyStore;
use bottomless_core::remote::OpenDalRemoteStore;
use bottomless_core::vfs::{CasePolicy, ROOT_INODE};
use bottomless_fskit_ffi::*;

extern "C" fn status_cb(ctx: *mut c_void, errno_code: i32) {
    let tx = unsafe { Box::from_raw(ctx.cast::<mpsc::Sender<i32>>()) };
    let _ = tx.send(errno_code);
}

extern "C" fn read_cb(
    ctx: *mut c_void,
    errno_code: i32,
    data: *const u8,
    len: usize,
    attr: *const BottomlessFileAttr,
) {
    let tx = unsafe {
        Box::from_raw(ctx.cast::<mpsc::Sender<(i32, Vec<u8>, Option<BottomlessFileAttr>)>>())
    };
    let bytes = if errno_code == 0 && !data.is_null() && len > 0 {
        unsafe { std::slice::from_raw_parts(data, len).to_vec() }
    } else {
        Vec::new()
    };
    let copied_attr = if !attr.is_null() {
        Some(unsafe { *attr })
    } else {
        None
    };
    let _ = tx.send((errno_code, bytes, copied_attr));
}

#[test]
fn c_header_struct_layouts_match_rust_repr_c_byte_for_byte() {
    let tmp = TempDir::new().unwrap();
    let c_src = tmp.path().join("layout_check.c");
    let bin_path = tmp.path().join("layout_check");
    let include_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("include");

    let program = format!(
        r#"
#include <stdio.h>
#include <stddef.h>
#include "bottomless_fskit.h"

/* Compile-time prototype verification without referencing the symbols at link time. */
extern int32_t bottomless_vfs_readdir_limited(
    const BottomlessSession *,
    uint64_t,
    uint64_t,
    size_t,
    BottomlessByteBuf *,
    size_t *,
    uint64_t *,
    bool *
);
extern int32_t bottomless_vfs_readdirplus_limited(
    const BottomlessSession *,
    uint64_t,
    uint64_t,
    size_t,
    BottomlessByteBuf *,
    size_t *,
    uint64_t *,
    bool *
);
extern int32_t bottomless_vfs_try_read_inline_into(
    const BottomlessSession *,
    uint64_t,
    uint64_t,
    uint8_t *,
    size_t,
    size_t *,
    BottomlessFileAttr *
);
extern int32_t bottomless_vfs_try_read_inode_into(
    const BottomlessSession *,
    uint64_t,
    uint64_t,
    uint8_t *,
    size_t,
    size_t *,
    BottomlessFileAttr *
);
extern void bottomless_vfs_read_cold_async(
    const BottomlessSession *,
    uint64_t,
    uint64_t,
    uint32_t,
    void *,
    BottomlessReadCallback
);
extern void bottomless_vfs_read_inode_cold_async(
    const BottomlessSession *,
    uint64_t,
    uint64_t,
    uint32_t,
    void *,
    BottomlessReadCallback
);
extern int32_t bottomless_vfs_create(
    const BottomlessSession *,
    uint64_t,
    const uint8_t *,
    size_t,
    uint32_t,
    uint32_t,
    uint32_t,
    BottomlessFileAttr *,
    BottomlessFileAttr *
);
extern int32_t bottomless_vfs_mkdir(
    const BottomlessSession *,
    uint64_t,
    const uint8_t *,
    size_t,
    uint32_t,
    uint32_t,
    uint32_t,
    BottomlessFileAttr *,
    BottomlessFileAttr *
);
extern int32_t bottomless_vfs_link(
    const BottomlessSession *,
    uint64_t,
    uint64_t,
    const uint8_t *,
    size_t,
    BottomlessFileAttr *,
    BottomlessFileAttr *
);
extern int32_t bottomless_vfs_symlink(
    const BottomlessSession *,
    uint64_t,
    const uint8_t *,
    size_t,
    const uint8_t *,
    size_t,
    uint32_t,
    uint32_t,
    BottomlessFileAttr *,
    BottomlessFileAttr *
);
extern int32_t bottomless_vfs_readlink(
    const BottomlessSession *,
    uint64_t,
    BottomlessByteBuf *,
    BottomlessFileAttr *
);

#define CHECK(expr) do {{ if (!(expr)) {{ fprintf(stderr, "FAIL: %s\n", #expr); return 1; }} }} while (0)

int main(void) {{
    CHECK(sizeof(BottomlessFileAttr) == {s_attr});
    CHECK(sizeof(BottomlessFileAttr) == 80);
    CHECK(offsetof(BottomlessFileAttr, inode) == {o_attr_inode});
    CHECK(offsetof(BottomlessFileAttr, size) == {o_attr_size});
    CHECK(offsetof(BottomlessFileAttr, mtime_ns) == {o_attr_mtime});
    CHECK(offsetof(BottomlessFileAttr, mode) == {o_attr_mode});
    CHECK(offsetof(BottomlessFileAttr, kind) == {o_attr_kind});
    CHECK(offsetof(BottomlessFileAttr, _pad) == {o_attr_pad});
    CHECK(BOTTOMLESS_ATTR_FLAG_HAS_XATTRS == {f_has_xattrs});

    CHECK(sizeof(BottomlessSetAttr) == {s_setattr});
    CHECK(offsetof(BottomlessSetAttr, size) == {o_setattr_size});
    CHECK(offsetof(BottomlessSetAttr, valid_mask) == {o_setattr_mask});
    CHECK(offsetof(BottomlessSetAttr, flags) == {o_setattr_flags});

    CHECK(sizeof(BottomlessStatFs) == {s_statfs});
    CHECK(offsetof(BottomlessStatFs, blocks) == {o_statfs_blocks});
    CHECK(offsetof(BottomlessStatFs, frsize) == {o_statfs_frsize});

    CHECK(sizeof(BottomlessDirEntryHeader) == {s_dirent});
    CHECK(offsetof(BottomlessDirEntryHeader, cookie) == {o_dirent_cookie});
    CHECK(offsetof(BottomlessDirEntryHeader, attr) == {o_dirent_attr});
    CHECK(offsetof(BottomlessDirEntryHeader, name_len) == {o_dirent_name_len});
    CHECK(offsetof(BottomlessDirEntryHeader, entry_stride) == {o_dirent_stride});

    CHECK(sizeof(BottomlessDirEntryLiteHeader) == {s_dirent_lite});
    CHECK(offsetof(BottomlessDirEntryLiteHeader, cookie) == {o_dirent_lite_cookie});
    CHECK(offsetof(BottomlessDirEntryLiteHeader, inode) == {o_dirent_lite_inode});
    CHECK(offsetof(BottomlessDirEntryLiteHeader, name_len) == {o_dirent_lite_name_len});
    CHECK(offsetof(BottomlessDirEntryLiteHeader, entry_stride) == {o_dirent_lite_stride});
    CHECK(offsetof(BottomlessDirEntryLiteHeader, kind) == {o_dirent_lite_kind});

    CHECK(sizeof(BottomlessByteBuf) == {s_buf});
    CHECK(offsetof(BottomlessByteBuf, ptr) == {o_buf_ptr});
    CHECK(offsetof(BottomlessByteBuf, len) == {o_buf_len});
    CHECK(offsetof(BottomlessByteBuf, cap) == {o_buf_cap});

    CHECK(sizeof(BottomlessOpenConfig) == {s_open});
    CHECK(offsetof(BottomlessOpenConfig, data_dir) == {o_open_data});
    CHECK(offsetof(BottomlessOpenConfig, app_group_container_dir) == {o_open_container});
    CHECK(offsetof(BottomlessOpenConfig, keychain_access_group) == {o_open_kc_group});
    CHECK(offsetof(BottomlessOpenConfig, read_only) == {o_open_ro});

    CHECK(sizeof(BottomlessCacheHooks) == {s_hooks});
    CHECK(offsetof(BottomlessCacheHooks, user_data) == {o_hooks_ud});
    CHECK(offsetof(BottomlessCacheHooks, push_all_dirty) == {o_hooks_push});
    CHECK(offsetof(BottomlessCacheHooks, invalidate_inodes) == {o_hooks_inv});
    CHECK(offsetof(BottomlessCacheHooks, on_lease_fenced) == {o_hooks_fenced});
    return 0;
}}
"#,
        s_attr = size_of::<BottomlessFileAttr>(),
        o_attr_inode = offset_of!(BottomlessFileAttr, inode),
        o_attr_size = offset_of!(BottomlessFileAttr, size),
        o_attr_mtime = offset_of!(BottomlessFileAttr, mtime_ns),
        o_attr_mode = offset_of!(BottomlessFileAttr, mode),
        o_attr_kind = offset_of!(BottomlessFileAttr, kind),
        o_attr_pad = offset_of!(BottomlessFileAttr, _pad),
        f_has_xattrs = BOTTOMLESS_ATTR_FLAG_HAS_XATTRS,
        s_setattr = size_of::<BottomlessSetAttr>(),
        o_setattr_size = offset_of!(BottomlessSetAttr, size),
        o_setattr_mask = offset_of!(BottomlessSetAttr, valid_mask),
        o_setattr_flags = offset_of!(BottomlessSetAttr, flags),
        s_statfs = size_of::<BottomlessStatFs>(),
        o_statfs_blocks = offset_of!(BottomlessStatFs, blocks),
        o_statfs_frsize = offset_of!(BottomlessStatFs, frsize),
        s_dirent = size_of::<BottomlessDirEntryHeader>(),
        o_dirent_cookie = offset_of!(BottomlessDirEntryHeader, cookie),
        o_dirent_attr = offset_of!(BottomlessDirEntryHeader, attr),
        o_dirent_name_len = offset_of!(BottomlessDirEntryHeader, name_len),
        o_dirent_stride = offset_of!(BottomlessDirEntryHeader, entry_stride),
        s_dirent_lite = size_of::<BottomlessDirEntryLiteHeader>(),
        o_dirent_lite_cookie = offset_of!(BottomlessDirEntryLiteHeader, cookie),
        o_dirent_lite_inode = offset_of!(BottomlessDirEntryLiteHeader, inode),
        o_dirent_lite_name_len = offset_of!(BottomlessDirEntryLiteHeader, name_len),
        o_dirent_lite_stride = offset_of!(BottomlessDirEntryLiteHeader, entry_stride),
        o_dirent_lite_kind = offset_of!(BottomlessDirEntryLiteHeader, kind),
        s_buf = size_of::<BottomlessByteBuf>(),
        o_buf_ptr = offset_of!(BottomlessByteBuf, ptr),
        o_buf_len = offset_of!(BottomlessByteBuf, len),
        o_buf_cap = offset_of!(BottomlessByteBuf, cap),
        s_open = size_of::<BottomlessOpenConfig>(),
        o_open_data = offset_of!(BottomlessOpenConfig, data_dir),
        o_open_container = offset_of!(BottomlessOpenConfig, app_group_container_dir),
        o_open_kc_group = offset_of!(BottomlessOpenConfig, keychain_access_group),
        o_open_ro = offset_of!(BottomlessOpenConfig, read_only),
        s_hooks = size_of::<BottomlessCacheHooks>(),
        o_hooks_ud = offset_of!(BottomlessCacheHooks, user_data),
        o_hooks_push = offset_of!(BottomlessCacheHooks, push_all_dirty),
        o_hooks_inv = offset_of!(BottomlessCacheHooks, invalidate_inodes),
        o_hooks_fenced = offset_of!(BottomlessCacheHooks, on_lease_fenced),
    );

    std::fs::write(&c_src, program).unwrap();
    let status = Command::new("cc")
        .arg("-std=c99")
        .arg("-Wall")
        .arg("-Wextra")
        .arg("-Werror")
        .arg("-I")
        .arg(&include_dir)
        .arg(&c_src)
        .arg("-o")
        .arg(&bin_path)
        .status()
        .expect("cc must be available to verify C header ABI");
    assert!(
        status.success(),
        "cc compilation of bottomless_fskit.h failed"
    );

    let run_status = Command::new(&bin_path).status().unwrap();
    assert!(run_status.success(), "C header layout verification failed");
}

#[test]
fn full_c_abi_round_trip_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let remote_dir = tmp.path().join("remote");
    std::fs::create_dir_all(&remote_dir).unwrap();
    let data_dir = tmp.path().join("data");
    let config_dir = tmp.path().join("config");

    // 1. Probe missing directory returns ENOENT without creating anything
    let missing_c = CString::new(data_dir.to_str().unwrap()).unwrap();
    let probe_missing = unsafe { bottomless_probe_data_dir(missing_c.as_ptr()) };
    assert_eq!(probe_missing, libc::ENOENT);
    assert!(!data_dir.exists());

    // Initialize a case-insensitive Volume so we can test canonical lookup spelling too
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let remote = OpenDalRemoteStore::from_fs(&remote_dir).unwrap();
    let ks = InMemoryKeyStore::new();
    let clock = SystemClock::new();
    let init = rt
        .block_on(init_volume(
            InitOptions {
                name: "ffi-vol".into(),
                remote_uri: format!("file://{}", remote_dir.display()),
                config_dir: Some(config_dir),
                data_dir: Some(data_dir.clone()),
                case_policy: CasePolicy::Insensitive,
                allow_spotlight: false,
                key_store_config: KeyStoreConfig::Env,
                s3_endpoint: None,
                s3_region: None,
                gdrive_account: None,
                tls_policy: None,
            },
            &remote,
            Some(&ks),
            &clock,
        ))
        .unwrap();
    let master_key = MasterKey::from_recovery_key(&init.recovery_key).unwrap();

    // 2. Probe valid Volume data_dir succeeds strictly read-only
    let data_c = CString::new(data_dir.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { bottomless_probe_data_dir(data_c.as_ptr()) }, 0);
    assert!(!data_dir.join("volume.lock").exists());

    // 3. Open session via pure-Rust test helper (zero test C symbols exported in staticlib)
    let session = BottomlessSession::into_raw(Arc::new(
        BottomlessSession::open_local_for_test(
            &data_dir,
            &remote_dir,
            "ffi-vol".into(),
            init.volume_id,
            master_key,
            None,
            false,
            OwnedCacheHooks::default(),
        )
        .unwrap(),
    ));
    assert!(!session.is_null());
    assert!(!unsafe { bottomless_session_is_fenced(session) });
    assert!(!unsafe { bottomless_session_is_readonly(session) });
    assert_eq!(
        unsafe { bottomless_session_case_policy(session) },
        BOTTOMLESS_CASE_INSENSITIVE
    );

    // 4. statfs
    let mut st = BottomlessStatFs::default();
    assert_eq!(unsafe { bottomless_vfs_statfs(session, &raw mut st) }, 0);
    assert_eq!(st.frsize, 4096);
    assert_eq!(st.bsize, 1_048_576);

    // 5. create + lookup canonical name
    let mut file_attr = BottomlessFileAttr::default();
    let mut root_dir_attr = BottomlessFileAttr::default();
    let create_name = b"HelloWorld.TXT";
    assert_eq!(
        unsafe {
            bottomless_vfs_create(
                session,
                ROOT_INODE.0,
                create_name.as_ptr(),
                create_name.len(),
                0o644,
                501,
                20,
                &raw mut file_attr,
                &raw mut root_dir_attr,
            )
        },
        0
    );
    assert_eq!(file_attr.kind, BOTTOMLESS_NODE_REGULAR);
    assert_eq!(root_dir_attr.inode, ROOT_INODE.0);
    assert_eq!(root_dir_attr.kind, BOTTOMLESS_NODE_DIRECTORY);

    let mut looked_attr = BottomlessFileAttr::default();
    let mut canonical_buf = BottomlessByteBuf::empty();
    let query_name = b"helloworld.txt";
    assert_eq!(
        unsafe {
            bottomless_vfs_lookup(
                session,
                ROOT_INODE.0,
                query_name.as_ptr(),
                query_name.len(),
                &raw mut looked_attr,
                &raw mut canonical_buf,
            )
        },
        0
    );
    assert_eq!(looked_attr.inode, file_attr.inode);
    let canonical_str = unsafe {
        std::str::from_utf8(std::slice::from_raw_parts(
            canonical_buf.ptr,
            canonical_buf.len,
        ))
        .unwrap()
        .to_owned()
    };
    unsafe { bottomless_byte_buf_free(canonical_buf) };
    assert_eq!(canonical_str, "HelloWorld.TXT");

    // 6. setattr(mtime) + open + write(preserve_mtime = true) + try_read_inline_into
    let explicit_mtime = 1_650_000_000_000_000_000i64;
    let set_req = BottomlessSetAttr {
        mtime_ns: explicit_mtime,
        valid_mask: BOTTOMLESS_SETATTR_MTIME,
        ..Default::default()
    };
    let mut updated_attr = BottomlessFileAttr::default();
    assert_eq!(
        unsafe {
            bottomless_vfs_setattr(
                session,
                file_attr.inode,
                &raw const set_req,
                &raw mut updated_attr,
            )
        },
        0
    );
    assert_eq!(updated_attr.mtime_ns, explicit_mtime);

    let mut fh = 0u64;
    let mut wgen = 0u64;
    assert_eq!(
        unsafe {
            bottomless_vfs_open(
                session,
                file_attr.inode,
                bottomless_core::vfs::OpenFlags::READ
                    .union(bottomless_core::vfs::OpenFlags::WRITE)
                    .bits(),
                &raw mut fh,
                &raw mut wgen,
            )
        },
        0
    );
    let payload: Vec<u8> = (0..12_288).map(|i| (i % 251) as u8).collect();
    let mut written = 0u32;
    let mut write_attr = BottomlessFileAttr::default();
    assert_eq!(
        unsafe {
            bottomless_vfs_write(
                session,
                fh,
                0,
                payload.as_ptr(),
                payload.len(),
                true,
                &raw mut written,
                &raw mut write_attr,
            )
        },
        0
    );
    assert_eq!(written as usize, payload.len());
    assert_eq!(write_attr.size as usize, payload.len());
    assert_eq!(write_attr.mtime_ns, explicit_mtime);

    let mut read_buf = vec![0u8; payload.len()];
    let mut bytes_read = 0usize;
    let mut inline_read_attr = BottomlessFileAttr::default();
    assert_eq!(
        unsafe {
            bottomless_vfs_try_read_inline_into(
                session,
                fh,
                0,
                read_buf.as_mut_ptr(),
                read_buf.len(),
                &raw mut bytes_read,
                &raw mut inline_read_attr,
            )
        },
        0
    );
    assert_eq!(bytes_read, payload.len());
    assert_eq!(read_buf, payload);
    assert_eq!(inline_read_attr.inode, file_attr.inode);
    assert_eq!(inline_read_attr.size as usize, payload.len());
    assert_eq!(inline_read_attr.mtime_ns, explicit_mtime);

    // Handle-less inline Local Cache read returns exact bytes + inline FileAttr without opening a handle.
    let mut inode_read_buf = vec![0u8; payload.len()];
    let mut inode_bytes_read = 0usize;
    let mut inode_read_attr = BottomlessFileAttr::default();
    assert_eq!(
        unsafe {
            bottomless_vfs_try_read_inode_into(
                session,
                file_attr.inode,
                0,
                inode_read_buf.as_mut_ptr(),
                inode_read_buf.len(),
                &raw mut inode_bytes_read,
                &raw mut inode_read_attr,
            )
        },
        0
    );
    assert_eq!(inode_bytes_read, payload.len());
    assert_eq!(inode_read_buf, payload);
    assert_eq!(inode_read_attr.inode, file_attr.inode);
    assert_eq!(inode_read_attr.size as usize, payload.len());
    assert_eq!(inode_read_attr.mtime_ns, explicit_mtime);

    // Null/error checks zero out-params deterministically.
    inode_bytes_read = 999;
    assert_eq!(
        unsafe {
            bottomless_vfs_try_read_inode_into(
                session,
                file_attr.inode,
                0,
                ptr::null_mut(),
                16,
                &raw mut inode_bytes_read,
                &raw mut inode_read_attr,
            )
        },
        libc::EINVAL
    );
    assert_eq!(inode_bytes_read, 0);
    assert_eq!(inode_read_attr, BottomlessFileAttr::default());

    // 7. Downgrade handle read-only -> reads succeed, writes fail with EBADF
    assert_eq!(unsafe { bottomless_vfs_downgrade_readonly(session, fh) }, 0);
    let mut dummy = 0u32;
    assert_eq!(
        unsafe {
            bottomless_vfs_write(
                session,
                fh,
                0,
                b"x".as_ptr(),
                1,
                false,
                &raw mut dummy,
                ptr::null_mut(),
            )
        },
        libc::EBADF
    );
    assert_eq!(unsafe { bottomless_vfs_release(session, fh) }, 0);

    // 8. Pack + evict Chunks, then verify try_read_inline_into -> -1 and read_cold_async hydrates!
    {
        let sess_ref = unsafe { &*session };
        let vfs = sess_ref.vfs.clone();
        let remote_for_pack =
            std::sync::Arc::new(OpenDalRemoteStore::from_fs(&remote_dir).unwrap());
        let packer = bottomless_core::packer::Packer::new(
            vfs.clone(),
            remote_for_pack,
            bottomless_core::packer::PackerConfig::for_data_dir(&data_dir),
        );
        sess_ref.remote_rt_handle.block_on(packer.flush()).unwrap();
        let evictor = vfs.evictor().unwrap();
        for ext in vfs
            .meta_store()
            .read_extents(bottomless_core::vfs::InodeId(file_attr.inode))
            .unwrap()
        {
            if let Some(cid) = ext.chunk_id {
                evictor.evict_chunk(cid).unwrap();
            }
        }
    }

    let mut ro_fh = 0u64;
    assert_eq!(
        unsafe {
            bottomless_vfs_open(
                session,
                file_attr.inode,
                bottomless_core::vfs::OpenFlags::READ.bits(),
                &raw mut ro_fh,
                ptr::null_mut(),
            )
        },
        0
    );
    let mut cold_buf = vec![0u8; payload.len()];
    let mut cold_n = 77usize;
    let mut cold_attr = BottomlessFileAttr {
        inode: 999,
        ..Default::default()
    };
    let inline_rc = unsafe {
        bottomless_vfs_try_read_inline_into(
            session,
            ro_fh,
            0,
            cold_buf.as_mut_ptr(),
            cold_buf.len(),
            &raw mut cold_n,
            &raw mut cold_attr,
        )
    };
    assert_eq!(inline_rc, BOTTOMLESS_READ_NEEDS_HYDRATE);
    assert_eq!(cold_n, 0);
    assert_eq!(cold_attr, BottomlessFileAttr::default());

    // Handle-less cold miss also returns BOTTOMLESS_READ_NEEDS_HYDRATE with zeroed out-params,
    // and bottomless_vfs_read_inode_cold_async hydrates bytes + inline attr with zero handles!
    let mut inode_cold_n = 88usize;
    let mut inode_cold_attr = BottomlessFileAttr {
        inode: 888,
        ..Default::default()
    };
    assert_eq!(
        unsafe {
            bottomless_vfs_try_read_inode_into(
                session,
                file_attr.inode,
                0,
                cold_buf.as_mut_ptr(),
                cold_buf.len(),
                &raw mut inode_cold_n,
                &raw mut inode_cold_attr,
            )
        },
        BOTTOMLESS_READ_NEEDS_HYDRATE
    );
    assert_eq!(inode_cold_n, 0);
    assert_eq!(inode_cold_attr, BottomlessFileAttr::default());

    let (rtx, rrx) = mpsc::channel::<(i32, Vec<u8>, Option<BottomlessFileAttr>)>();
    unsafe {
        bottomless_vfs_read_inode_cold_async(
            session,
            file_attr.inode,
            0,
            payload.len() as u32,
            Box::into_raw(Box::new(rtx)).cast::<c_void>(),
            read_cb,
        );
    }
    let (cold_errno, cold_bytes, cb_attr) = rrx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(cold_errno, 0);
    assert_eq!(cold_bytes, payload);
    let cb_attr = cb_attr.expect("cold read callback must provide inline FileAttr");
    assert_eq!(cb_attr.inode, file_attr.inode);
    assert_eq!(cb_attr.size as usize, payload.len());
    assert_eq!(unsafe { bottomless_vfs_release(session, ro_fh) }, 0);

    // 9. xattrs + HAS_XATTRS ABI flag bit transitions in BottomlessFileAttr._pad[0]
    assert!(!file_attr.has_xattrs());
    let mut pre_xattr = BottomlessFileAttr::default();
    assert_eq!(
        unsafe { bottomless_vfs_getattr(session, file_attr.inode, &raw mut pre_xattr) },
        0
    );
    assert!(!pre_xattr.has_xattrs());

    let xname = b"user.test";
    let xval = b"xattr-value";
    assert_eq!(
        unsafe {
            bottomless_vfs_setxattr(
                session,
                file_attr.inode,
                xname.as_ptr(),
                xname.len(),
                xval.as_ptr(),
                xval.len(),
                BOTTOMLESS_XATTR_CREATE,
            )
        },
        0
    );
    let mut post_xattr = BottomlessFileAttr::default();
    assert_eq!(
        unsafe { bottomless_vfs_getattr(session, file_attr.inode, &raw mut post_xattr) },
        0
    );
    assert!(post_xattr.has_xattrs());
    assert_eq!(post_xattr._pad[0] & BOTTOMLESS_ATTR_FLAG_HAS_XATTRS, 1);

    let mut xout = BottomlessByteBuf::empty();
    assert_eq!(
        unsafe {
            bottomless_vfs_getxattr(
                session,
                file_attr.inode,
                xname.as_ptr(),
                xname.len(),
                &raw mut xout,
            )
        },
        0
    );
    let got_xval = unsafe { std::slice::from_raw_parts(xout.ptr, xout.len).to_vec() };
    unsafe { bottomless_byte_buf_free(xout) };
    assert_eq!(got_xval, xval);

    let mut xlist = BottomlessByteBuf::empty();
    assert_eq!(
        unsafe { bottomless_vfs_listxattr(session, file_attr.inode, &raw mut xlist) },
        0
    );
    let list_bytes = unsafe { std::slice::from_raw_parts(xlist.ptr, xlist.len).to_vec() };
    unsafe { bottomless_byte_buf_free(xlist) };
    assert_eq!(list_bytes, b"user.test\0");
    assert_eq!(
        unsafe {
            bottomless_vfs_removexattr(session, file_attr.inode, xname.as_ptr(), xname.len())
        },
        0
    );
    let mut cleared_xattr = BottomlessFileAttr::default();
    assert_eq!(
        unsafe { bottomless_vfs_getattr(session, file_attr.inode, &raw mut cleared_xattr) },
        0
    );
    assert!(!cleared_xattr.has_xattrs());

    // 10. mkdir, symlink/readlink, hardlink, readdirplus packed decoding, rename, unlink, rmdir
    let mut dir_attr = BottomlessFileAttr::default();
    let mut parent_dir_attr = BottomlessFileAttr::default();
    assert_eq!(
        unsafe {
            bottomless_vfs_mkdir(
                session,
                ROOT_INODE.0,
                b"subdir".as_ptr(),
                6,
                0o755,
                501,
                20,
                &raw mut dir_attr,
                &raw mut parent_dir_attr,
            )
        },
        0
    );
    assert_eq!(parent_dir_attr.inode, ROOT_INODE.0);
    let mut sym_attr = BottomlessFileAttr::default();
    assert_eq!(
        unsafe {
            bottomless_vfs_symlink(
                session,
                ROOT_INODE.0,
                b"link.sym".as_ptr(),
                8,
                b"HelloWorld.TXT".as_ptr(),
                14,
                501,
                20,
                &raw mut sym_attr,
                &raw mut parent_dir_attr,
            )
        },
        0
    );
    let mut target_buf = BottomlessByteBuf::empty();
    let mut readlink_attr = BottomlessFileAttr::default();
    assert_eq!(
        unsafe {
            bottomless_vfs_readlink(
                session,
                sym_attr.inode,
                &raw mut target_buf,
                &raw mut readlink_attr,
            )
        },
        0
    );
    assert_eq!(readlink_attr.inode, sym_attr.inode);
    assert_eq!(readlink_attr.kind, BOTTOMLESS_NODE_SYMLINK);
    let target_bytes =
        unsafe { std::slice::from_raw_parts(target_buf.ptr, target_buf.len).to_vec() };
    unsafe { bottomless_byte_buf_free(target_buf) };
    assert_eq!(target_bytes, b"HelloWorld.TXT");

    let mut link_attr = BottomlessFileAttr::default();
    assert_eq!(
        unsafe {
            bottomless_vfs_link(
                session,
                file_attr.inode,
                ROOT_INODE.0,
                b"hardlink.txt".as_ptr(),
                12,
                &raw mut link_attr,
                &raw mut parent_dir_attr,
            )
        },
        0
    );
    assert_eq!(link_attr.nlink, 2);

    // Decode packed readdirplus buffer
    let mut packed = BottomlessByteBuf::empty();
    let mut entry_count = 0usize;
    assert_eq!(
        unsafe {
            bottomless_vfs_readdirplus(
                session,
                ROOT_INODE.0,
                0,
                &raw mut packed,
                &raw mut entry_count,
            )
        },
        0
    );
    // Root includes `.metadata_never_index` seeded by `init_volume(allow_spotlight = false)` + our 4 entries.
    assert_eq!(entry_count, 5);
    let mut names = Vec::new();
    let mut off = 0usize;
    let hdr_sz = size_of::<BottomlessDirEntryHeader>();
    while off < packed.len {
        let hdr = unsafe { ptr::read(packed.ptr.add(off).cast::<BottomlessDirEntryHeader>()) };
        let name_slice = unsafe {
            std::slice::from_raw_parts(packed.ptr.add(off + hdr_sz), hdr.name_len as usize)
        };
        names.push(std::str::from_utf8(name_slice).unwrap().to_owned());
        off += hdr.entry_stride as usize;
    }
    unsafe { bottomless_byte_buf_free(packed) };
    assert!(names.contains(&"HelloWorld.TXT".to_owned()));
    assert!(names.contains(&"subdir".to_owned()));
    assert!(names.contains(&"link.sym".to_owned()));
    assert!(names.contains(&"hardlink.txt".to_owned()));

    assert_eq!(
        unsafe {
            bottomless_vfs_rename(
                session,
                ROOT_INODE.0,
                b"hardlink.txt".as_ptr(),
                12,
                ROOT_INODE.0,
                b"renamed.txt".as_ptr(),
                11,
                true,
            )
        },
        0
    );
    assert_eq!(
        unsafe { bottomless_vfs_unlink(session, ROOT_INODE.0, b"renamed.txt".as_ptr(), 11) },
        0
    );
    assert_eq!(
        unsafe { bottomless_vfs_rmdir(session, ROOT_INODE.0, b"subdir".as_ptr(), 6) },
        0
    );

    // 11. trim_memory + synchronize_async + close_async
    assert_eq!(unsafe { bottomless_session_trim_memory(session, false) }, 0);
    assert_eq!(unsafe { bottomless_session_trim_memory(session, true) }, 0);

    let (stx, srx) = mpsc::channel::<i32>();
    unsafe {
        bottomless_session_synchronize_async(
            session,
            Box::into_raw(Box::new(stx)).cast::<c_void>(),
            status_cb,
        );
    }
    assert_eq!(srx.recv_timeout(Duration::from_secs(10)).unwrap(), 0);

    let (ctx_tx, ctx_rx) = mpsc::channel::<i32>();
    unsafe {
        bottomless_session_close_async(
            session,
            Box::into_raw(Box::new(ctx_tx)).cast::<c_void>(),
            status_cb,
        );
    }
    assert_eq!(ctx_rx.recv_timeout(Duration::from_secs(15)).unwrap(), 0);
}

#[test]
fn fenced_session_allows_draining_fence_write_then_returns_erofs_after_downgrade() {
    let tmp = TempDir::new().unwrap();
    let remote_dir = tmp.path().join("remote");
    std::fs::create_dir_all(&remote_dir).unwrap();
    let data_dir = tmp.path().join("data");
    let config_dir = tmp.path().join("config");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let remote = OpenDalRemoteStore::from_fs(&remote_dir).unwrap();
    let ks = InMemoryKeyStore::new();
    let clock = SystemClock::new();
    let init = rt
        .block_on(init_volume(
            InitOptions {
                name: "fence-vol".into(),
                remote_uri: format!("file://{}", remote_dir.display()),
                config_dir: Some(config_dir),
                data_dir: Some(data_dir.clone()),
                case_policy: CasePolicy::Sensitive,
                allow_spotlight: false,
                key_store_config: KeyStoreConfig::Env,
                s3_endpoint: None,
                s3_region: None,
                gdrive_account: None,
                tls_policy: None,
            },
            &remote,
            Some(&ks),
            &clock,
        ))
        .unwrap();
    let master_key = MasterKey::from_recovery_key(&init.recovery_key).unwrap();

    let session = BottomlessSession::into_raw(Arc::new(
        BottomlessSession::open_local_for_test(
            &data_dir,
            &remote_dir,
            "fence-vol".into(),
            init.volume_id,
            master_key,
            None,
            false,
            OwnedCacheHooks::default(),
        )
        .unwrap(),
    ));

    let mut file_attr = BottomlessFileAttr::default();
    assert_eq!(
        unsafe {
            bottomless_vfs_create(
                session,
                ROOT_INODE.0,
                b"drain.bin".as_ptr(),
                9,
                0o644,
                501,
                20,
                &raw mut file_attr,
                ptr::null_mut(),
            )
        },
        0
    );

    let mut fh = 0u64;
    assert_eq!(
        unsafe {
            bottomless_vfs_open(
                session,
                file_attr.inode,
                bottomless_core::vfs::OpenFlags::READ
                    .union(bottomless_core::vfs::OpenFlags::WRITE)
                    .bits(),
                &raw mut fh,
                ptr::null_mut(),
            )
        },
        0
    );

    // Simulate mid-session Lease fencing.
    unsafe { (&*session).lease_fenced.store(true, Ordering::Release) };
    assert!(unsafe { bottomless_session_is_fenced(session) });
    assert!(unsafe { bottomless_session_is_readonly(session) });

    // During DrainingFence, writes on an already-open writable handle MUST succeed locally
    // so pre-fence dirty kernel pages drain to LocalVfs staging cleanly.
    let mut written = 0u32;
    assert_eq!(
        unsafe {
            bottomless_vfs_write(
                session,
                fh,
                0,
                b"pre-fence-dirty-pages".as_ptr(),
                21,
                true,
                &raw mut written,
                ptr::null_mut(),
            )
        },
        0
    );
    assert_eq!(written, 21);

    // Once downgraded to read-only, writes on the open handle MUST fail with EROFS.
    assert_eq!(unsafe { bottomless_vfs_downgrade_readonly(session, fh) }, 0);
    assert_eq!(
        unsafe {
            bottomless_vfs_write(
                session,
                fh,
                21,
                b"after-downgrade".as_ptr(),
                15,
                false,
                &raw mut written,
                ptr::null_mut(),
            )
        },
        libc::EROFS
    );

    // Reads on the downgraded handle still succeed and return inline attributes.
    let mut read_buf = [0u8; 32];
    let mut n = 0usize;
    let mut read_attr = BottomlessFileAttr::default();
    assert_eq!(
        unsafe {
            bottomless_vfs_try_read_inline_into(
                session,
                fh,
                0,
                read_buf.as_mut_ptr(),
                read_buf.len(),
                &raw mut n,
                &raw mut read_attr,
            )
        },
        0
    );
    assert_eq!(&read_buf[..n], b"pre-fence-dirty-pages");
    assert_eq!(read_attr.size, 21);

    assert_eq!(unsafe { bottomless_vfs_release(session, fh) }, 0);

    // Writing to a released/invalid handle on a fenced session MUST return EBADF (not EROFS).
    assert_eq!(
        unsafe {
            bottomless_vfs_write(
                session,
                fh,
                0,
                b"bad-fh".as_ptr(),
                6,
                false,
                &raw mut written,
                ptr::null_mut(),
            )
        },
        libc::EBADF
    );

    let (ctx_tx, ctx_rx) = mpsc::channel::<i32>();
    unsafe {
        bottomless_session_close_async(
            session,
            Box::into_raw(Box::new(ctx_tx)).cast::<c_void>(),
            status_cb,
        );
    }
    assert_eq!(ctx_rx.recv_timeout(Duration::from_secs(15)).unwrap(), 0);
}

#[test]
fn close_async_completes_cleanly_with_in_flight_read_cold_async() {
    let tmp = TempDir::new().unwrap();
    let remote_dir = tmp.path().join("remote");
    std::fs::create_dir_all(&remote_dir).unwrap();
    let data_dir = tmp.path().join("data");
    let config_dir = tmp.path().join("config");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let remote = OpenDalRemoteStore::from_fs(&remote_dir).unwrap();
    let ks = InMemoryKeyStore::new();
    let clock = SystemClock::new();
    let init = rt
        .block_on(init_volume(
            InitOptions {
                name: "inflight-vol".into(),
                remote_uri: format!("file://{}", remote_dir.display()),
                config_dir: Some(config_dir),
                data_dir: Some(data_dir.clone()),
                case_policy: CasePolicy::Sensitive,
                allow_spotlight: false,
                key_store_config: KeyStoreConfig::Env,
                s3_endpoint: None,
                s3_region: None,
                gdrive_account: None,
                tls_policy: None,
            },
            &remote,
            Some(&ks),
            &clock,
        ))
        .unwrap();
    let master_key = MasterKey::from_recovery_key(&init.recovery_key).unwrap();

    let session = BottomlessSession::into_raw(Arc::new(
        BottomlessSession::open_local_for_test(
            &data_dir,
            &remote_dir,
            "inflight-vol".into(),
            init.volume_id,
            master_key,
            None,
            false,
            OwnedCacheHooks::default(),
        )
        .unwrap(),
    ));

    let mut file_attr = BottomlessFileAttr::default();
    assert_eq!(
        unsafe {
            bottomless_vfs_create(
                session,
                ROOT_INODE.0,
                b"cold.bin".as_ptr(),
                8,
                0o644,
                501,
                20,
                &raw mut file_attr,
                ptr::null_mut(),
            )
        },
        0
    );
    let mut fh = 0u64;
    assert_eq!(
        unsafe {
            bottomless_vfs_open(
                session,
                file_attr.inode,
                bottomless_core::vfs::OpenFlags::READ
                    .union(bottomless_core::vfs::OpenFlags::WRITE)
                    .bits(),
                &raw mut fh,
                ptr::null_mut(),
            )
        },
        0
    );
    let payload: Vec<u8> = (0..16_384).map(|i| (i % 241) as u8).collect();
    let mut written = 0u32;
    assert_eq!(
        unsafe {
            bottomless_vfs_write(
                session,
                fh,
                0,
                payload.as_ptr(),
                payload.len(),
                false,
                &raw mut written,
                ptr::null_mut(),
            )
        },
        0
    );
    assert_eq!(unsafe { bottomless_vfs_release(session, fh) }, 0);

    // Pack and evict so `read_cold_async` must Hydrate from remote.
    {
        let sess_ref = unsafe { &*session };
        let vfs = sess_ref.vfs.clone();
        let remote_for_pack = Arc::new(OpenDalRemoteStore::from_fs(&remote_dir).unwrap());
        let packer = bottomless_core::packer::Packer::new(
            vfs.clone(),
            remote_for_pack,
            bottomless_core::packer::PackerConfig::for_data_dir(&data_dir),
        );
        sess_ref.remote_rt_handle.block_on(packer.flush()).unwrap();
        let evictor = vfs.evictor().unwrap();
        for ext in vfs
            .meta_store()
            .read_extents(bottomless_core::vfs::InodeId(file_attr.inode))
            .unwrap()
        {
            if let Some(cid) = ext.chunk_id {
                evictor.evict_chunk(cid).unwrap();
            }
        }
    }

    let mut ro_fh = 0u64;
    assert_eq!(
        unsafe {
            bottomless_vfs_open(
                session,
                file_attr.inode,
                bottomless_core::vfs::OpenFlags::READ.bits(),
                &raw mut ro_fh,
                ptr::null_mut(),
            )
        },
        0
    );

    // Fire `read_cold_async` and immediately race `close_async` without waiting for read first.
    let (rtx, rrx) = mpsc::channel::<(i32, Vec<u8>, Option<BottomlessFileAttr>)>();
    let (ctx_tx, ctx_rx) = mpsc::channel::<i32>();
    unsafe {
        bottomless_vfs_read_cold_async(
            session,
            ro_fh,
            0,
            payload.len() as u32,
            Box::into_raw(Box::new(rtx)).cast::<c_void>(),
            read_cb,
        );
        bottomless_session_close_async(
            session,
            Box::into_raw(Box::new(ctx_tx)).cast::<c_void>(),
            status_cb,
        );
    }

    let (cold_errno, cold_bytes, cb_attr) = rrx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(cold_errno, 0);
    assert_eq!(cold_bytes, payload);
    assert_eq!(cb_attr.unwrap().size as usize, payload.len());
    assert_eq!(ctx_rx.recv_timeout(Duration::from_secs(15)).unwrap(), 0);
}

#[test]
fn readdirplus_limited_streams_packed_pages_with_exact_cookies_and_bounds() {
    let tmp = TempDir::new().unwrap();
    let remote_dir = tmp.path().join("remote");
    std::fs::create_dir_all(&remote_dir).unwrap();
    let data_dir = tmp.path().join("data");
    let config_dir = tmp.path().join("config");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let remote = OpenDalRemoteStore::from_fs(&remote_dir).unwrap();
    let ks = InMemoryKeyStore::new();
    let clock = SystemClock::new();
    let init = rt
        .block_on(init_volume(
            InitOptions {
                name: "page-vol".into(),
                remote_uri: format!("file://{}", remote_dir.display()),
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
            Some(&ks),
            &clock,
        ))
        .unwrap();
    let master_key = MasterKey::from_recovery_key(&init.recovery_key).unwrap();

    let session = BottomlessSession::into_raw(Arc::new(
        BottomlessSession::open_local_for_test(
            &data_dir,
            &remote_dir,
            "page-vol".into(),
            init.volume_id,
            master_key,
            None,
            false,
            OwnedCacheHooks::default(),
        )
        .unwrap(),
    ));

    let mut dir_attr = BottomlessFileAttr::default();
    assert_eq!(
        unsafe {
            bottomless_vfs_mkdir(
                session,
                ROOT_INODE.0,
                b"paged".as_ptr(),
                5,
                0o755,
                501,
                20,
                &raw mut dir_attr,
                ptr::null_mut(),
            )
        },
        0
    );

    let mut first_file_inode = 0u64;
    for i in 0..65usize {
        let name = format!("item_{i:03}_align_check");
        let mut out = BottomlessFileAttr::default();
        let rc = if i % 9 == 0 {
            unsafe {
                bottomless_vfs_mkdir(
                    session,
                    dir_attr.inode,
                    name.as_ptr(),
                    name.len(),
                    0o755,
                    501,
                    20,
                    &raw mut out,
                    ptr::null_mut(),
                )
            }
        } else {
            unsafe {
                bottomless_vfs_create(
                    session,
                    dir_attr.inode,
                    name.as_ptr(),
                    name.len(),
                    0o644,
                    501,
                    20,
                    &raw mut out,
                    ptr::null_mut(),
                )
            }
        };
        assert_eq!(rc, 0);
        if out.kind == BOTTOMLESS_NODE_REGULAR && first_file_inode == 0 {
            first_file_inode = out.inode;
        }
    }

    let decode_packed = |packed: BottomlessByteBuf| -> Vec<(u64, u64, u8, String)> {
        let mut decoded = Vec::new();
        let mut off = 0usize;
        let hdr_sz = size_of::<BottomlessDirEntryHeader>();
        while off < packed.len {
            let hdr = unsafe { ptr::read(packed.ptr.add(off).cast::<BottomlessDirEntryHeader>()) };
            assert!(hdr.entry_stride as usize >= hdr_sz + hdr.name_len as usize);
            assert_eq!(hdr.entry_stride % 8, 0);
            let name_slice = unsafe {
                std::slice::from_raw_parts(packed.ptr.add(off + hdr_sz), hdr.name_len as usize)
            };
            let name = std::str::from_utf8(name_slice).unwrap().to_owned();
            decoded.push((hdr.cookie, hdr.attr.inode, hdr.attr.kind, name));
            off += hdr.entry_stride as usize;
        }
        assert_eq!(off, packed.len);
        decoded
    };

    let decode_packed_lite = |packed: BottomlessByteBuf| -> Vec<(u64, u64, u8, String)> {
        let mut decoded = Vec::new();
        let mut off = 0usize;
        let hdr_sz = size_of::<BottomlessDirEntryLiteHeader>();
        while off < packed.len {
            let hdr =
                unsafe { ptr::read(packed.ptr.add(off).cast::<BottomlessDirEntryLiteHeader>()) };
            assert!(hdr.entry_stride as usize >= hdr_sz + hdr.name_len as usize);
            assert_eq!(hdr.entry_stride % 8, 0);
            let name_slice = unsafe {
                std::slice::from_raw_parts(packed.ptr.add(off + hdr_sz), hdr.name_len as usize)
            };
            let name = std::str::from_utf8(name_slice).unwrap().to_owned();
            decoded.push((hdr.cookie, hdr.inode, hdr.kind, name));
            off += hdr.entry_stride as usize;
        }
        assert_eq!(off, packed.len);
        decoded
    };

    // Baseline unbounded listing.
    let mut full_packed = BottomlessByteBuf::empty();
    let mut full_count = 0usize;
    assert_eq!(
        unsafe {
            bottomless_vfs_readdirplus(
                session,
                dir_attr.inode,
                0,
                &raw mut full_packed,
                &raw mut full_count,
            )
        },
        0
    );
    assert_eq!(full_count, 65);
    let expected = decode_packed(full_packed);
    unsafe { bottomless_byte_buf_free(full_packed) };

    // Page through with both `readdirplus_limited` and `readdir_limited` across multiple page
    // sizes (1, non-divisor, exact divisor 13 & 65, larger than dir), verifying exact `(verifier, eof)`
    // so exact-divisor directories never need an extra EOF round-trip.
    let mut baseline_verifier = 0u64;
    for page_size in [1usize, 7, 13, 65, 128] {
        let mut walked_plus = Vec::new();
        let mut offset = 0u64;
        let mut plus_calls = 0usize;
        loop {
            let mut packed = BottomlessByteBuf::empty();
            let mut count = usize::MAX;
            let mut verifier = 0u64;
            let mut eof = false;
            let rc = unsafe {
                bottomless_vfs_readdirplus_limited(
                    session,
                    dir_attr.inode,
                    offset,
                    page_size,
                    &raw mut packed,
                    &raw mut count,
                    &raw mut verifier,
                    &raw mut eof,
                )
            };
            plus_calls += 1;
            assert_eq!(rc, 0);
            assert!(verifier != 0);
            if baseline_verifier == 0 {
                baseline_verifier = verifier;
            } else {
                assert_eq!(verifier, baseline_verifier);
            }
            assert!(count <= page_size);
            let page = decode_packed(packed);
            unsafe { bottomless_byte_buf_free(packed) };
            assert_eq!(page.len(), count);
            if let Some(last) = page.last() {
                offset = last.0;
            }
            walked_plus.extend(page);
            if eof {
                break;
            }
        }
        assert_eq!(
            walked_plus, expected,
            "readdirplus mismatch for page_size={page_size}"
        );
        assert_eq!(
            plus_calls,
            65usize.div_ceil(page_size),
            "exact EOF must prevent extra round-trip for page_size={page_size}"
        );

        let mut walked_lite = Vec::new();
        let mut lite_offset = 0u64;
        let mut lite_calls = 0usize;
        loop {
            let mut packed = BottomlessByteBuf::empty();
            let mut count = usize::MAX;
            let mut verifier = 0u64;
            let mut eof = false;
            let rc = unsafe {
                bottomless_vfs_readdir_limited(
                    session,
                    dir_attr.inode,
                    lite_offset,
                    page_size,
                    &raw mut packed,
                    &raw mut count,
                    &raw mut verifier,
                    &raw mut eof,
                )
            };
            lite_calls += 1;
            assert_eq!(rc, 0);
            assert_eq!(verifier, baseline_verifier);
            assert!(count <= page_size);
            let page = decode_packed_lite(packed);
            unsafe { bottomless_byte_buf_free(packed) };
            assert_eq!(page.len(), count);
            if let Some(last) = page.last() {
                lite_offset = last.0;
            }
            walked_lite.extend(page);
            if eof {
                break;
            }
        }
        assert_eq!(
            walked_lite, expected,
            "readdir_lite mismatch for page_size={page_size}"
        );
        assert_eq!(
            lite_calls,
            65usize.div_ceil(page_size),
            "exact EOF must prevent extra lite round-trip for page_size={page_size}"
        );
    }

    // max_entries == 0 succeeds with 0 entries on a valid directory, and still validates inode kind.
    let mut zero_packed = BottomlessByteBuf::empty();
    let mut zero_count = 99usize;
    let mut zero_verifier = 0u64;
    let mut zero_eof = true;
    assert_eq!(
        unsafe {
            bottomless_vfs_readdirplus_limited(
                session,
                dir_attr.inode,
                0,
                0,
                &raw mut zero_packed,
                &raw mut zero_count,
                &raw mut zero_verifier,
                &raw mut zero_eof,
            )
        },
        0
    );
    assert_eq!(zero_count, 0);
    assert_eq!(zero_packed.len, 0);
    assert!(zero_packed.ptr.is_null());
    assert_eq!(zero_verifier, baseline_verifier);
    assert!(!zero_eof);

    assert_eq!(
        unsafe {
            bottomless_vfs_readdirplus_limited(
                session,
                first_file_inode,
                0,
                16,
                &raw mut zero_packed,
                &raw mut zero_count,
                &raw mut zero_verifier,
                &raw mut zero_eof,
            )
        },
        libc::ENOTDIR
    );
    assert_eq!(
        unsafe {
            bottomless_vfs_readdir_limited(
                session,
                first_file_inode,
                0,
                16,
                &raw mut zero_packed,
                &raw mut zero_count,
                &raw mut zero_verifier,
                &raw mut zero_eof,
            )
        },
        libc::ENOTDIR
    );
    assert_eq!(
        unsafe {
            bottomless_vfs_readdirplus_limited(
                session,
                999_999,
                0,
                16,
                &raw mut zero_packed,
                &raw mut zero_count,
                &raw mut zero_verifier,
                &raw mut zero_eof,
            )
        },
        libc::ENOENT
    );

    let (ctx_tx, ctx_rx) = mpsc::channel::<i32>();
    unsafe {
        bottomless_session_close_async(
            session,
            Box::into_raw(Box::new(ctx_tx)).cast::<c_void>(),
            status_cb,
        );
    }
    assert_eq!(ctx_rx.recv_timeout(Duration::from_secs(15)).unwrap(), 0);
}
