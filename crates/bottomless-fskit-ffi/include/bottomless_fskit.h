#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* BottomlessNodeKind values */
#define BOTTOMLESS_NODE_REGULAR   1u
#define BOTTOMLESS_NODE_DIRECTORY 2u
#define BOTTOMLESS_NODE_SYMLINK   3u

/* BottomlessSetAttr.valid_mask bits */
#define BOTTOMLESS_SETATTR_MODE   (1u << 0)
#define BOTTOMLESS_SETATTR_UID    (1u << 1)
#define BOTTOMLESS_SETATTR_GID    (1u << 2)
#define BOTTOMLESS_SETATTR_SIZE   (1u << 3)
#define BOTTOMLESS_SETATTR_ATIME  (1u << 4)
#define BOTTOMLESS_SETATTR_MTIME  (1u << 5)
#define BOTTOMLESS_SETATTR_CTIME  (1u << 6)
#define BOTTOMLESS_SETATTR_CRTIME (1u << 7)
#define BOTTOMLESS_SETATTR_FLAGS  (1u << 8)

/* OpenFlags bits (matches bottomless_core::vfs::OpenFlags) */
#define BOTTOMLESS_OPEN_READ      (1u << 0)
#define BOTTOMLESS_OPEN_WRITE     (1u << 1)
#define BOTTOMLESS_OPEN_APPEND    (1u << 2)
#define BOTTOMLESS_OPEN_CREATE    (1u << 3)
#define BOTTOMLESS_OPEN_TRUNCATE  (1u << 4)
#define BOTTOMLESS_OPEN_EXCLUSIVE (1u << 5)

/* XattrFlags values */
#define BOTTOMLESS_XATTR_CREATE_OR_REPLACE 0u
#define BOTTOMLESS_XATTR_CREATE            1u
#define BOTTOMLESS_XATTR_REPLACE           2u

/* CasePolicy values */
#define BOTTOMLESS_CASE_SENSITIVE   0u
#define BOTTOMLESS_CASE_INSENSITIVE 1u

/* BottomlessFileAttr._pad[0] extra attribute flags */
#define BOTTOMLESS_ATTR_FLAG_HAS_XATTRS (1u << 0)

/* Special return code from bottomless_vfs_try_read_inline_into / try_read_inode_into */
#define BOTTOMLESS_READ_NEEDS_HYDRATE (-1)

typedef struct BottomlessSession BottomlessSession;

typedef struct BottomlessFileAttr {
    uint64_t inode;
    uint64_t size;
    int64_t atime_ns;
    int64_t mtime_ns;
    int64_t ctime_ns;
    int64_t crtime_ns;
    uint64_t generation;
    uint32_t mode;
    uint32_t nlink;
    uint32_t uid;
    uint32_t gid;
    uint32_t flags;
    uint8_t kind;
    uint8_t _pad[3];
} BottomlessFileAttr;

typedef struct BottomlessSetAttr {
    uint64_t size;
    int64_t atime_ns;
    int64_t mtime_ns;
    int64_t ctime_ns;
    int64_t crtime_ns;
    uint32_t valid_mask;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint32_t flags;
    uint32_t _pad;
} BottomlessSetAttr;

typedef struct BottomlessStatFs {
    uint64_t blocks;
    uint64_t bfree;
    uint64_t bavail;
    uint64_t files;
    uint64_t ffree;
    uint32_t bsize;
    uint32_t namelen;
    uint32_t frsize;
    uint32_t _pad;
} BottomlessStatFs;

typedef struct BottomlessDirEntryHeader {
    uint64_t cookie;
    BottomlessFileAttr attr;
    uint32_t name_len;
    uint32_t entry_stride;
} BottomlessDirEntryHeader;

typedef struct BottomlessDirEntryLiteHeader {
    uint64_t cookie;
    uint64_t inode;
    uint32_t name_len;
    uint32_t entry_stride;
    uint8_t kind;
    uint8_t _pad[7];
} BottomlessDirEntryLiteHeader;

typedef struct BottomlessByteBuf {
    uint8_t *ptr;
    size_t len;
    size_t cap;
} BottomlessByteBuf;

typedef struct BottomlessOpenConfig {
    const char *data_dir;
    const char *volume_name;
    const char *config_path;
    const char *remote_dir_override;
    const char *mountpoint;
    const char *app_group_id;
    const char *app_group_container_dir;
    const char *keychain_access_group;
    const char *bootstrap_socket_path;
    const char *bootstrap_nonce;
    bool read_only;
} BottomlessOpenConfig;

typedef struct BottomlessCacheHooks {
    void *user_data;
    int32_t (*push_all_dirty)(void *user_data);
    int32_t (*invalidate_inodes)(void *user_data, const uint64_t *inodes, size_t count);
    void (*on_lease_fenced)(void *user_data);
} BottomlessCacheHooks;

typedef void (*BottomlessStatusCallback)(void *ctx, int32_t errno_code);
typedef void (*BottomlessSessionCallback)(void *ctx, int32_t errno_code, BottomlessSession *session);
typedef void (*BottomlessReadCallback)(
    void *ctx,
    int32_t errno_code,
    const uint8_t *data,
    size_t len,
    const BottomlessFileAttr *attr
);

/* Buffer lifecycle */
void bottomless_byte_buf_free(BottomlessByteBuf buf);

/* Probe & Session lifecycle */
int32_t bottomless_probe_data_dir(const char *data_dir);
int32_t bottomless_probe_volume_id(const char *data_dir, char *out_buf, size_t out_buf_len);
void bottomless_session_open_async(
    const BottomlessOpenConfig *cfg,
    const BottomlessCacheHooks *hooks,
    void *ctx,
    BottomlessSessionCallback cb
);
void bottomless_session_close_async(
    BottomlessSession *session,
    void *ctx,
    BottomlessStatusCallback cb
);
bool bottomless_session_is_fenced(const BottomlessSession *session);
bool bottomless_session_is_readonly(const BottomlessSession *session);
uint8_t bottomless_session_case_policy(const BottomlessSession *session);
int32_t bottomless_session_trim_memory(const BottomlessSession *session, bool aggressive);
void bottomless_session_synchronize_async(
    const BottomlessSession *session,
    void *ctx,
    BottomlessStatusCallback cb
);

/* VFS operations (return 0 on success, positive POSIX errno on error) */
int32_t bottomless_vfs_statfs(const BottomlessSession *session, BottomlessStatFs *out_statfs);
int32_t bottomless_vfs_lookup(
    const BottomlessSession *session,
    uint64_t parent_inode,
    const uint8_t *name,
    size_t name_len,
    BottomlessFileAttr *out_attr,
    BottomlessByteBuf *out_canonical_name
);
int32_t bottomless_vfs_getattr(
    const BottomlessSession *session,
    uint64_t inode,
    BottomlessFileAttr *out_attr
);
int32_t bottomless_vfs_setattr(
    const BottomlessSession *session,
    uint64_t inode,
    const BottomlessSetAttr *attr,
    BottomlessFileAttr *out_attr
);
int32_t bottomless_vfs_readdir_limited(
    const BottomlessSession *session,
    uint64_t dir_inode,
    uint64_t offset,
    size_t max_entries,
    BottomlessByteBuf *out_packed,
    size_t *out_entry_count,
    uint64_t *out_verifier,
    bool *out_eof
);
int32_t bottomless_vfs_readdirplus(
    const BottomlessSession *session,
    uint64_t dir_inode,
    uint64_t offset,
    BottomlessByteBuf *out_packed,
    size_t *out_entry_count
);
int32_t bottomless_vfs_readdirplus_limited(
    const BottomlessSession *session,
    uint64_t dir_inode,
    uint64_t offset,
    size_t max_entries,
    BottomlessByteBuf *out_packed,
    size_t *out_entry_count,
    uint64_t *out_verifier,
    bool *out_eof
);
int32_t bottomless_vfs_open(
    const BottomlessSession *session,
    uint64_t inode,
    uint32_t open_flags,
    uint64_t *out_fh,
    uint64_t *out_write_generation
);
int32_t bottomless_vfs_release(const BottomlessSession *session, uint64_t fh);
int32_t bottomless_vfs_downgrade_readonly(const BottomlessSession *session, uint64_t fh);
int32_t bottomless_vfs_try_read_inline_into(
    const BottomlessSession *session,
    uint64_t fh,
    uint64_t offset,
    uint8_t *buf,
    size_t buf_len,
    size_t *out_bytes_read,
    BottomlessFileAttr *out_attr
);
int32_t bottomless_vfs_try_read_inode_into(
    const BottomlessSession *session,
    uint64_t inode,
    uint64_t offset,
    uint8_t *buf,
    size_t buf_len,
    size_t *out_bytes_read,
    BottomlessFileAttr *out_attr
);
void bottomless_vfs_read_cold_async(
    const BottomlessSession *session,
    uint64_t fh,
    uint64_t offset,
    uint32_t size,
    void *ctx,
    BottomlessReadCallback cb
);
void bottomless_vfs_read_inode_cold_async(
    const BottomlessSession *session,
    uint64_t inode,
    uint64_t offset,
    uint32_t size,
    void *ctx,
    BottomlessReadCallback cb
);
int32_t bottomless_vfs_write(
    const BottomlessSession *session,
    uint64_t fh,
    uint64_t offset,
    const uint8_t *data,
    size_t data_len,
    bool preserve_mtime,
    uint32_t *out_written,
    BottomlessFileAttr *out_attr
);
int32_t bottomless_vfs_create(
    const BottomlessSession *session,
    uint64_t parent_inode,
    const uint8_t *name,
    size_t name_len,
    uint32_t mode,
    uint32_t uid,
    uint32_t gid,
    BottomlessFileAttr *out_attr,
    BottomlessFileAttr *out_dir_attr
);
int32_t bottomless_vfs_mkdir(
    const BottomlessSession *session,
    uint64_t parent_inode,
    const uint8_t *name,
    size_t name_len,
    uint32_t mode,
    uint32_t uid,
    uint32_t gid,
    BottomlessFileAttr *out_attr,
    BottomlessFileAttr *out_dir_attr
);
int32_t bottomless_vfs_unlink(
    const BottomlessSession *session,
    uint64_t parent_inode,
    const uint8_t *name,
    size_t name_len
);
int32_t bottomless_vfs_rmdir(
    const BottomlessSession *session,
    uint64_t parent_inode,
    const uint8_t *name,
    size_t name_len
);
int32_t bottomless_vfs_rename(
    const BottomlessSession *session,
    uint64_t parent_inode,
    const uint8_t *name,
    size_t name_len,
    uint64_t new_parent_inode,
    const uint8_t *new_name,
    size_t new_name_len,
    bool no_replace
);
int32_t bottomless_vfs_remove_with_attrs(
    const BottomlessSession *session,
    uint64_t parent_inode,
    const uint8_t *name,
    size_t name_len,
    uint64_t item_inode,
    uint8_t item_kind,
    BottomlessFileAttr *out_item_attr,
    BottomlessFileAttr *out_dir_attr
);
int32_t bottomless_vfs_rename_with_attrs(
    const BottomlessSession *session,
    uint64_t parent_inode,
    const uint8_t *name,
    size_t name_len,
    uint64_t new_parent_inode,
    const uint8_t *new_name,
    size_t new_name_len,
    bool no_replace,
    uint64_t renamed_inode,
    uint64_t over_inode,
    uint8_t over_kind,
    BottomlessFileAttr *out_item_attr,
    BottomlessFileAttr *out_src_dir_attr,
    BottomlessFileAttr *out_dst_dir_attr,
    BottomlessFileAttr *out_over_attr
);
int32_t bottomless_vfs_link(
    const BottomlessSession *session,
    uint64_t inode,
    uint64_t new_parent_inode,
    const uint8_t *new_name,
    size_t new_name_len,
    BottomlessFileAttr *out_attr,
    BottomlessFileAttr *out_dir_attr
);
int32_t bottomless_vfs_symlink(
    const BottomlessSession *session,
    uint64_t parent_inode,
    const uint8_t *name,
    size_t name_len,
    const uint8_t *target,
    size_t target_len,
    uint32_t uid,
    uint32_t gid,
    BottomlessFileAttr *out_attr,
    BottomlessFileAttr *out_dir_attr
);
int32_t bottomless_vfs_readlink(
    const BottomlessSession *session,
    uint64_t inode,
    BottomlessByteBuf *out_target,
    BottomlessFileAttr *out_attr
);
int32_t bottomless_vfs_getxattr(
    const BottomlessSession *session,
    uint64_t inode,
    const uint8_t *name,
    size_t name_len,
    BottomlessByteBuf *out_value
);
int32_t bottomless_vfs_setxattr(
    const BottomlessSession *session,
    uint64_t inode,
    const uint8_t *name,
    size_t name_len,
    const uint8_t *value,
    size_t value_len,
    uint32_t flags
);
int32_t bottomless_vfs_listxattr(
    const BottomlessSession *session,
    uint64_t inode,
    BottomlessByteBuf *out_nul_list
);
int32_t bottomless_vfs_removexattr(
    const BottomlessSession *session,
    uint64_t inode,
    const uint8_t *name,
    size_t name_len
);

#ifdef __cplusplus
}
#endif
