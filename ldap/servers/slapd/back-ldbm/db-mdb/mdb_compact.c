/** BEGIN COPYRIGHT BLOCK
 * Copyright (C) 2026 Red Hat, Inc.
 * All rights reserved.
 *
 * License: GPL (version 3 or any later version).
 * See LICENSE for details.
 * END COPYRIGHT BLOCK **/

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
#include "mdb_layer.h"
#include <fcntl.h>
#include <linux/limits.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#define COMPACT_DIR ".compact-db"
#define COMMITTED_DIR ".compact-db.committed"
#define LOCK_FILE "lock.mdb"

static int
remove_if_present(int dir, const char *name)
{
    return unlinkat(dir, name, 0) && errno != ENOENT ? errno : 0;
}

/* Keep the rollback record through a second crash while restoring either
 * half of the data/lock pair. */
static int
restore_name(int home, int work, const char *backup, const char *live)
{
    int rc = remove_if_present(work, live);
    if (rc == 0 && linkat(work, backup, work, live, 0)) {
        return errno == ENOENT ? 0 : errno;
    }
    if (rc == 0 && renameat(work, live, home, live)) {
        rc = errno;
    }
    return rc;
}

static int
rollback_files(int home, int work)
{
    int rc = restore_name(home, work, "original-data", DBMAPFILE);
    if (!rc) {
        rc = restore_name(home, work, "original-lock", LOCK_FILE);
    }
    if (!rc && fsync(home)) {
        rc = errno;
    }
    return rc;
}

static int
finish_switch(int home, const char *dir, PRBool rollback)
{
    int work = openat(home, dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    int rc = 0;
    const char *files[] = {DBMAPFILE, LOCK_FILE, "original-data", "original-lock"};
    if (work < 0) {
        return errno == ENOENT ? 0 : errno;
    }
    if (rollback) {
        rc = rollback_files(home, work);
    }
    for (size_t i = 0; rc == 0 && i < sizeof(files) / sizeof(files[0]); i++) {
        rc = remove_if_present(work, files[i]);
    }
    if (rc == 0 && (fsync(work) || unlinkat(home, dir, AT_REMOVEDIR) || fsync(home))) {
        rc = errno;
    }
    close(work);
    return rc;
}

/* Coordinate the server with offline libback-ldbm users (including dbscan).
 * A writer resolves an interrupted switch before opening either live file. */
int
dbmdb_compact_open_home(dbmdb_ctx_t *ctx, int readonly, bool exclusive)
{
    int fd = open(ctx->home, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int rc = 0;
    struct stat st;
    const char *dirs[] = {COMPACT_DIR, COMMITTED_DIR};
    if (fd < 0) {
        return errno;
    }
    if (flock(fd, (exclusive ? LOCK_EX : LOCK_SH) | LOCK_NB)) {
        rc = errno;
        goto fail;
    }
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        if (fstatat(fd, dirs[i], &st, AT_SYMLINK_NOFOLLOW)) {
            if (errno == ENOENT) {
                continue;
            }
            rc = errno;
        } else if (readonly || (!exclusive && flock(fd, LOCK_EX | LOCK_NB))) {
            rc = EBUSY;
        } else {
            rc = finish_switch(fd, dirs[i], i == 0);
        }
        if (rc) {
            goto fail;
        }
    }
    if (!exclusive && flock(fd, LOCK_SH)) {
        rc = errno;
        goto fail;
    }
    ctx->home_fd = fd;
    return 0;
fail:
    close(fd);
    return rc;
}

/* Linux stores the access ACL separately from the mode bits. With an
 * extended ACL the group bits are the mask, not the owning group's access. */
static int
copy_access_acl(const char *source, int dest)
{
    const char *attr = "system.posix_acl_access";
    void *acl = slapi_ch_malloc(XATTR_SIZE_MAX);
    ssize_t size = getxattr(source, attr, acl, XATTR_SIZE_MAX);
    int rc = 0;

    if (size >= 0) {
        if (fsetxattr(dest, attr, acl, size, 0)) {
            rc = errno;
        }
    } else if (errno == ENODATA || errno == EOPNOTSUPP) {
        /* The staged inode may have inherited an ACL from the directory. */
        if (fremovexattr(dest, attr) && errno != ENODATA && errno != EOPNOTSUPP) {
            rc = errno;
        }
    } else {
        rc = errno;
    }
    slapi_ch_free(&acl);
    return rc;
}

/* Create both inodes before LMDB opens the stage. Its lock file starts
 * empty, so we can set and sync its metadata without touching a live lock. */
static int
stage_file(dbmdb_ctx_t *ctx, int work, const char *name, bool copy_data)
{
    struct stat st;
    if (fstatat(ctx->home_fd, name, &st, AT_SYMLINK_NOFOLLOW)) {
        return errno;
    }
    if (!S_ISREG(st.st_mode)) {
        return EINVAL;
    }
    int fd = openat(work, name, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) {
        return errno;
    }
    int rc = copy_data ? mdb_env_copyfd2(ctx->env, fd, MDB_CP_COMPACT) : 0;
    if (!rc && (fchown(fd, st.st_uid, st.st_gid) || fchmod(fd, st.st_mode & 0777))) {
        rc = errno;
    }
    if (!rc) {
        char *source = slapi_ch_smprintf("%s/%s", ctx->home, name);
        rc = copy_access_acl(source, fd);
        slapi_ch_free_string(&source);
    }
    if (!rc && fsync(fd)) {
        rc = errno;
    }
    if (close(fd) && rc == 0) {
        rc = errno;
    }
    return rc;
}

static int
open_copy(dbmdb_ctx_t *ctx, const char *dir, PRBool staged, size_t snapshot, MDB_env **copy)
{
    unsigned flags;
    int rc = mdb_env_get_flags(ctx->env, &flags);
    if (!rc) {
        rc = dbmdb_open_env(ctx, dir, flags, 0600, copy);
    }
    if (!rc) {
        rc = dbmdb_compact_bind_dbis(ctx, *copy, snapshot, staged);
    }
    if (!rc) {
        rc = mdb_env_sync(*copy, 1);
    }
    return rc;
}

static int
switch_files(int home, int work, int *switched)
{
    if (linkat(home, DBMAPFILE, work, "original-data", 0) ||
        linkat(home, LOCK_FILE, work, "original-lock", 0) ||
        fsync(work) || fsync(home) ||
        renameat(work, DBMAPFILE, home, DBMAPFILE)) {
        return errno;
    }
    *switched = 1;
    if (renameat(work, LOCK_FILE, home, LOCK_FILE) ||
        fsync(work) || fsync(home)) {
        return errno;
    }
    return 0;
}

/* Claim the interval between transactions. Never hold the admission lock
 * waiting for a reader: a cold VLV search joins a cache-writing worker
 * while its original read transaction is still active. */
static int
lock_idle_environment(dbmdb_ctx_t *ctx)
{
    for (int i = 0; i < 100; i++) {
        pthread_mutex_lock(&dbmdb_txn_lock);
        if (ctx->raw_env_exported) {
            pthread_mutex_unlock(&dbmdb_txn_lock);
            slapi_log_err(SLAPI_LOG_WARNING, "dbmdb_compact",
                          "Cannot replace an MDB environment exported to a plugin.\n");
            return LDAP_UNWILLING_TO_PERFORM;
        }
        if (!ctx->perf_rotxn.nbactive && !ctx->perf_rotxn.nbwaiting &&
            !ctx->perf_rwtxn.nbactive && !ctx->perf_rwtxn.nbwaiting) {
            return 0; /* Hold through the final transaction ID check and reopen. */
        }
        pthread_mutex_unlock(&dbmdb_txn_lock);
        DS_Sleep(PR_MillisecondsToInterval(10));
    }
    return EBUSY;
}

/* Hold transaction admission from the snapshot check until the new handle
 * is published or the old file pair has been restored. */
static int
install_copy(dbmdb_ctx_t *ctx, int work, size_t snapshot, bool *committed)
{
    MDB_env *copy = NULL;
    MDB_envinfo current;
    int home = ctx->home_fd;
    int switched = 0;
    int rc = lock_idle_environment(ctx);
    if (rc) {
        return rc;
    }
    rc = mdb_env_info(ctx->env, &current);
    if (!rc && current.me_last_txnid != snapshot) {
        rc = EBUSY;
    }
    if (!rc) {
        rc = switch_files(home, work, &switched);
    }
    if (!rc) {
        rc = open_copy(ctx, ctx->home, PR_FALSE, snapshot, &copy);
    }
    if (!rc && renameat(home, COMPACT_DIR, home, COMMITTED_DIR)) {
        rc = errno;
    }
    if (!rc) {
        MDB_env *old = ctx->env;
        *committed = true;
        if (fsync(home)) {
            rc = errno;
            ctx->compact_failed = true; /* The durable journal name is uncertain. */
        }
        ctx->env = copy;
        mdb_env_close(old);
    } else {
        if (copy) {
            mdb_env_close(copy);
        }
        if (switched) {
            int recovery = rollback_files(home, work);
            if (recovery) {
                slapi_log_err(SLAPI_LOG_CRIT, "dbmdb_compact",
                              "Could not restore the original database: %s\n", strerror(recovery));
                rc = recovery;
                ctx->compact_failed = true;
            }
        }
    }
    if (ctx->compact_failed) {
        g_set_shutdown(SLAPI_SHUTDOWN_EXIT);
    }
    pthread_mutex_unlock(&dbmdb_txn_lock);
    return rc;
}

static int
compact_environment(dbmdb_ctx_t *ctx)
{
    MDB_env *copy = NULL;
    MDB_envinfo before;
    int home = ctx->home_fd;
    int work;
    bool committed = false;
    const char *step = "reserve the database directory";
    int rc;

    if (flock(home, LOCK_EX | LOCK_NB)) {
        rc = errno;
        goto done;
    }
    step = "prepare the staging directory";
    rc = finish_switch(home, COMMITTED_DIR, PR_FALSE);
    if (rc) {
        goto done;
    }
    if (mkdirat(home, COMPACT_DIR, 0700)) {
        rc = errno;
        goto done;
    }
    work = openat(home, COMPACT_DIR, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (work < 0) {
        rc = errno;
    } else {
        step = "sync and copy the source database";
        rc = mdb_env_sync(ctx->env, 1);
        if (!rc) {
            rc = mdb_env_info(ctx->env, &before);
        }
        if (!rc) {
            rc = stage_file(ctx, work, DBMAPFILE, true);
        }
        if (!rc) {
            rc = stage_file(ctx, work, LOCK_FILE, false);
        }
        if (!rc) {
            char *dir = slapi_ch_smprintf("%s/%s", ctx->home, COMPACT_DIR);
            step = "verify the staged databases";
            rc = open_copy(ctx, dir, PR_TRUE, before.me_last_txnid, &copy);
            slapi_ch_free_string(&dir);
            if (copy) {
                mdb_env_close(copy);
            }
        }
        if (!rc) {
            step = "install and reopen the compact database";
            rc = install_copy(ctx, work, before.me_last_txnid, &committed);
        }
        close(work);
    }
    if (!ctx->compact_failed) {
        /* Readers can use the live handle while the old inode is reclaimed. */
        int cleanup = finish_switch(home, committed ? COMMITTED_DIR : COMPACT_DIR, PR_FALSE);
        if (cleanup) {
            step = "clean up the staging directory";
            rc = cleanup;
        }
    }
done:
    if (flock(home, LOCK_SH) && !rc) {
        step = "release the exclusive directory lock";
        rc = errno;
    }
    if (rc) {
        slapi_log_err(SLAPI_LOG_ERR, "dbmdb_compact",
                      "Failed to %s for %s (%d).\n", step, ctx->home, rc);
    }
    return rc;
}

/* The maintenance reservation pins both the configuration and its live
 * replicas. A configured replica must be able to checkpoint before any
 * database is closed or replaced. */
static int
checkpoint_replicas(struct ldbminfo *li)
{
    Slapi_PBlock *pb = slapi_pblock_new();
    Slapi_Entry **replicas = NULL;
    char *attrs[] = {"nsDS5ReplicaRoot", NULL};
    void **api = NULL;
    int rc = LDAP_OPERATIONS_ERROR;

    slapi_search_internal_set_pb(pb, slapi_get_mapping_tree_config_root(), LDAP_SCOPE_SUBTREE,
                                 "(objectclass=nsDS5Replica)", attrs, 0, NULL, NULL,
                                 li->li_identity, 0);
    if (slapi_search_internal_pb(pb) ||
        slapi_pblock_get(pb, SLAPI_PLUGIN_INTOP_RESULT, &rc) ||
        slapi_pblock_get(pb, SLAPI_PLUGIN_INTOP_SEARCH_ENTRIES, &replicas)) {
        rc = LDAP_OPERATIONS_ERROR;
    } else if (rc == LDAP_SUCCESS && replicas && replicas[0]) {
        if (slapi_apib_get_interface(MDB_COMPACT_REPL_API_GUID, &api) || !api) {
            rc = LDAP_UNAVAILABLE;
        } else {
            mdb_compact_repl_checkpoint_fn checkpoint = (mdb_compact_repl_checkpoint_fn)api[1];
            for (size_t i = 0; replicas[i] && rc == LDAP_SUCCESS; i++) {
                rc = checkpoint(slapi_entry_attr_get_ref(replicas[i], attrs[0]));
            }
        }
    }
    slapi_free_search_results_internal(pb);
    slapi_pblock_destroy(pb);
    return rc;
}

int
dbmdb_public_dblayer_compact(Slapi_Backend *be, PRBool just_changelog __attribute__((unused)))
{
    struct ldbminfo *li = be->be_database->plg_private;
    int rc = ldbm_reserve_instances(li, NULL);
    if (rc) {
        return rc;
    }
    dbmdb_ctx_t *ctx = MDB_CONFIG(li);
    rc = checkpoint_replicas(li);
    if (rc == 0) {
        slapi_log_err(SLAPI_LOG_NOTICE, "dbmdb_compact", "Compacting databases ...\n");
        rc = compact_environment(ctx);
        if (rc == EBUSY || rc == EWOULDBLOCK) {
            rc = LDAP_BUSY;
        }
    }
    if (!ctx->compact_failed) {
        ldbm_release_instances(li, NULL);
    }
    if (rc) {
        slapi_log_err(SLAPI_LOG_ERR, "dbmdb_compact", "Compaction failed (%d).\n", rc);
    }
    return rc;
}
