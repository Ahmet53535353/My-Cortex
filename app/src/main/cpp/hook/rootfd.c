// Part of libcortex-hook.so, included by cortex-hook.c (one translation unit).
//
// O_PATH rootfs anchor (g_root_fd): eliminates redundant kernel VFS traversal and SELinux checks
// across the Android host prefix (/data/user/0/<pkg>/files/cortex) on hot filesystem calls.
//
// Layer A: pure string predicates (no syscalls, testable under CORTEX_HOST_TEST).
// Layer B: O_PATH descriptor lifecycle, high-FD placement, and close/dup2/close_range shielding.

#define CORTEX_HAS_ROOTFD 1

#include <sys/resource.h>

#ifndef O_PATH
#define O_PATH 010000000
#endif

// ---- Layer A: pure decision helpers -------------------------------------------------------------

// Returns the relative path inside the rootfs for an absolute Ubuntu path that can safely bypass
// the Android host prefix via g_root_fd, or NULL to fall back to rewrite_path().
static inline const char *rootfd_rel_path(const char *path) {
    if (!path || path[0] != '/' || g_cortex_root_len == 0) return NULL;

    for (;;) {
        if (path[0] == '/' && path[1] == '/') {
            path++;
            continue;
        }
        if (path[0] == '/' && path[1] == '.' && (path[2] == '/' || path[2] == '\0')) {
            if (path[2] == '/') {
                path += 2;
                continue;
            }
            return ".";
        }
        break;
    }

    if (path[1] == '\0') return ".";
    if (path[1] == 'd' && cortex_has_prefix(path, "/dev", 4) && (path[4] == '/' || path[4] == '\0')) return NULL;
    if (is_android_host_path(path)) return NULL;
    if (rootfs_prefix_len(path) > 0) return NULL;
    return path + 1;
}

// Whether a rootfd-relative path lies under /home (matches is_in_cortex_home).
static inline int rootfd_rel_is_home(const char *rel) {
    if (!rel) return 0;
    return cortex_has_prefix(rel, "home", 4) && (rel[4] == '/' || rel[4] == '\0');
}

// ---- Layer B: O_PATH descriptor lifecycle and FD shielding --------------------------------------

static int g_root_fd = -1;

static inline int rootfd_get(void) {
    return __atomic_load_n(&g_root_fd, __ATOMIC_ACQUIRE);
}

static inline int rootfd_is(int fd) {
    if (fd < 0) return 0;
    return fd == __atomic_load_n(&g_root_fd, __ATOMIC_RELAXED);
}

#ifndef CORTEX_HOST_TEST

static char *cortex_libc_getenv(const char *name);
static int g_root_fd_inited = 0;

static int rootfd_dup_cloexec_at(int fd, int min_fd) {
#ifdef SYS_fcntl
    return (int)syscall(SYS_fcntl, fd, F_DUPFD_CLOEXEC, min_fd);
#else
    static int (*orig_fcntl)(int, int, ...) = NULL;
    if (!orig_fcntl) orig_fcntl = (int (*)(int, int, ...))dlsym(RTLD_NEXT, "fcntl");
    return orig_fcntl ? orig_fcntl(fd, F_DUPFD_CLOEXEC, min_fd) : -1;
#endif
}

static int rootfd_soft_nofile_cap(void) {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0 || rl.rlim_cur == RLIM_INFINITY) return 1024;
    if (rl.rlim_cur > 1024) return 1024;
    return (int)rl.rlim_cur;
}

// Opens g_cortex_root as an O_PATH|O_DIRECTORY|O_CLOEXEC anchor and moves it to a high FD slot
// away from low sequential FDs and bash's FD 255. Fails silently to -1 (classic rewrite_path).
static void rootfd_init(void) {
    if (__atomic_exchange_n(&g_root_fd_inited, 1, __ATOMIC_ACQ_REL) != 0) return;
    if (g_cortex_root_len == 0) return;

    const char *disable = cortex_libc_getenv("CORTEX_NO_ROOTFD");
    if (disable && disable[0] != '\0' && disable[0] != '0') return;

    int cap = rootfd_soft_nofile_cap();
    if (cap < 64) return; // tight ulimit -n: do not reserve an FD

    int saved_errno = errno;
    int raw = (int)syscall(SYS_openat, AT_FDCWD, g_cortex_root, O_PATH | O_DIRECTORY | O_CLOEXEC, 0);
    if (raw < 0) {
        errno = saved_errno;
        return;
    }

    int target = cap - 5; // 1019 when cap == 1024
    int moved = rootfd_dup_cloexec_at(raw, target);
    if (moved < 0 && cap >= 128) {
        moved = rootfd_dup_cloexec_at(raw, cap / 2);
    }
    syscall(SYS_close, raw);

    if (moved >= 0) {
        __atomic_store_n(&g_root_fd, moved, __ATOMIC_RELEASE);
    }
    errno = saved_errno;
}

// Called before orig_dup2/orig_dup3 when oldfd != newfd. If newfd collides with g_root_fd,
// relocates g_root_fd to another high slot (or disables it) and returns the old FD so the
// caller can clean up if orig_dup2/orig_dup3 fails. Returns -1 when there is no collision.
static int rootfd_relocate_if(int target_fd) {
    if (target_fd < 0) return -1;
    int rfd = __atomic_load_n(&g_root_fd, __ATOMIC_RELAXED);
    if (rfd < 0 || rfd != target_fd) return -1;

    int saved_errno = errno;
    int cap = rootfd_soft_nofile_cap();
    int new_rfd = -1;
    int candidates[3] = { target_fd - 1, target_fd + 1, cap / 2 };
    for (int i = 0; i < 3; i++) {
        int c = candidates[i];
        if (c < 64 || c == target_fd || c >= cap) continue;
        int d = rootfd_dup_cloexec_at(rfd, c);
        if (d >= 0 && d != target_fd) {
            new_rfd = d;
            break;
        }
        if (d >= 0) syscall(SYS_close, d);
    }
    __atomic_store_n(&g_root_fd, new_rfd, __ATOMIC_RELEASE);
    errno = saved_errno;
    return rfd;
}

// Called if orig_dup2/orig_dup3 failed after rootfd_relocate_if() returned old_rfd >= 0.
static void rootfd_dup_failed(int old_rfd) {
    if (old_rfd < 0) return;
    int saved_errno = errno;
    if (__atomic_load_n(&g_root_fd, __ATOMIC_RELAXED) < 0) {
        __atomic_store_n(&g_root_fd, old_rfd, __ATOMIC_RELEASE);
    } else {
        syscall(SYS_close, old_rfd);
    }
    errno = saved_errno;
}

#endif /* !CORTEX_HOST_TEST */
