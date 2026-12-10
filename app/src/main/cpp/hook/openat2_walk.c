// Part of libcortex-hook.so, included by cortex-hook.c (one translation unit, so the
// parts share their static functions and are built with the same command as before).
//
// openat2() with RESOLVE_* flags where the kernel has no openat2 (Linux before 5.6, the kernel of
// many phones) or Android's seccomp filter refuses it: the path is walked one component at a
// time with openat(O_PATH | O_NOFOLLOW), so that RESOLVE_BENEATH, RESOLVE_IN_ROOT and
// RESOLVE_NO_SYMLINKS hold for every component, as the kernel's would. GNU tar 1.35 extracts every
// file through openat2(RESOLVE_BENEATH) and has no fallback of its own (#84). Also built by
// tests/native (no hooks used: only relative openat() calls, which the hook passes on unchanged).

#define CORTEX_RESOLVE_NO_XDEV 0x01
#define CORTEX_RESOLVE_NO_MAGICLINKS 0x02
#define CORTEX_RESOLVE_NO_SYMLINKS 0x04
#define CORTEX_RESOLVE_BENEATH 0x08
#define CORTEX_RESOLVE_IN_ROOT 0x10
#define CORTEX_RESOLVE_CACHED 0x20
#define CORTEX_RESOLVE_ALL 0x3f
#define CORTEX_WALK_MAX_LINKS 40

#include "openat2_dirstack.c"

static int dirstack_openat(struct openat2_dirstack *ds, int dirfd, const char *path, int flags, mode_t mode) {
    int fd = openat(dirfd, path, flags, mode);
    if (fd < 0 && errno == EMFILE && dirstack_evict_middle(ds) > 0) {
        fd = openat(dirfd, path, flags, mode);
    }
    return fd;
}

// Returns the new descriptor, or -1 with errno set as the kernel's openat2() would set it.
static int cortex_openat2_walk(int dirfd, const char *path, int flags, mode_t mode, uint64_t resolve) {
    if (!path) {
        errno = EFAULT;
        return -1;
    }
    // RESOLVE_NO_XDEV and RESOLVE_NO_MAGICLINKS cannot be checked from user space (mounts that share
    // a device, procfs links): such a request gets ENOSYS, as before the walk existed
    if (resolve & (CORTEX_RESOLVE_NO_XDEV | CORTEX_RESOLVE_NO_MAGICLINKS)) {
        errno = ENOSYS;
        return -1;
    }
    if ((resolve & ~(uint64_t)CORTEX_RESOLVE_ALL) != 0 ||
        ((resolve & CORTEX_RESOLVE_BENEATH) && (resolve & CORTEX_RESOLVE_IN_ROOT))) {
        errno = EINVAL;
        return -1;
    }
    if (resolve & CORTEX_RESOLVE_CACHED) {
        // "only from the cache": the kernel answers EAGAIN when it would have to block, callers retry
        // without the flag
        errno = EAGAIN;
        return -1;
    }
    if (path[0] == '\0') {
        errno = ENOENT;
        return -1;
    }
    const int scoped = (resolve & (CORTEX_RESOLVE_BENEATH | CORTEX_RESOLVE_IN_ROOT)) != 0;

    // The rest of the path still to walk, in one of two buffers (a symlink's target is put in front
    // of what is left of the path, in the other buffer)
    static __thread char bufs[2][PATH_MAX];
    int cur_buf = 0;
    size_t plen = strlen(path);
    if (plen >= PATH_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(bufs[0], path, plen + 1);
    char *p = bufs[0];

    int root_fd = -1;
    if (p[0] == '/') {
        if (resolve & CORTEX_RESOLVE_BENEATH) {
            errno = EXDEV;
            return -1;
        }
        // RESOLVE_IN_ROOT: "/" is dirfd itself; otherwise the real "/"
        root_fd = (resolve & CORTEX_RESOLVE_IN_ROOT)
            ? (dirfd == AT_FDCWD ? openat(AT_FDCWD, ".", O_PATH | O_DIRECTORY | O_CLOEXEC) : fcntl(dirfd, F_DUPFD_CLOEXEC, 0))
            : (int)syscall(SYS_openat, (long)AT_FDCWD, (long)"/", (long)(O_PATH | O_DIRECTORY | O_CLOEXEC), 0L, 0L, 0L);
    } else {
        root_fd = dirfd == AT_FDCWD ? openat(AT_FDCWD, ".", O_PATH | O_DIRECTORY | O_CLOEXEC) : fcntl(dirfd, F_DUPFD_CLOEXEC, 0);
    }
    if (root_fd < 0) return -1;

    struct openat2_dirstack ds;
    dirstack_init(&ds, root_fd);
    const int root_fd_is_scope = scoped;

    int links = 0;
    int result = -1;
    int err = 0;
    for (;;) {
        while (*p == '/') p++;
        if (*p == '\0') {
            // the path ended in a directory ("dir/", ".", "..")
            result = dirstack_openat(&ds, dirstack_cur_fd(&ds), ".", flags, mode);
            if (result < 0) err = errno;
            break;
        }
        char *end = strchr(p, '/');
        size_t clen = end ? (size_t)(end - p) : strlen(p);
        char comp[NAME_MAX + 1];
        if (clen > NAME_MAX) {
            err = ENAMETOOLONG;
            break;
        }
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        char *rest = end ? end : p + clen; // starts with '/' or is ""
        const int trailing_slash = end != NULL;
        const char *after = rest;
        while (*after == '/') after++;
        const int is_last = *after == '\0';

        if (strcmp(comp, ".") == 0) {
            p = rest;
            continue;
        }
        if (strcmp(comp, "..") == 0) {
            int pop_rc = dirstack_pop(&ds);
            if (pop_rc < 0) {
                err = errno;
                break;
            }
            if (pop_rc == 1) {
                if (resolve & CORTEX_RESOLVE_BENEATH) {
                    err = EXDEV;
                    break;
                }
                if (!(resolve & CORTEX_RESOLVE_IN_ROOT)) {
                    // not scoped: the real parent of the starting directory
                    int up = dirstack_openat(&ds, dirstack_cur_fd(&ds), "..", O_PATH | O_DIRECTORY | O_CLOEXEC, 0);
                    if (up < 0) {
                        err = errno;
                        break;
                    }
                    dirstack_replace_root(&ds, up);
                }
                // RESOLVE_IN_ROOT: ".." of the root is the root
            }
            p = rest;
            continue;
        }

        int fd = dirstack_openat(&ds, dirstack_cur_fd(&ds), comp, O_PATH | O_NOFOLLOW | O_CLOEXEC, 0);
        if (fd < 0) {
            if (is_last && !trailing_slash && errno == ENOENT && (flags & O_CREAT)) {
                result = dirstack_openat(&ds, dirstack_cur_fd(&ds), comp, flags | O_NOFOLLOW, mode);
                if (result < 0) err = errno;
            } else if (is_last && trailing_slash && errno == ENOENT && (flags & O_CREAT)) {
                err = EISDIR; // "name/" cannot be created as a file
            } else {
                err = errno;
            }
            break;
        }
        struct stat st;
        if (fstat(fd, &st) != 0) {
            err = errno;
            close(fd);
            break;
        }
        if (S_ISLNK(st.st_mode)) {
            if (is_last && !trailing_slash && (flags & O_NOFOLLOW)) {
                // the link itself (O_PATH) or ELOOP, as the kernel decides
                close(fd);
                result = dirstack_openat(&ds, dirstack_cur_fd(&ds), comp, flags, mode);
                if (result < 0) err = errno;
                break;
            }
            if (is_last && (flags & O_CREAT) && (flags & O_EXCL)) {
                // O_CREAT | O_EXCL never follows the last name: a symlink there, dangling or not, exists
                close(fd);
                err = EEXIST;
                break;
            }
            if ((resolve & CORTEX_RESOLVE_NO_SYMLINKS) || ++links > CORTEX_WALK_MAX_LINKS) {
                close(fd);
                err = ELOOP;
                break;
            }
            char target[PATH_MAX];
            ssize_t tlen = readlinkat(dirstack_cur_fd(&ds), comp, target, sizeof(target) - 1);
            close(fd);
            if (tlen <= 0) {
                err = tlen == 0 ? ENOENT : errno;
                break;
            }
            target[tlen] = '\0';
            if (target[0] == '/') {
                if (resolve & CORTEX_RESOLVE_BENEATH) {
                    err = EXDEV;
                    break;
                }
                // back to the root: dirfd's for RESOLVE_IN_ROOT, else the real "/"
                if (!root_fd_is_scope) {
                    int r = (int)syscall(SYS_openat, (long)AT_FDCWD, (long)"/", (long)(O_PATH | O_DIRECTORY | O_CLOEXEC), 0L, 0L, 0L);
                    if (r < 0 && errno == EMFILE && dirstack_evict_middle(&ds) > 0) {
                        r = (int)syscall(SYS_openat, (long)AT_FDCWD, (long)"/", (long)(O_PATH | O_DIRECTORY | O_CLOEXEC), 0L, 0L, 0L);
                    }
                    if (r < 0) {
                        err = errno;
                        break;
                    }
                    dirstack_replace_root(&ds, r);
                } else {
                    dirstack_reset_to_root(&ds);
                }
            }
            // target + rest, in the other buffer
            size_t rlen = strlen(rest);
            if ((size_t)tlen + rlen >= PATH_MAX) {
                err = ENAMETOOLONG;
                break;
            }
            char *nb = bufs[cur_buf ^ 1];
            memcpy(nb, target, (size_t)tlen);
            memcpy(nb + tlen, rest, rlen + 1);
            cur_buf ^= 1;
            p = nb;
            continue;
        }
        if (is_last && !trailing_slash) {
            close(fd);
            result = dirstack_openat(&ds, dirstack_cur_fd(&ds), comp, flags | O_NOFOLLOW, mode);
            if (result < 0) {
                err = errno;
            } else if (!(flags & O_NOFOLLOW) || (resolve & CORTEX_RESOLVE_NO_SYMLINKS)) {
                // replaced by a symlink since it was looked at: O_PATH opened the link itself, which
                // the caller did not ask for (the kernel would have followed it, or refused it)
                struct stat st2;
                if (fstat(result, &st2) == 0 && S_ISLNK(st2.st_mode)) {
                    close(result);
                    result = -1;
                    err = ELOOP;
                }
            }
            break;
        }
        if (!S_ISDIR(st.st_mode)) {
            close(fd);
            err = ENOTDIR;
            break;
        }
        if (dirstack_push(&ds, comp, clen, fd) != 0) {
            err = errno;
            close(fd);
            break;
        }
        p = rest;
    }
    dirstack_destroy(&ds);
    if (result < 0) errno = err ? err : EIO;
    return result;
}
