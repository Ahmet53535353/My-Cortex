#ifndef CORTEX_OPENAT2_DIRSTACK_C
#define CORTEX_OPENAT2_DIRSTACK_C

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CORTEX_DIRSTACK_INLINE 64

#ifdef CORTEX_HOST_TEST
static size_t g_dirstack_max_open_fds = CORTEX_DIRSTACK_INLINE;
#else
#define g_dirstack_max_open_fds ((size_t)CORTEX_DIRSTACK_INLINE)
#endif

struct openat2_dirstack {
    int fds_inline[CORTEX_DIRSTACK_INLINE];
    char *names_inline[CORTEX_DIRSTACK_INLINE];
    size_t lens_inline[CORTEX_DIRSTACK_INLINE];
    int *fds;
    char **names;
    size_t *lens;
    size_t cap;
    int depth;
    size_t open_count;
};

static void dirstack_init(struct openat2_dirstack *ds, int root_fd) {
    ds->fds = ds->fds_inline;
    ds->names = ds->names_inline;
    ds->lens = ds->lens_inline;
    ds->cap = CORTEX_DIRSTACK_INLINE;
    ds->depth = 0;
    ds->fds[0] = root_fd;
    ds->names[0] = NULL;
    ds->lens[0] = 0;
    ds->open_count = (root_fd >= 0) ? 1 : 0;
}

static int dirstack_cur_fd(const struct openat2_dirstack *ds) {
    return ds->fds[ds->depth];
}

static int dirstack_grow(struct openat2_dirstack *ds) {
    size_t ncap = ds->cap * 2;
    int is_inline = (ds->fds == ds->fds_inline);

    int *nfds = is_inline ? malloc(ncap * sizeof(int)) : realloc(ds->fds, ncap * sizeof(int));
    if (!nfds) return -1;
    if (is_inline) {
        memcpy(nfds, ds->fds_inline, ds->cap * sizeof(int));
    } else {
        ds->fds = nfds;
    }

    char **nnames = is_inline ? malloc(ncap * sizeof(char *)) : realloc(ds->names, ncap * sizeof(char *));
    if (!nnames) {
        if (is_inline) free(nfds);
        return -1;
    }
    if (is_inline) {
        memcpy(nnames, ds->names_inline, ds->cap * sizeof(char *));
    } else {
        ds->names = nnames;
    }

    size_t *nlens = is_inline ? malloc(ncap * sizeof(size_t)) : realloc(ds->lens, ncap * sizeof(size_t));
    if (!nlens) {
        if (is_inline) {
            free(nfds);
            free(nnames);
        }
        return -1;
    }
    if (is_inline) {
        memcpy(nlens, ds->lens_inline, ds->cap * sizeof(size_t));
        ds->fds = nfds;
        ds->names = nnames;
    }
    ds->lens = nlens;
    ds->cap = ncap;
    return 0;
}

static int dirstack_evict_one_middle(struct openat2_dirstack *ds) {
    for (int i = 1; i < ds->depth; i++) {
        if (ds->fds[i] >= 0) {
            close(ds->fds[i]);
            ds->fds[i] = -1;
            ds->open_count--;
            return 1;
        }
    }
    return 0;
}

static int dirstack_evict_middle(struct openat2_dirstack *ds) {
    int evicted = 0;
    while (dirstack_evict_one_middle(ds)) {
        evicted++;
    }
    return evicted;
}

static int dirstack_push(struct openat2_dirstack *ds, const char *comp, size_t clen, int dir_fd) {
    if ((size_t)ds->depth + 1 >= ds->cap && dirstack_grow(ds) != 0) {
        errno = ENOMEM;
        return -1;
    }
    char *copy = malloc(clen + 1);
    if (!copy) {
        errno = ENOMEM;
        return -1;
    }
    memcpy(copy, comp, clen);
    copy[clen] = '\0';

    ds->depth++;
    ds->fds[ds->depth] = dir_fd;
    ds->names[ds->depth] = copy;
    ds->lens[ds->depth] = clen;
    if (dir_fd >= 0) ds->open_count++;

    while (ds->open_count > g_dirstack_max_open_fds) {
        if (!dirstack_evict_one_middle(ds)) break;
    }
    return 0;
}

// Returns 1 if already at root (depth == 0), 0 on successful pop, -1 on error (errno set).
static int dirstack_pop(struct openat2_dirstack *ds) {
    if (ds->depth == 0) return 1;

    if (ds->fds[ds->depth] >= 0) {
        close(ds->fds[ds->depth]);
        ds->fds[ds->depth] = -1;
        ds->open_count--;
    }
    free(ds->names[ds->depth]);
    ds->names[ds->depth] = NULL;
    ds->lens[ds->depth] = 0;
    ds->depth--;

    if (ds->fds[ds->depth] >= 0) return 0;

    // Re-materialize from the nearest still-open ancestor (fds[0] is always open)
    int anc = ds->depth - 1;
    while (anc > 0 && ds->fds[anc] < 0) anc--;

    int parent = ds->fds[anc];
    for (int k = anc + 1; k <= ds->depth; k++) {
        int next_fd = openat(parent, ds->names[k], O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0 && errno == EMFILE && dirstack_evict_middle(ds) > 0) {
            next_fd = openat(parent, ds->names[k], O_PATH | O_NOFOLLOW | O_CLOEXEC);
        }
        if (next_fd < 0) {
            int e = errno;
            if (parent != ds->fds[anc]) close(parent);
            errno = e;
            return -1;
        }
        struct stat st;
        if (fstat(next_fd, &st) != 0) {
            int e = errno;
            close(next_fd);
            if (parent != ds->fds[anc]) close(parent);
            errno = e;
            return -1;
        }
        if (!S_ISDIR(st.st_mode)) {
            close(next_fd);
            if (parent != ds->fds[anc]) close(parent);
            errno = S_ISLNK(st.st_mode) ? ELOOP : ENOTDIR;
            return -1;
        }
        if (parent != ds->fds[anc]) {
            if (ds->open_count < g_dirstack_max_open_fds) {
                ds->fds[k - 1] = parent;
                ds->open_count++;
            } else {
                close(parent);
            }
        }
        parent = next_fd;
    }
    ds->fds[ds->depth] = parent;
    ds->open_count++;
    return 0;
}

static void dirstack_reset_to_root(struct openat2_dirstack *ds) {
    for (int i = ds->depth; i >= 1; i--) {
        if (ds->fds[i] >= 0) {
            close(ds->fds[i]);
            ds->fds[i] = -1;
        }
        free(ds->names[i]);
        ds->names[i] = NULL;
        ds->lens[i] = 0;
    }
    ds->depth = 0;
    ds->open_count = (ds->fds[0] >= 0) ? 1 : 0;
}

static void dirstack_replace_root(struct openat2_dirstack *ds, int new_root_fd) {
    dirstack_reset_to_root(ds);
    if (ds->fds[0] >= 0) close(ds->fds[0]);
    ds->fds[0] = new_root_fd;
    ds->open_count = (new_root_fd >= 0) ? 1 : 0;
}

static void dirstack_destroy(struct openat2_dirstack *ds) {
    for (int i = ds->depth; i >= 0; i--) {
        if (ds->fds[i] >= 0) close(ds->fds[i]);
        if (i >= 1) free(ds->names[i]);
    }
    if (ds->fds != ds->fds_inline) {
        free(ds->fds);
        free(ds->names);
        free(ds->lens);
    }
}

#endif
