#define _GNU_SOURCE
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CORTEX_HOST_TEST 1
#include "../../app/src/main/cpp/hook/openat2_walk.c"

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    assert(d != NULL);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') n++;
    }
    closedir(d);
    return n - 1;
}

static void write_file(const char *path, const char *content) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    size_t len = strlen(content);
    assert(write(fd, content, len) == (ssize_t)len);
    close(fd);
}

static void assert_fd_content(int fd, const char *expected) {
    char buf[64];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    assert(n >= 0);
    buf[n] = '\0';
    assert(strcmp(buf, expected) == 0);
}

static void mkdir_p(const char *base, const char *rel) {
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s/%s", base, rel);
    for (char *p = tmp + strlen(base) + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    mkdir(tmp, 0755);
}

static void rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char child[PATH_MAX];
                snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
                rm_rf(child);
            }
            closedir(d);
        }
        rmdir(path);
    } else {
        unlink(path);
    }
}

static void test_deep_walk_forced_eviction(const char *root) {
    int fds_before = count_open_fds();
    g_dirstack_max_open_fds = 2;

    mkdir_p(root, "d1/d2/d3/d4/d5/d6/d7/d8/d9/d10");
    char fpath[PATH_MAX];
    snprintf(fpath, sizeof(fpath), "%s/d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/leaf.txt", root);
    write_file(fpath, "leaf-ok");

    int rfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    assert(rfd >= 0);

    int fd = cortex_openat2_walk(rfd, "d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/leaf.txt",
                                 O_RDONLY | O_CLOEXEC, 0, CORTEX_RESOLVE_BENEATH);
    assert(fd >= 0);
    assert_fd_content(fd, "leaf-ok");

    close(fd);
    close(rfd);
    assert(count_open_fds() == fds_before);
    printf("[PASS] 1. test_deep_walk_forced_eviction\n");
}

static void test_pop_into_evicted_parent(const char *root) {
    int fds_before = count_open_fds();
    g_dirstack_max_open_fds = 2;

    mkdir_p(root, "a/b/c/d/e/f");
    char fpath[PATH_MAX];
    snprintf(fpath, sizeof(fpath), "%s/a/b/target.txt", root);
    write_file(fpath, "parent-ok");

    int rfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    assert(rfd >= 0);

    int fd = cortex_openat2_walk(rfd, "a/b/c/d/e/f/../../../../target.txt",
                                 O_RDONLY | O_CLOEXEC, 0, CORTEX_RESOLVE_BENEATH);
    assert(fd >= 0);
    assert_fd_content(fd, "parent-ok");

    close(fd);
    close(rfd);
    assert(count_open_fds() == fds_before);
    printf("[PASS] 2. test_pop_into_evicted_parent\n");
}

static void test_symlink_dotdot_and_beneath_escape(const char *root) {
    int fds_before = count_open_fds();
    g_dirstack_max_open_fds = 2;

    mkdir_p(root, "s1/s2/s3/s4/s5");
    char target[PATH_MAX], link_in[PATH_MAX], link_out[PATH_MAX];
    snprintf(target, sizeof(target), "%s/s1/inside.txt", root);
    write_file(target, "inside-ok");

    snprintf(link_in, sizeof(link_in), "%s/s1/s2/s3/s4/s5/go_in", root);
    assert(symlink("../../../../inside.txt", link_in) == 0);

    snprintf(link_out, sizeof(link_out), "%s/s1/s2/s3/s4/s5/go_out", root);
    assert(symlink("../../../../../../etc/hosts", link_out) == 0);

    int rfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    assert(rfd >= 0);

    int fd = cortex_openat2_walk(rfd, "s1/s2/s3/s4/s5/go_in",
                                 O_RDONLY | O_CLOEXEC, 0, CORTEX_RESOLVE_BENEATH);
    assert(fd >= 0);
    assert_fd_content(fd, "inside-ok");
    close(fd);

    errno = 0;
    fd = cortex_openat2_walk(rfd, "s1/s2/s3/s4/s5/go_out",
                             O_RDONLY | O_CLOEXEC, 0, CORTEX_RESOLVE_BENEATH);
    assert(fd == -1 && errno == EXDEV);

    close(rfd);
    assert(count_open_fds() == fds_before);
    printf("[PASS] 3. test_symlink_dotdot_and_beneath_escape\n");
}

static void test_in_root_abs_symlink_resets_stack(const char *root) {
    int fds_before = count_open_fds();
    g_dirstack_max_open_fds = 2;

    mkdir_p(root, "old1/old2/old3");
    mkdir_p(root, "x/y");
    char zpath[PATH_MAX], lpath[PATH_MAX];
    snprintf(zpath, sizeof(zpath), "%s/x/z.txt", root);
    write_file(zpath, "inroot-ok");

    snprintf(lpath, sizeof(lpath), "%s/old1/old2/old3/abs_link", root);
    assert(symlink("/x/y/../z.txt", lpath) == 0);

    int rfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    assert(rfd >= 0);

    int fd = cortex_openat2_walk(rfd, "old1/old2/old3/abs_link",
                                 O_RDONLY | O_CLOEXEC, 0, CORTEX_RESOLVE_IN_ROOT);
    assert(fd >= 0);
    assert_fd_content(fd, "inroot-ok");
    close(fd);

    fd = cortex_openat2_walk(rfd, "/../../../../x/z.txt",
                             O_RDONLY | O_CLOEXEC, 0, CORTEX_RESOLVE_IN_ROOT);
    assert(fd >= 0);
    assert_fd_content(fd, "inroot-ok");
    close(fd);

    close(rfd);
    assert(count_open_fds() == fds_before);
    printf("[PASS] 4. test_in_root_abs_symlink_resets_stack\n");
}

static void test_real_emfile_recovery(const char *root) {
    mkdir_p(root, "r1/r2/r3/r4/r5/r6/r7/r8/r9/r10/r11/r12/r13/r14/r15");
    char fpath[PATH_MAX];
    snprintf(fpath, sizeof(fpath),
             "%s/r1/r2/r3/r4/r5/r6/r7/r8/r9/r10/r11/r12/r13/r14/r15/deep.txt", root);
    write_file(fpath, "emfile-ok");

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        g_dirstack_max_open_fds = 64;

        int rfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (rfd < 0) _exit(10);

        int probe = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (probe < 0) _exit(11);
        close(probe);

        struct rlimit rl;
        if (getrlimit(RLIMIT_NOFILE, &rl) != 0) _exit(12);
        rl.rlim_cur = (rlim_t)(probe + 5);
        if (setrlimit(RLIMIT_NOFILE, &rl) != 0) _exit(13);

        int fd = cortex_openat2_walk(
            rfd, "r1/r2/r3/r4/r5/r6/r7/r8/r9/r10/r11/r12/r13/r14/r15/deep.txt",
            O_RDONLY | O_CLOEXEC, 0, CORTEX_RESOLVE_BENEATH);
        if (fd < 0) _exit(20 + errno);

        char buf[32];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        close(rfd);
        if (n != 9 || memcmp(buf, "emfile-ok", 9) != 0) _exit(14);
        _exit(0);
    }

    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    printf("[PASS] 5. test_real_emfile_recovery\n");
}

static void test_toctou_symlink_swap_rejected(const char *root) {
    int fds_before = count_open_fds();
    g_dirstack_max_open_fds = 2;

    mkdir_p(root, "t_a/t_b/t_c");
    mkdir_p(root, "outside_dir");

    int rfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    assert(rfd >= 0);

    struct openat2_dirstack ds;
    dirstack_init(&ds, rfd);

    int fda = openat(dirstack_cur_fd(&ds), "t_a", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    assert(fda >= 0 && dirstack_push(&ds, "t_a", 3, fda) == 0);

    int fdb = openat(dirstack_cur_fd(&ds), "t_b", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    assert(fdb >= 0 && dirstack_push(&ds, "t_b", 3, fdb) == 0);

    int fdc = openat(dirstack_cur_fd(&ds), "t_c", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    assert(fdc >= 0 && dirstack_push(&ds, "t_c", 3, fdc) == 0);

    dirstack_evict_middle(&ds);

    char orig_b[PATH_MAX], moved_b[PATH_MAX], out_dir[PATH_MAX];
    snprintf(orig_b, sizeof(orig_b), "%s/t_a/t_b", root);
    snprintf(moved_b, sizeof(moved_b), "%s/t_a/t_b_moved", root);
    snprintf(out_dir, sizeof(out_dir), "%s/outside_dir", root);
    assert(rename(orig_b, moved_b) == 0);
    assert(symlink(out_dir, orig_b) == 0);

    errno = 0;
    int rc = dirstack_pop(&ds);
    assert(rc == -1 && (errno == ELOOP || errno == ENOTDIR));

    dirstack_destroy(&ds);
    assert(count_open_fds() == fds_before);
    printf("[PASS] 6. test_toctou_symlink_swap_rejected\n");
}

int main(void) {
    char tmpl[] = "/tmp/cortex_openat2_test_XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);

    test_deep_walk_forced_eviction(root);
    test_pop_into_evicted_parent(root);
    test_symlink_dotdot_and_beneath_escape(root);
    test_in_root_abs_symlink_resets_stack(root);
    test_real_emfile_recovery(root);
    test_toctou_symlink_swap_rejected(root);

    rm_rf(root);
    printf("All 6 openat2_walk tests passed.\n");
    return 0;
}
