#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <libproc.h>
#endif

#define ET_HTM_POLL_IN 1
#define ET_HTM_POLL_OUT 2
#define ET_HTM_POLL_HUP 4
#define ET_HTM_POLL_ERR 8
#define ET_HTM_POLL_NVAL 16

static int copy_cstr(const uint8_t *src, size_t len, char *dst, size_t dst_cap) {
    if (len + 1 > dst_cap) {
        return -ENAMETOOLONG;
    }
    if (len > 0) {
        if (memchr(src, 0, len) != NULL) {
            return -EINVAL;
        }
        memcpy(dst, src, len);
    }
    dst[len] = '\0';
    return 0;
}

static void set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
}

int64_t et_htm_unix_secs(void) {
    return (int64_t)time(NULL);
}

int64_t et_htm_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000L);
}

void et_htm_sleep_ms(uint32_t ms) {
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000U);
    req.tv_nsec = (long)(ms % 1000U) * 1000000L;
    while (nanosleep(&req, &req) != 0 && errno == EINTR) {
    }
}

uint32_t et_htm_geteuid(void) {
    return (uint32_t)geteuid();
}

int32_t et_htm_getpid(void) {
    return (int32_t)getpid();
}

int32_t et_htm_getenv(
    const uint8_t *name,
    size_t name_len,
    uint8_t *out,
    size_t cap,
    size_t *out_len
) {
    char key[256];
    int rc = copy_cstr(name, name_len, key, sizeof(key));
    if (rc < 0) {
        return rc;
    }
    const char *val = getenv(key);
    if (val == NULL) {
        *out_len = 0;
        return 0;
    }
    size_t n = strlen(val);
    if (n > cap) {
        *out_len = n;
        return -ERANGE;
    }
    if (n > 0) {
        memcpy(out, val, n);
    }
    *out_len = n;
    return 1;
}

int32_t et_htm_getcwd(uint8_t *out, size_t cap, size_t *out_len) {
    char buf[4096];
    if (getcwd(buf, sizeof(buf)) == NULL) {
        return -errno;
    }
    size_t n = strlen(buf);
    if (n > cap) {
        *out_len = n;
        return -ERANGE;
    }
    if (n > 0) {
        memcpy(out, buf, n);
    }
    *out_len = n;
    return 0;
}

int32_t et_htm_close(int32_t fd) {
    if (fd < 0) {
        return 0;
    }
    if (close(fd) != 0) {
        return -errno;
    }
    return 0;
}

int32_t et_htm_get_fl(int32_t fd) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) {
        return -errno;
    }
    return flags;
}

int32_t et_htm_set_fl(int32_t fd, int32_t flags) {
    if (fcntl(fd, F_SETFL, flags) < 0) {
        return -errno;
    }
    return 0;
}

int32_t et_htm_set_nonblock(int32_t fd, int32_t nonblock) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) {
        return -errno;
    }
    int prev = (flags & O_NONBLOCK) != 0 ? 1 : 0;
    int next = nonblock != 0 ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
    if (next != flags && fcntl(fd, F_SETFL, next) < 0) {
        return -errno;
    }
    return prev;
}

int32_t et_htm_isatty(int32_t fd) {
    if (fd < 0) {
        return 0;
    }
    return isatty(fd) ? 1 : 0;
}

int32_t et_htm_fd_is_readable(int32_t fd) {
    if (fd < 0) {
        return 0;
    }
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) {
        return 0;
    }
    return (flags & O_ACCMODE) != O_WRONLY ? 1 : 0;
}

int32_t et_htm_tcflush_input(int32_t fd) {
    if (fd >= 0 && isatty(fd)) {
        (void)tcflush(fd, TCIFLUSH);
    }
    return 0;
}

int32_t et_htm_is_wouldblock(int64_t rc) {
    return (rc == -EAGAIN || rc == -EWOULDBLOCK) ? 1 : 0;
}

int32_t et_htm_is_eio(int64_t rc) {
    return (rc == -EIO) ? 1 : 0;
}

int32_t et_htm_is_broken_pipe(int64_t rc) {
    return (rc == -EPIPE || rc == -ECONNRESET) ? 1 : 0;
}

int32_t et_htm_is_addr_in_use(int32_t rc) {
    return (rc == -EADDRINUSE) ? 1 : 0;
}

int64_t et_htm_read(int32_t fd, uint8_t *buf, size_t cap) {
    for (;;) {
        ssize_t n = read(fd, buf, cap);
        if (n >= 0) {
            return (int64_t)n;
        }
        if (errno == EINTR) {
            continue;
        }
        return -(int64_t)errno;
    }
}

int64_t et_htm_write(int32_t fd, const uint8_t *buf, size_t len) {
    for (;;) {
        ssize_t n = write(fd, buf, len);
        if (n >= 0) {
            return (int64_t)n;
        }
        if (errno == EINTR) {
            continue;
        }
        return -(int64_t)errno;
    }
}

int32_t et_htm_shutdown_write(int32_t fd) {
    if (shutdown(fd, SHUT_WR) != 0) {
        return -errno;
    }
    return 0;
}

static short to_native_events(int16_t mask) {
    short ev = 0;
    if ((mask & ET_HTM_POLL_IN) != 0) {
        ev |= POLLIN;
    }
    if ((mask & ET_HTM_POLL_OUT) != 0) {
        ev |= POLLOUT;
    }
    return ev;
}

static int16_t from_native_revents(short rev) {
    int16_t mask = 0;
    if ((rev & POLLIN) != 0) {
        mask |= ET_HTM_POLL_IN;
    }
    if ((rev & POLLOUT) != 0) {
        mask |= ET_HTM_POLL_OUT;
    }
    if ((rev & POLLHUP) != 0) {
        mask |= ET_HTM_POLL_HUP;
    }
    if ((rev & POLLERR) != 0) {
        mask |= ET_HTM_POLL_ERR;
    }
    if ((rev & POLLNVAL) != 0) {
        mask |= ET_HTM_POLL_NVAL;
    }
    return mask;
}

int32_t et_htm_poll_nval_probe(int32_t fd) {
    if (fd < 0) {
        return 1;
    }
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    for (;;) {
        int rc = poll(&pfd, 1, 0);
        if (rc >= 0) {
            return (pfd.revents & POLLNVAL) != 0 ? 1 : 0;
        }
        if (errno == EINTR) {
            continue;
        }
        return -errno;
    }
}

int32_t et_htm_poll_readable(int32_t fd, int32_t timeout_ms) {
    if (fd < 0) {
        return 2;
    }
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    for (;;) {
        int rc = poll(&pfd, 1, timeout_ms);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (rc == 0) {
            return 0;
        }
        if ((pfd.revents & POLLNVAL) != 0) {
            return 2;
        }
        return (pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0 ? 1 : 0;
    }
}

int32_t et_htm_poll_many(
    const int32_t *fds,
    const int16_t *evs,
    int16_t *revs,
    size_t count,
    int32_t timeout_ms
) {
    if (count == 0) {
        if (timeout_ms > 0) {
            et_htm_sleep_ms((uint32_t)timeout_ms);
        }
        return 0;
    }
    struct pollfd stack_pfds[64];
    struct pollfd *pfds = stack_pfds;
    if (count > 64) {
        pfds = (struct pollfd *)malloc(count * sizeof(struct pollfd));
        if (pfds == NULL) {
            return -ENOMEM;
        }
    }
    for (size_t i = 0; i < count; i++) {
        if (fds[i] < 0 || evs[i] == 0) {
            pfds[i].fd = -1;
            pfds[i].events = 0;
        } else {
            pfds[i].fd = fds[i];
            pfds[i].events = to_native_events(evs[i]);
        }
        pfds[i].revents = 0;
    }
    int rc;
    for (;;) {
        rc = poll(pfds, (nfds_t)count, timeout_ms);
        if (rc >= 0 || errno != EINTR) {
            break;
        }
    }
    int err = errno;
    if (rc >= 0) {
        for (size_t i = 0; i < count; i++) {
            revs[i] = from_native_revents(pfds[i].revents);
        }
    }
    if (pfds != stack_pfds) {
        free(pfds);
    }
    return rc >= 0 ? rc : -err;
}

static int verify_private_dir(const char *dir) {
    struct stat st;
    if (lstat(dir, &st) != 0) {
        return -errno;
    }
    if (!S_ISDIR(st.st_mode)) {
        return -ENOTDIR;
    }
    if (st.st_uid != geteuid()) {
        return -EPERM;
    }
    if ((st.st_mode & 0777) != 0700) {
        return -EACCES;
    }
    return 0;
}

static int ensure_parent_dirs(const char *path) {
    char tmp[1024];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof(tmp)) {
        return -ENAMETOOLONG;
    }
    memcpy(tmp, path, n + 1);
    for (size_t i = 1; i < n; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return -errno;
            }
            tmp[i] = '/';
        }
    }
    return 0;
}

static int verify_or_create_private_dir(const char *dir) {
    struct stat st;
    if (lstat(dir, &st) != 0) {
        if (errno != ENOENT) {
            return -errno;
        }
        int prc = ensure_parent_dirs(dir);
        if (prc < 0) {
            return prc;
        }
        if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
            return -errno;
        }
        if (chmod(dir, 0700) != 0) {
            return -errno;
        }
    }
    return verify_private_dir(dir);
}

static int split_parent_dir(const char *path, char *parent, size_t cap) {
    const char *slash = strrchr(path, '/');
    if (slash == NULL) {
        if (cap < 2) {
            return -ENAMETOOLONG;
        }
        parent[0] = '.';
        parent[1] = '\0';
        return 0;
    }
    size_t len = (size_t)(slash - path);
    if (len == 0) {
        len = 1;
    }
    if (len + 1 > cap) {
        return -ENAMETOOLONG;
    }
    memcpy(parent, path, len);
    parent[len] = '\0';
    return 0;
}

static int verify_peer_euid(int fd) {
#if defined(__APPLE__)
    uid_t peer_uid = (uid_t)-1;
    gid_t peer_gid = (gid_t)-1;
    if (getpeereid(fd, &peer_uid, &peer_gid) != 0) {
        return -errno;
    }
    return peer_uid == geteuid() ? 0 : -EACCES;
#elif defined(SO_PEERCRED)
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
        return -errno;
    }
    return cred.uid == geteuid() ? 0 : -EACCES;
#else
    (void)fd;
    return 0;
#endif
}

static int fill_sockaddr_un(const char *path, struct sockaddr_un *addr) {
    memset(addr, 0, sizeof(*addr));
    addr->sun_family = AF_UNIX;
    size_t len = strlen(path);
    if (len >= sizeof(addr->sun_path)) {
        return -ENAMETOOLONG;
    }
    memcpy(addr->sun_path, path, len + 1);
    return 0;
}

int32_t et_htm_unix_bind(const uint8_t *path_bytes, size_t path_len) {
    char path[512];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    char parent[512];
    rc = split_parent_dir(path, parent, sizeof(parent));
    if (rc < 0) {
        return rc;
    }
    rc = verify_or_create_private_dir(parent);
    if (rc < 0) {
        return rc;
    }

    struct sockaddr_un addr;
    rc = fill_sockaddr_un(path, &addr);
    if (rc < 0) {
        return rc;
    }

    struct stat st;
    if (lstat(path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) {
            return -EEXIST;
        }
        int probe = socket(AF_UNIX, SOCK_STREAM, 0);
        if (probe >= 0) {
            if (connect(probe, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
                close(probe);
                return -EADDRINUSE;
            }
            int cerr = errno;
            close(probe);
            if (cerr == EISCONN || cerr == EAGAIN) {
                return -EADDRINUSE;
            }
        }
        if (unlink(path) != 0 && errno != ENOENT) {
            return -errno;
        }
    } else if (errno != ENOENT) {
        return -errno;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -errno;
    }
    set_cloexec(fd);

    mode_t old_mask = umask(0177);
    int brc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    int berr = errno;
    umask(old_mask);
    if (brc != 0) {
        close(fd);
        return -berr;
    }
    if (chmod(path, 0600) != 0) {
        int cerr = errno;
        close(fd);
        (void)unlink(path);
        return -cerr;
    }
    if (listen(fd, 16) != 0) {
        int lerr = errno;
        close(fd);
        (void)unlink(path);
        return -lerr;
    }
    (void)et_htm_set_nonblock(fd, 1);
    return fd;
}

int32_t et_htm_unix_accept(int32_t listen_fd) {
    for (;;) {
        int fd = accept(listen_fd, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        set_cloexec(fd);
        int auth = verify_peer_euid(fd);
        if (auth < 0) {
            close(fd);
            return auth;
        }
        return fd;
    }
}

int32_t et_htm_unix_connect(const uint8_t *path_bytes, size_t path_len) {
    char path[512];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    char parent[512];
    rc = split_parent_dir(path, parent, sizeof(parent));
    if (rc < 0) {
        return rc;
    }
    rc = verify_private_dir(parent);
    if (rc < 0) {
        return rc;
    }

    struct stat st;
    if (lstat(path, &st) != 0) {
        return -errno;
    }
    if (!S_ISSOCK(st.st_mode)) {
        return -ENOTSOCK;
    }
    if (st.st_uid != geteuid()) {
        return -EPERM;
    }
    if ((st.st_mode & 0777) != 0600) {
        return -EACCES;
    }

    struct sockaddr_un addr;
    rc = fill_sockaddr_un(path, &addr);
    if (rc < 0) {
        return rc;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -errno;
    }
    set_cloexec(fd);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int cerr = errno;
        close(fd);
        return -cerr;
    }
    int auth = verify_peer_euid(fd);
    if (auth < 0) {
        close(fd);
        return auth;
    }
    return fd;
}

int32_t et_htm_socketpair(int32_t *out_a, int32_t *out_b) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        return -errno;
    }
    set_cloexec(sv[0]);
    set_cloexec(sv[1]);
    *out_a = sv[0];
    *out_b = sv[1];
    return 0;
}

int32_t et_htm_pipe(int32_t *out_r, int32_t *out_w) {
    int fds[2];
    if (pipe(fds) != 0) {
        return -errno;
    }
    set_cloexec(fds[0]);
    set_cloexec(fds[1]);
    *out_r = fds[0];
    *out_w = fds[1];
    return 0;
}

int32_t et_htm_unlink(const uint8_t *path_bytes, size_t path_len) {
    char path[512];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    if (unlink(path) != 0 && errno != ENOENT) {
        return -errno;
    }
    return 0;
}

int32_t et_htm_rmdir(const uint8_t *path_bytes, size_t path_len) {
    char path[512];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    if (rmdir(path) != 0 && errno != ENOENT) {
        return -errno;
    }
    return 0;
}

int32_t et_htm_mkdir_mode(const uint8_t *path_bytes, size_t path_len, uint32_t mode) {
    char path[512];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    if (mkdir(path, (mode_t)mode) != 0 && errno != EEXIST) {
        return -errno;
    }
    if (chmod(path, (mode_t)mode) != 0) {
        return -errno;
    }
    return 0;
}

int32_t et_htm_chmod(const uint8_t *path_bytes, size_t path_len, uint32_t mode) {
    char path[512];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    if (chmod(path, (mode_t)mode) != 0) {
        return -errno;
    }
    return 0;
}

int32_t et_htm_symlink(
    const uint8_t *target_bytes,
    size_t target_len,
    const uint8_t *link_bytes,
    size_t link_len
) {
    char target[512];
    char linkp[512];
    int rc = copy_cstr(target_bytes, target_len, target, sizeof(target));
    if (rc < 0) {
        return rc;
    }
    rc = copy_cstr(link_bytes, link_len, linkp, sizeof(linkp));
    if (rc < 0) {
        return rc;
    }
    if (symlink(target, linkp) != 0) {
        return -errno;
    }
    return 0;
}

int32_t et_htm_touch_file(const uint8_t *path_bytes, size_t path_len, uint32_t mode) {
    char path[512];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, (mode_t)mode);
    if (fd < 0) {
        return -errno;
    }
    close(fd);
    return 0;
}

int32_t et_htm_mkdtemp(
    const uint8_t *prefix_bytes,
    size_t prefix_len,
    uint8_t *out,
    size_t cap,
    size_t *out_len
) {
    char tmpl[512];
    if (prefix_len + 7 >= sizeof(tmpl)) {
        return -ENAMETOOLONG;
    }
    int rc = copy_cstr(prefix_bytes, prefix_len, tmpl, sizeof(tmpl) - 6);
    if (rc < 0) {
        return rc;
    }
    memcpy(tmpl + prefix_len, "XXXXXX", 7);
    if (mkdtemp(tmpl) == NULL) {
        return -errno;
    }
    (void)chmod(tmpl, 0700);
    size_t n = strlen(tmpl);
    if (n > cap) {
        *out_len = n;
        return -ERANGE;
    }
    memcpy(out, tmpl, n);
    *out_len = n;
    return 0;
}

int32_t et_htm_spawn_pty(
    const uint8_t *shell_bytes,
    size_t shell_len,
    const uint8_t *cwd_bytes,
    size_t cwd_len,
    const uint8_t *htm_ver_bytes,
    size_t htm_ver_len,
    uint16_t cols,
    uint16_t rows,
    int32_t *out_master_fd,
    int32_t *out_pid
) {
    char shell[512];
    char cwd[1024];
    char htm_ver[128];
    int rc;
    if (shell_len > 0) {
        rc = copy_cstr(shell_bytes, shell_len, shell, sizeof(shell));
        if (rc < 0) {
            return rc;
        }
    } else {
        const char *env_sh = getenv("SHELL");
        if (env_sh != NULL && env_sh[0] != '\0' && strlen(env_sh) < sizeof(shell)) {
            strcpy(shell, env_sh);
        } else {
            strcpy(shell, "/bin/sh");
        }
    }
    cwd[0] = '\0';
    if (cwd_len > 0) {
        rc = copy_cstr(cwd_bytes, cwd_len, cwd, sizeof(cwd));
        if (rc < 0) {
            return rc;
        }
    }
    htm_ver[0] = '\0';
    if (htm_ver_len > 0) {
        rc = copy_cstr(htm_ver_bytes, htm_ver_len, htm_ver, sizeof(htm_ver));
        if (rc < 0) {
            return rc;
        }
    }

    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0) {
        return -errno;
    }
    if (grantpt(master) != 0 || unlockpt(master) != 0) {
        int err = errno;
        close(master);
        return -err;
    }
    char slave_name[256];
#if defined(__APPLE__)
    const char *pts = ptsname(master);
    if (pts == NULL || strlen(pts) >= sizeof(slave_name)) {
        int err = errno != 0 ? errno : ENOENT;
        close(master);
        return -err;
    }
    strcpy(slave_name, pts);
#else
    if (ptsname_r(master, slave_name, sizeof(slave_name)) != 0) {
        int err = errno;
        close(master);
        return -err;
    }
#endif
    set_cloexec(master);

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = cols > 0 ? cols : 80;
    ws.ws_row = rows > 0 ? rows : 24;
    (void)ioctl(master, TIOCSWINSZ, &ws);

    pid_t pid = fork();
    if (pid < 0) {
        int err = errno;
        close(master);
        return -err;
    }
    if (pid == 0) {
        (void)setsid();
        int slave = open(slave_name, O_RDWR);
        if (slave < 0) {
            _exit(126);
        }
        (void)ioctl(slave, TIOCSCTTY, 0);
        (void)ioctl(slave, TIOCSWINSZ, &ws);
        (void)dup2(slave, STDIN_FILENO);
        (void)dup2(slave, STDOUT_FILENO);
        (void)dup2(slave, STDERR_FILENO);
        if (slave > STDERR_FILENO) {
            close(slave);
        }
        close(master);
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 0 || max_fd > 4096) {
            max_fd = 1024;
        }
        for (int fd = 3; fd < (int)max_fd; fd++) {
            close(fd);
        }
        (void)setenv("TERM", "screen", 1);
        (void)setenv("PROMPT_EOL_MARK", "", 1);
        if (htm_ver[0] != '\0') {
            (void)setenv("HTM_VERSION", htm_ver, 1);
        }
        if (cwd[0] != '\0') {
            (void)chdir(cwd);
        }
        const char *base = strrchr(shell, '/');
        const char *argv0 = (base != NULL && base[1] != '\0') ? (base + 1) : shell;
        execl(shell, argv0, (char *)NULL);
        execl("/bin/sh", "sh", (char *)NULL);
        _exit(127);
    }

    (void)et_htm_set_nonblock(master, 1);
    *out_master_fd = master;
    *out_pid = (int32_t)pid;
    return 0;
}

int32_t et_htm_pty_resize(int32_t master_fd, uint16_t cols, uint16_t rows) {
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = cols > 0 ? cols : 1;
    ws.ws_row = rows > 0 ? rows : 1;
    if (ioctl(master_fd, TIOCSWINSZ, &ws) != 0) {
        return -errno;
    }
    return 0;
}

int32_t et_htm_waitpid_nohang(int32_t pid, int32_t *out_exited) {
    if (pid <= 0) {
        *out_exited = 1;
        return 0;
    }
    int status = 0;
    pid_t res = waitpid((pid_t)pid, &status, WNOHANG);
    if (res == 0) {
        *out_exited = 0;
        return 0;
    }
    if (res > 0) {
        *out_exited = (WIFEXITED(status) || WIFSIGNALED(status)) ? 1 : 0;
        return 0;
    }
    if (errno == ECHILD) {
        *out_exited = 1;
        return 0;
    }
    return -errno;
}

int32_t et_htm_kill(int32_t pid, int32_t sig_kind) {
    int sig = SIGTERM;
    if (sig_kind == 1) {
        sig = SIGHUP;
    } else if (sig_kind == 9) {
        sig = SIGKILL;
    } else if (sig_kind == 15) {
        sig = SIGTERM;
    }
    if (kill((pid_t)pid, sig) != 0) {
        return -errno;
    }
    return 0;
}

int32_t et_htm_pty_fg_pgrp(int32_t master_fd) {
    pid_t pgrp = tcgetpgrp(master_fd);
    if (pgrp <= 0) {
        return -1;
    }
    return (int32_t)pgrp;
}

int32_t et_htm_proc_cwd(int32_t pid, uint8_t *out, size_t cap, size_t *out_len) {
    if (pid <= 0) {
        *out_len = 0;
        return -ESRCH;
    }
#if defined(__APPLE__)
    struct proc_vnodepathinfo info;
    int nb = proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &info, (int)sizeof(info));
    if (nb <= 0) {
        *out_len = 0;
        return -ESRCH;
    }
    size_t n = strlen(info.pvi_cdir.vip_path);
    if (n > cap) {
        *out_len = n;
        return -ERANGE;
    }
    memcpy(out, info.pvi_cdir.vip_path, n);
    *out_len = n;
    return 0;
#else
    char link_path[64];
    snprintf(link_path, sizeof(link_path), "/proc/%d/cwd", pid);
    char buf[4096];
    ssize_t n = readlink(link_path, buf, sizeof(buf) - 1);
    if (n <= 0) {
        *out_len = 0;
        return -errno;
    }
    if ((size_t)n > cap) {
        *out_len = (size_t)n;
        return -ERANGE;
    }
    memcpy(out, buf, (size_t)n);
    *out_len = (size_t)n;
    return 0;
#endif
}

int32_t et_htm_proc_comm(int32_t pid, uint8_t *out, size_t cap, size_t *out_len) {
    if (pid <= 0) {
        *out_len = 0;
        return -ESRCH;
    }
#if defined(__APPLE__)
    char buf[256];
    int nb = proc_name(pid, buf, (uint32_t)sizeof(buf));
    if (nb <= 0) {
        *out_len = 0;
        return -ESRCH;
    }
    size_t n = strlen(buf);
    if (n > cap) {
        *out_len = n;
        return -ERANGE;
    }
    memcpy(out, buf, n);
    *out_len = n;
    return 0;
#else
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/comm", pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        *out_len = 0;
        return -errno;
    }
    char buf[256];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        *out_len = 0;
        return -ENOENT;
    }
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        n--;
    }
    if ((size_t)n > cap) {
        *out_len = (size_t)n;
        return -ERANGE;
    }
    memcpy(out, buf, (size_t)n);
    *out_len = (size_t)n;
    return 0;
#endif
}
